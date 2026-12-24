mod common;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use bytesize::ByteSize;
use common::{build_proxy_with_hosts, proxy_url, spawn_panier_server};
use panier::config_file::{HttpMethods, HttpResponseValidateContent, Proxy};
use serde_json::Value;
use std::collections::HashMap;
use tokio::net::TcpListener;

const HOSTS_CONF: &str = "\
127.0.0.1 allowed.example.test
127.0.0.1 redirect.example.test
10.0.0.5 denied-dns.example.test
";

fn chunked_axum_body(data: &'static [u8]) -> Body {
    Body::from_stream(Body::from(Bytes::from_static(data)).into_data_stream())
}

fn chunked_reqwest_body(data: &'static [u8]) -> reqwest::Body {
    reqwest::Body::wrap_stream(Body::from(Bytes::from_static(data)).into_data_stream())
}

struct TestEnv {
    origin_port: u16,
    panier_port: u16,
    client: reqwest::Client,
}

impl TestEnv {
    async fn new(proxies: &[(&str, Proxy)]) -> Self {
        let origin_port = spawn_mock_origin().await;
        let map = proxies
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        let panier_port = spawn_panier_server(map, HOSTS_CONF).await;
        Self {
            origin_port,
            panier_port,
            client: reqwest::Client::new(),
        }
    }

    fn url(&self, profile: &str, host_and_path: &str) -> url::Url {
        proxy_url(self.panier_port, profile, host_and_path)
    }

    fn origin_url(&self, profile: &str, path: &str) -> url::Url {
        self.url(
            profile,
            &format!("http://allowed.example.test:{}{path}", self.origin_port),
        )
    }

    async fn get(&self, profile: &str, path: &str) -> reqwest::Response {
        self.client
            .get(self.origin_url(profile, path))
            .send()
            .await
            .unwrap()
    }
}

/// A zstd body that decompresses to more than 10 MiB.
async fn zstd_bomb(status: StatusCode) -> impl IntoResponse {
    let mut payload = vec![
        40, 181, 47, 253, 4, 104, 84, 0, 0, 16, 91, 32, 1, 0, 251, 255, 57, 192, 2,
    ];
    for _ in 0..87 {
        payload.extend_from_slice(&[2, 0, 16, 32]);
    }
    payload.extend_from_slice(&[17, 0, 0, 32, 93, 82, 130, 169, 49]);
    (
        status,
        [(header::CONTENT_ENCODING, "zstd")],
        Bytes::from(payload),
    )
}

async fn spawn_mock_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let header_str = |headers: &HeaderMap, name: header::HeaderName, default: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default)
            .to_string()
    };

    let app = Router::new()
        .route(
            "/echo",
            post(move |headers: HeaderMap, body: Bytes| async move {
                let forwarded = headers
                    .get("x-pass")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let flag = |present: bool| (if present { "yes" } else { "no" }).to_string();
                (
                    StatusCode::OK,
                    [
                        ("x-upstream-keep", "kept".to_string()),
                        ("x-upstream-drop", "dropped".to_string()),
                        ("x-received-pass", forwarded),
                        ("x-received-host", header_str(&headers, header::HOST, "")),
                        (
                            "x-received-content-length",
                            header_str(&headers, header::CONTENT_LENGTH, "<none>"),
                        ),
                        (
                            "x-received-transfer-encoding",
                            header_str(&headers, header::TRANSFER_ENCODING, "<none>"),
                        ),
                        (
                            "x-received-proxy-auth",
                            flag(headers.contains_key(header::PROXY_AUTHORIZATION)),
                        ),
                        (
                            "x-received-custom-hop",
                            flag(headers.contains_key("x-custom-hop")),
                        ),
                        ("x-received-drop", flag(headers.contains_key("x-drop"))),
                    ],
                    body,
                )
            }),
        )
        .route(
            "/forbidden-status",
            get(|| async { (StatusCode::IM_A_TEAPOT, "nope") }),
        )
        .route(
            "/large-known",
            get(|| async { (StatusCode::OK, "0123456789ABCDEF") }),
        )
        .route(
            "/large-chunked",
            get(|| async { chunked_axum_body(b"0123456789ABCDEF") }),
        )
        .route("/json-valid", get(|| async { r#"{"ok": [1, 2]}"# }))
        .route("/json-invalid", get(|| async { r#"{"ok": bad}"# }))
        .route(
            "/json-chunked-large",
            get(|| async { chunked_axum_body(br#"{"payload": "0123456789ABCDEF"}"#) }),
        )
        .route(
            "/upstream-not-found-text",
            get(|| async { (StatusCode::NOT_FOUND, "resource not found") }),
        )
        .route(
            "/reset-content",
            get(|| async { StatusCode::RESET_CONTENT }),
        )
        .route(
            "/json-gzip-valid",
            get(|| async {
                const GZIP_JSON: &[u8] = &[
                    31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 171, 86, 202, 207, 86, 178, 42, 41, 42, 77,
                    173, 5, 0, 144, 95, 212, 167, 11, 0, 0, 0,
                ];
                (
                    StatusCode::OK,
                    [(header::CONTENT_ENCODING, "gzip")],
                    Bytes::from_static(GZIP_JSON),
                )
            }),
        )
        .route("/zstd-bomb", get(|| zstd_bomb(StatusCode::OK)))
        .route(
            "/zstd-bomb-error",
            get(|| zstd_bomb(StatusCode::INTERNAL_SERVER_ERROR)),
        )
        .route(
            "/redirect-denied-ip",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(
                        header::LOCATION,
                        format!("http://10.0.0.5:{port}/json-valid"),
                    )],
                )
            }),
        )
        .route(
            "/redirect-loop",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(
                        header::LOCATION,
                        format!("http://redirect.example.test:{port}/redirect-loop"),
                    )],
                )
            }),
        )
        .route(
            "/echo-auth",
            get(move |headers: HeaderMap| async move {
                (
                    StatusCode::OK,
                    header_str(&headers, header::AUTHORIZATION, "<none>"),
                )
            }),
        )
        .route(
            "/redirect-307",
            post(move || async move {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(
                        header::LOCATION,
                        format!("http://allowed.example.test:{port}/echo"),
                    )],
                )
            }),
        )
        .route(
            "/redirect-non-utf8-location",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(
                        header::LOCATION,
                        HeaderValue::from_bytes(b"http://10.0.0.5/\xff").unwrap(),
                    )],
                )
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    port
}

#[tokio::test]
async fn test_proxy_forwards_bodies_filters_headers_and_preserves_content_length() {
    let mut drop_proxy =
        build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));
    drop_proxy.http_request_drop_headers = Some(vec!["x-drop".to_string()]);
    drop_proxy.http_response_drop_headers = Some(vec!["x-upstream-drop".to_string()]);
    drop_proxy.http_request_size_limit = Some(ByteSize::b(32));
    drop_proxy.http_response_size_limit = Some(ByteSize::b(32));

    let mut pass_proxy =
        build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));
    pass_proxy.http_request_pass_headers = Some(vec![
        "X-Pass".to_string(),
        "X-Custom-Hop".to_string(),
        "Proxy-Authorization".to_string(),
    ]);
    pass_proxy.http_request_size_limit = Some(ByteSize::b(64));

    let env = TestEnv::new(&[("drop", drop_proxy), ("pass", pass_proxy)]).await;

    let stream_resp = env
        .client
        .post(env.origin_url("drop", "/echo"))
        .header("x-pass", "hello")
        .header("x-drop", "secret")
        .body(chunked_reqwest_body(b"streamed payload"))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    assert_eq!(stream_resp.headers()["x-upstream-keep"], "kept");
    assert!(!stream_resp.headers().contains_key("x-upstream-drop"));
    assert_eq!(stream_resp.headers()["x-received-pass"], "hello");
    assert_eq!(
        stream_resp.headers()["x-received-host"],
        format!("allowed.example.test:{}", env.origin_port)
    );
    assert_eq!(stream_resp.headers()["x-received-drop"], "no");
    assert_eq!(
        stream_resp.bytes().await.unwrap().as_ref(),
        b"streamed payload"
    );

    let fixed_resp = env
        .client
        .post(env.origin_url("pass", "/echo"))
        .header("x-pass", "kept")
        .header("connection", "keep-alive, x-custom-hop")
        .header("x-custom-hop", "should-strip")
        .header(header::PROXY_AUTHORIZATION, "Basic c2VjcmV0")
        .body("fixed-13-byte")
        .send()
        .await
        .unwrap();
    assert_eq!(fixed_resp.status(), StatusCode::OK);
    assert_eq!(fixed_resp.headers()["x-received-content-length"], "13");
    assert_eq!(
        fixed_resp.headers()["x-received-transfer-encoding"],
        "<none>"
    );
    assert_eq!(fixed_resp.headers()["x-received-proxy-auth"], "no");
    assert_eq!(fixed_resp.headers()["x-received-custom-hop"], "no");
    assert_eq!(fixed_resp.bytes().await.unwrap().as_ref(), b"fixed-13-byte");
}

#[tokio::test]
async fn test_proxy_rejects_oversized_declared_and_chunked_request_bodies_with_413() {
    let proxy = Proxy {
        http_request_size_limit: Some(ByteSize::b(8)),
        ..Proxy::new()
    };
    let env = TestEnv::new(&[("limited", proxy)]).await;

    let known = env
        .client
        .post(env.origin_url("limited", "/echo"))
        .body("0123456789")
        .send()
        .await
        .unwrap();
    assert_eq!(known.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let chunked = env
        .client
        .post(env.origin_url("limited", "/echo"))
        .body(chunked_reqwest_body(b"0123456789ABCDEF"))
        .send()
        .await
        .unwrap();
    assert_eq!(chunked.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let json: Value = serde_json::from_slice(&chunked.bytes().await.unwrap()).unwrap();
    assert_eq!(json["message"], "Request body size exceeds limit 8");
}

#[tokio::test]
async fn test_proxy_maps_routing_query_method_dns_ip_and_redirect_errors() {
    let mut sec = build_proxy_with_hosts(
        Some(vec![
            "allowed.example.test",
            "redirect.example.test",
            "denied-dns.example.test",
        ]),
        Some(vec!["10.0.0.0/8"]),
    );
    sec.http_allow_methods = Some(vec![HttpMethods::GET]);
    sec.http_max_redirects = 1;

    let deny_ten = build_proxy_with_hosts(None, Some(vec!["denied-dns.example.test"]));
    let deny_loopback = build_proxy_with_hosts(None, Some(vec!["allowed.example.test"]));

    let env = TestEnv::new(&[
        ("sec", sec),
        ("deny-ten", deny_ten),
        ("deny-loopback", deny_loopback),
    ])
    .await;
    let port = env.origin_port;

    // Unknown proxy -> 404; unencoded '&' in `?req=...` -> 400
    assert_eq!(
        env.get("unknown", "/json-valid").await.status(),
        StatusCode::NOT_FOUND
    );
    let unencoded = env
        .client
        .get(format!(
            "http://127.0.0.1:{}/proxy/sec?req=http://allowed.example.test:{port}/json-valid?a=1&b=2",
            env.panier_port
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unencoded.status(), StatusCode::BAD_REQUEST);

    // Unsupported CONNECT method -> 400
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let u = env.origin_url("sec", "/json-valid");
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", env.panier_port))
            .await
            .unwrap();
        stream
            .write_all(
                format!(
                    "CONNECT {}?{} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                    u.path(),
                    u.query().unwrap_or("")
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        assert!(raw.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(raw.contains("HTTP method CONNECT is not supported"));
    }

    // Disallowed method -> 403; DNS resolving to denied CIDR -> 403; redirect loop -> 502
    assert_eq!(
        env.client
            .post(env.origin_url("sec", "/echo"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.client
            .get(env.url(
                "sec",
                &format!("http://denied-dns.example.test:{port}/json-valid")
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.client
            .get(env.url(
                "sec",
                &format!("http://redirect.example.test:{port}/redirect-loop")
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_GATEWAY
    );

    // Direct and redirected IP literals matching denied hostname -> 403 with sanitized message
    for (profile, target) in [
        (
            "deny-loopback",
            format!("http://127.0.0.1:{port}/json-valid"),
        ),
        (
            "deny-ten",
            format!("http://redirect.example.test:{port}/redirect-denied-ip"),
        ),
    ] {
        let resp = env
            .client
            .get(env.url(profile, &target))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.headers()["panier-error"], "true");
        let json: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(json["message"], "IP address is not allowed");
    }
}

#[tokio::test]
async fn test_proxy_enforces_response_status_size_and_content_validation() {
    let validated = Proxy {
        http_response_deny_status_codes: Some(vec![418]),
        http_response_size_limit: Some(ByteSize::b(20)),
        http_response_validate_content: Some(HttpResponseValidateContent::Json {
            max_nest_depth: Some(3),
        }),
        ..Proxy::new()
    };
    let unbounded_json = Proxy {
        http_response_validate_content: Some(HttpResponseValidateContent::Json {
            max_nest_depth: Some(4),
        }),
        ..Proxy::new()
    };
    let streaming = Proxy {
        http_response_size_limit: Some(ByteSize::b(8)),
        ..Proxy::new()
    };
    let env = TestEnv::new(&[
        ("validated", validated),
        ("unbounded-json", unbounded_json),
        ("streaming", streaming),
    ])
    .await;

    assert_eq!(
        env.get("validated", "/forbidden-status").await.status(),
        StatusCode::BAD_GATEWAY
    );
    let gzip_resp = env.get("validated", "/json-gzip-valid").await;
    assert_eq!(gzip_resp.status(), StatusCode::OK);
    assert_eq!(gzip_resp.text().await.unwrap(), r#"{"ok":true}"#);

    // HEAD, 205 Reset Content, and non-2xx (404 plain text) bypass content validation
    assert_eq!(
        env.client
            .head(env.origin_url("validated", "/json-valid"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        env.get("unbounded-json", "/reset-content").await.status(),
        StatusCode::RESET_CONTENT
    );
    let not_found = env.get("unbounded-json", "/upstream-not-found-text").await;
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    assert_eq!(not_found.text().await.unwrap(), "resource not found");

    // Invalid JSON, oversized chunked JSON, >10 MiB decompression bomb, and oversized streaming Content-Length -> 502
    for (profile, path) in [
        ("validated", "/json-invalid"),
        ("validated", "/json-chunked-large"),
        ("unbounded-json", "/zstd-bomb"),
        ("streaming", "/large-known"),
    ] {
        assert_eq!(
            env.get(profile, path).await.status(),
            StatusCode::BAD_GATEWAY
        );
    }

    // A non-2xx decompression bomb is cut at the 10 MiB cap
    let bomb_error = env.get("unbounded-json", "/zstd-bomb-error").await;
    assert_eq!(bomb_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(bomb_error.bytes().await.is_err());

    // Streaming proxy aborts mid-stream when chunked response exceeds limit
    let chunked_outcome = match env
        .client
        .get(env.origin_url("streaming", "/large-chunked"))
        .send()
        .await
    {
        Ok(resp) => resp.bytes().await,
        Err(err) => Err(err),
    };
    assert!(chunked_outcome.is_err());
}

#[tokio::test]
async fn test_proxy_filters_url_userinfo_according_to_authorization_header_policy() {
    let allow_all = build_proxy_with_hosts(Some(vec!["*.example.test"]), None);
    let mut drop_auth = allow_all.clone();
    drop_auth.http_request_drop_headers = Some(vec!["Authorization".to_string()]);

    let env = TestEnv::new(&[("allow-all", allow_all), ("drop-auth", drop_auth)]).await;
    let target = format!(
        "http://user:secret@allowed.example.test:{}/echo-auth",
        env.origin_port
    );

    let dropped = env
        .client
        .get(env.url("drop-auth", &target))
        .header(header::AUTHORIZATION, "Bearer client-token")
        .send()
        .await
        .unwrap();
    assert_eq!(dropped.text().await.unwrap(), "<none>");

    let allowed = env
        .client
        .get(env.url("allow-all", &target))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.text().await.unwrap(), "Basic dXNlcjpzZWNyZXQ=");
}

#[tokio::test]
async fn test_proxy_rejects_redirects_it_cannot_follow_with_502() {
    let env = TestEnv::new(&[("default", Proxy::new())]).await;
    // Keep the test client from following a relayed `Location` on its own.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // `reqwest` cannot replay a streamed request body for `307` or resolve a non-UTF-8 `Location`.
    for (request, message) in [
        (
            client
                .post(env.origin_url("default", "/redirect-307"))
                .body("payload"),
            "Redirect response 307 cannot be followed",
        ),
        (
            client.get(env.origin_url("default", "/redirect-non-utf8-location")),
            "Redirect response 302 cannot be followed",
        ),
    ] {
        let resp = request.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(!resp.headers().contains_key(header::LOCATION));
        let json: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(json["message"], message);
    }
}

#[tokio::test(start_paused = true)]
async fn test_proxy_returns_504_gateway_timeout_and_sanitizes_upstream_errors() {
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_port = stalled_listener.local_addr().unwrap().port();
    let _held_sockets = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = stalled_listener.accept().await {
            sockets.push(socket);
        }
    });

    let panier_port = spawn_panier_server(
        HashMap::from([("default".to_string(), Proxy::new())]),
        HOSTS_CONF,
    )
    .await;
    let resp = reqwest::Client::new()
        .get(proxy_url(
            panier_port,
            "default",
            &format!("http://allowed.example.test:{stalled_port}/hang"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    let json: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(json["message"], "Upstream request timed out");
}
