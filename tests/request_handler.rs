mod common;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use bytesize::ByteSize;
use common::{build_offline_resolver, build_proxy_with_hosts};
use panier::config_file::{HttpMethods, HttpResponseValidateContent, PanierConfig, Proxy};
use panier::server::{AppState, build_router};
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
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

async fn spawn_mock_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let app =
        Router::new()
            .route(
                "/echo",
                post(
                    |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                     headers: HeaderMap,
                     body: Bytes| async move {
                        let forwarded = headers
                            .get("x-pass")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let host = headers
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let content_length = headers
                            .get(header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>")
                            .to_string();
                        let transfer_encoding = headers
                            .get(header::TRANSFER_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>")
                            .to_string();
                        let proxy_auth_present = headers.contains_key(header::PROXY_AUTHORIZATION);
                        let custom_hop_present = headers.contains_key("x-custom-hop");
                        let dropped_present = headers.contains_key("x-drop");
                        (
                            StatusCode::OK,
                            [
                                ("x-upstream-keep", "kept".to_string()),
                                ("x-upstream-drop", "dropped".to_string()),
                                ("x-received-pass", forwarded),
                                ("x-received-host", host),
                                ("x-received-content-length", content_length),
                                ("x-received-transfer-encoding", transfer_encoding),
                                (
                                    "x-received-proxy-auth",
                                    (if proxy_auth_present { "yes" } else { "no" }).to_string(),
                                ),
                                (
                                    "x-received-custom-hop",
                                    (if custom_hop_present { "yes" } else { "no" }).to_string(),
                                ),
                                ("x-upstream-peer-port", peer.port().to_string()),
                                (
                                    "x-received-drop",
                                    (if dropped_present { "yes" } else { "no" }).to_string(),
                                ),
                            ],
                            body,
                        )
                    },
                ),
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
            .route(
                "/json-valid",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"ok": [1, 2]}"#,
                    )
                }),
            )
            .route(
                "/json-chunked-valid",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        chunked_axum_body(br#"{"ok": [1, 2]}"#),
                    )
                }),
            )
            .route(
                "/json-invalid",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"ok": bad}"#,
                    )
                }),
            )
            .route(
                "/json-chunked-large",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        chunked_axum_body(br#"{"payload": "0123456789ABCDEF"}"#),
                    )
                }),
            )
            .route(
                "/json-as-html",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/html")],
                        r#""<script>alert(1)</script>""#,
                    )
                }),
            )
            .route(
                "/upstream-not-found-text",
                get(|| async {
                    (
                        StatusCode::NOT_FOUND,
                        [(header::CONTENT_TYPE, "text/plain")],
                        "resource not found",
                    )
                }),
            )
            .route(
                "/reset-content",
                get(|| async { StatusCode::RESET_CONTENT }),
            )
            .route(
                "/zstd-bomb",
                get(|| async {
                    let mut payload = vec![
                        40, 181, 47, 253, 4, 104, 84, 0, 0, 16, 91, 32, 1, 0, 251, 255, 57, 192, 2,
                    ];
                    for _ in 0..87 {
                        payload.extend_from_slice(&[2, 0, 16, 32]);
                    }
                    payload.extend_from_slice(&[17, 0, 0, 32, 93, 82, 130, 169, 49]);
                    (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, "application/json"),
                            (header::CONTENT_ENCODING, "zstd"),
                        ],
                        Bytes::from(payload),
                    )
                }),
            )
            .route(
                "/redirect-ok",
                get(move || async move {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            format!("http://allowed.example.test:{port}/json-valid"),
                        )],
                    )
                })
                .post(move || async move {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            format!("http://allowed.example.test:{port}/json-valid"),
                        )],
                    )
                }),
            )
            .route(
                "/redirect-denied-host",
                get(move || async move {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            format!("http://evil.example.test:{port}/json-valid"),
                        )],
                    )
                }),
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
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("<none>")
                        .to_string();
                    (StatusCode::OK, auth)
                }),
            )
            .route(
                "/redirect-with-userinfo",
                get(move || async move {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            format!("http://user:secret@allowed.example.test:{port}/echo-auth"),
                        )],
                    )
                }),
            )
            .route("/no-content", get(|| async { StatusCode::NO_CONTENT }))
            .route(
                "/json-gzip-valid",
                get(|| async {
                    // gzip-compressed `{"ok":true}`
                    const GZIP_JSON: &[u8] = &[
                        31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 171, 86, 202, 207, 86, 178, 42, 41, 42,
                        77, 173, 5, 0, 144, 95, 212, 167, 11, 0, 0, 0,
                    ];
                    (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, "application/json"),
                            (header::CONTENT_ENCODING, "gzip"),
                        ],
                        Bytes::from_static(GZIP_JSON),
                    )
                }),
            );

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    port
}

async fn spawn_panier_server(proxies: HashMap<String, Proxy>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let config = PanierConfig {
        proxies,
        ..PanierConfig::default()
    };
    let app = build_router(AppState {
        config: Arc::new(config),
        resolver: build_offline_resolver(HOSTS_CONF),
    });

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    port
}

fn proxy_url(panier_port: u16, proxy_name: &str, target_url: &str) -> url::Url {
    let mut url = url::Url::parse(&format!(
        "http://127.0.0.1:{panier_port}/proxy/{proxy_name}"
    ))
    .unwrap();
    url.query_pairs_mut().append_pair("req", target_url);
    url
}

#[tokio::test]
async fn test_proxy_forwards_streaming_body_and_filters_headers() {
    let origin_port = spawn_mock_origin().await;

    let mut proxy = build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));
    proxy.http_request_drop_headers = Some(vec!["x-drop".to_string()]);
    proxy.http_response_drop_headers = Some(vec!["x-upstream-drop".to_string()]);
    proxy.http_request_size_limit = Some(ByteSize::b(32));
    proxy.http_response_size_limit = Some(ByteSize::b(32));

    let panier_port = spawn_panier_server(HashMap::from([("default".to_string(), proxy)])).await;
    let client = reqwest::Client::new();

    let target = format!("http://allowed.example.test:{origin_port}/echo");
    let resp = client
        .post(proxy_url(panier_port, "default", &target))
        .header("x-pass", "hello")
        .header("x-drop", "secret")
        .body(chunked_reqwest_body(b"streamed payload"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-upstream-keep"], "kept");
    assert!(!resp.headers().contains_key("x-upstream-drop"));
    assert_eq!(resp.headers()["x-received-pass"], "hello");
    assert_eq!(
        resp.headers()["x-received-host"],
        format!("allowed.example.test:{origin_port}")
    );
    assert_eq!(resp.headers()["x-received-drop"], "no");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"streamed payload");

    let fixed_resp = client
        .post(proxy_url(panier_port, "default", &target))
        .body("fixed payload")
        .send()
        .await
        .unwrap();
    assert_eq!(fixed_resp.status(), StatusCode::OK);
    assert_eq!(fixed_resp.bytes().await.unwrap().as_ref(), b"fixed payload");

    // Wildcard allow_hosts (`*.example.test`) must still respect deny_hosts (`10.0.0.0/8`).
    let denied_by_ip_resp = client
        .get(proxy_url(
            panier_port,
            "default",
            &format!("http://denied-dns.example.test:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_by_ip_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_proxy_rejects_oversized_declared_and_chunked_request_bodies_with_413() {
    let origin_port = spawn_mock_origin().await;
    let proxy = Proxy {
        http_request_size_limit: Some(ByteSize::b(8)),
        ..Proxy::new()
    };
    let panier_port = spawn_panier_server(HashMap::from([("limited".to_string(), proxy)])).await;
    let client = reqwest::Client::new();
    let target = format!("http://allowed.example.test:{origin_port}/echo");

    // 1. Known Content-Length rejected in before_request_inspection
    let known_resp = client
        .post(proxy_url(panier_port, "limited", &target))
        .body("0123456789")
        .send()
        .await
        .unwrap();
    assert_eq!(known_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let known_json: Value = serde_json::from_slice(&known_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(known_json["error"], true);

    // 2. Chunked stream (unknown Content-Length) rejected mid-stream via Limited
    let chunked_resp = client
        .post(proxy_url(panier_port, "limited", &target))
        .body(chunked_reqwest_body(b"0123456789ABCDEF"))
        .send()
        .await
        .unwrap();
    assert_eq!(chunked_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let chunked_json: Value = serde_json::from_slice(&chunked_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(chunked_json["error"], true);
    assert_eq!(chunked_json["message"], "Request body size exceeds limit 8");
}

#[tokio::test]
async fn test_proxy_enforces_dns_ip_redirect_and_method_inspections() {
    let origin_port = spawn_mock_origin().await;

    let mut proxy = build_proxy_with_hosts(
        Some(vec![
            "allowed.example.test",
            "redirect.example.test",
            "denied-dns.example.test",
            "127.0.0.1",
        ]),
        Some(vec!["10.0.0.0/8"]),
    );
    proxy.http_allow_methods = Some(vec![HttpMethods::GET]);
    proxy.http_max_redirects = 2;

    let mut post_only_proxy = proxy.clone();
    post_only_proxy.http_allow_methods = Some(vec![HttpMethods::POST]);

    let panier_port = spawn_panier_server(HashMap::from([
        ("sec".to_string(), proxy),
        ("post-only".to_string(), post_only_proxy),
    ]))
    .await;
    let client = reqwest::Client::new();

    // Missing proxy -> 404
    let missing_resp = client
        .get(proxy_url(
            panier_port,
            "unknown",
            &format!("http://allowed.example.test:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // Unencoded '&' in `?req=...` producing unknown query parameter -> 400
    let unencoded_query_resp = client
        .get(format!(
            "http://127.0.0.1:{panier_port}/proxy/sec?req=http://allowed.example.test:{origin_port}/json-valid?a=1&b=2"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unencoded_query_resp.status(), StatusCode::BAD_REQUEST);
    let unencoded_query_json: Value =
        serde_json::from_slice(&unencoded_query_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(unencoded_query_json["error"], true);

    // Unsupported CONNECT method (origin-form `CONNECT /proxy/...`) -> 400
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let connect_url = proxy_url(
            panier_port,
            "sec",
            &format!("http://allowed.example.test:{origin_port}/json-valid"),
        );
        let path_and_query = format!(
            "{}?{}",
            connect_url.path(),
            connect_url.query().unwrap_or("")
        );
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", panier_port))
            .await
            .unwrap();
        stream
            .write_all(
                format!(
                    "CONNECT {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{panier_port}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw_resp = String::new();
        stream.read_to_string(&mut raw_resp).await.unwrap();
        assert!(
            raw_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "unexpected CONNECT response: {raw_resp}"
        );
        assert!(raw_resp.contains("HTTP method CONNECT is not supported"));
    }

    // Disallowed method -> 403
    let method_resp = client
        .post(proxy_url(
            panier_port,
            "sec",
            &format!("http://allowed.example.test:{origin_port}/echo"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(method_resp.status(), StatusCode::FORBIDDEN);

    // DNS resolves to 10.0.0.5 (denied by CIDR) -> 403
    let dns_resp = client
        .get(proxy_url(
            panier_port,
            "sec",
            &format!("http://denied-dns.example.test:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dns_resp.status(), StatusCode::FORBIDDEN);

    // Allowed redirect -> 200
    let redir_ok = client
        .get(proxy_url(
            panier_port,
            "sec",
            &format!("http://redirect.example.test:{origin_port}/redirect-ok"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_ok.status(), StatusCode::OK);
    assert_eq!(redir_ok.text().await.unwrap(), r#"{"ok": [1, 2]}"#);

    // Redirect to disallowed host -> 403
    let redir_denied = client
        .get(proxy_url(
            panier_port,
            "sec",
            &format!("http://redirect.example.test:{origin_port}/redirect-denied-host"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_denied.status(), StatusCode::FORBIDDEN);

    // Redirect exceeding http_max_redirects -> 502
    let redir_loop = client
        .get(proxy_url(
            panier_port,
            "sec",
            &format!("http://redirect.example.test:{origin_port}/redirect-loop"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_loop.status(), StatusCode::BAD_GATEWAY);

    // Redirect rewriting POST -> GET when GET is not allowed -> 403
    let redir_disallowed_method = client
        .post(proxy_url(
            panier_port,
            "post-only",
            &format!("http://redirect.example.test:{origin_port}/redirect-ok"),
        ))
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(redir_disallowed_method.status(), StatusCode::FORBIDDEN);
    let redir_method_json: Value =
        serde_json::from_slice(&redir_disallowed_method.bytes().await.unwrap()).unwrap();
    assert_eq!(redir_method_json["error"], true);
    assert_eq!(
        redir_method_json["message"],
        "HTTP method GET is not allowed"
    );
}

#[tokio::test]
async fn test_proxy_blocks_direct_and_redirected_ip_literals_matching_denied_hostname() {
    let origin_port = spawn_mock_origin().await;

    let deny_ten_by_hostname = build_proxy_with_hosts(None, Some(vec!["denied-dns.example.test"]));
    let deny_loopback_by_hostname =
        build_proxy_with_hosts(None, Some(vec!["allowed.example.test"]));

    let panier_port = spawn_panier_server(HashMap::from([
        ("deny-ten".to_string(), deny_ten_by_hostname),
        ("deny-loopback".to_string(), deny_loopback_by_hostname),
    ]))
    .await;
    let client = reqwest::Client::new();

    // 1. Direct IPv4 literal to reachable loopback origin when its hostname is in `deny_hosts` -> 403
    let direct_loopback_resp = client
        .get(proxy_url(
            panier_port,
            "deny-loopback",
            &format!("http://127.0.0.1:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(direct_loopback_resp.status(), StatusCode::FORBIDDEN);
    let direct_loopback_json: Value =
        serde_json::from_slice(&direct_loopback_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(direct_loopback_json["message"], "IP address is not allowed");
    assert!(
        !direct_loopback_json["message"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1")
    );

    // 2. Direct IPv4 and IPv4-mapped IPv6 literals matching `denied-dns.example.test` (10.0.0.5) -> 403
    for raw_target in [
        format!("http://10.0.0.5:{origin_port}/json-valid"),
        format!("http://[::ffff:10.0.0.5]:{origin_port}/json-valid"),
    ] {
        let resp = client
            .get(proxy_url(panier_port, "deny-ten", &raw_target))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // 3. Redirect from allowed domain (`redirect.example.test`) to IP literal `10.0.0.5` -> 403
    let redir_to_denied_ip = client
        .get(proxy_url(
            panier_port,
            "deny-ten",
            &format!("http://redirect.example.test:{origin_port}/redirect-denied-ip"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_to_denied_ip.status(), StatusCode::FORBIDDEN);
    let redir_json: Value =
        serde_json::from_slice(&redir_to_denied_ip.bytes().await.unwrap()).unwrap();
    assert_eq!(redir_json["message"], "IP address is not allowed");
    assert!(!redir_json["message"].as_str().unwrap().contains("10.0.0.5"));

    // 4. Unmatched IP literal (`127.0.0.1`) under `deny-ten` is permitted -> 200
    let allowed_ip_resp = client
        .get(proxy_url(
            panier_port,
            "deny-ten",
            &format!("http://127.0.0.1:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_ip_resp.status(), StatusCode::OK);
    assert_eq!(allowed_ip_resp.text().await.unwrap(), r#"{"ok": [1, 2]}"#);
}

#[tokio::test]
async fn test_proxy_enforces_after_request_status_size_and_content_validation() {
    let origin_port = spawn_mock_origin().await;

    let validated_proxy = Proxy {
        http_response_deny_status_codes: Some(vec![418]),
        http_response_size_limit: Some(ByteSize::b(20)),
        http_response_validate_content: Some(HttpResponseValidateContent::Json {
            max_nest_depth: Some(3),
        }),
        ..Proxy::new()
    };
    let streaming_proxy = Proxy {
        http_response_size_limit: Some(ByteSize::b(8)),
        ..Proxy::new()
    };

    let panier_port = spawn_panier_server(HashMap::from([
        ("validated".to_string(), validated_proxy),
        ("streaming".to_string(), streaming_proxy),
    ]))
    .await;
    let client = reqwest::Client::new();

    // Denied upstream response code -> 502
    let status_resp = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/forbidden-status"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::BAD_GATEWAY);

    // Valid JSON within limit (both fixed-length and chunked) -> 200
    let valid_json_resp = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(valid_json_resp.status(), StatusCode::OK);
    assert_eq!(valid_json_resp.text().await.unwrap(), r#"{"ok": [1, 2]}"#);

    let valid_chunked_json_resp = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/json-chunked-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(valid_chunked_json_resp.status(), StatusCode::OK);
    assert_eq!(
        valid_chunked_json_resp.text().await.unwrap(),
        r#"{"ok": [1, 2]}"#
    );

    // B-4: HEAD and 204 No Content succeed even when validate_content is enabled
    let head_resp = client
        .head(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/json-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);

    let no_content_resp = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/no-content"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(no_content_resp.status(), StatusCode::NO_CONTENT);

    // B-5: Compressed upstream JSON (Content-Encoding: gzip) is decompressed and validated
    let gzip_json_resp = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/json-gzip-valid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(gzip_json_resp.status(), StatusCode::OK);
    assert_eq!(gzip_json_resp.text().await.unwrap(), r#"{"ok":true}"#);

    // Invalid JSON -> 502
    let invalid_json_resp = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/json-invalid"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_json_resp.status(), StatusCode::BAD_GATEWAY);

    // Chunked JSON exceeding size limit during bounded collection -> 502
    let chunked_json_over = client
        .get(proxy_url(
            panier_port,
            "validated",
            &format!("http://allowed.example.test:{origin_port}/json-chunked-large"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(chunked_json_over.status(), StatusCode::BAD_GATEWAY);

    // Known Content-Length exceeding streaming proxy's response limit -> 502 before streaming
    let known_large_resp = client
        .get(proxy_url(
            panier_port,
            "streaming",
            &format!("http://allowed.example.test:{origin_port}/large-known"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(known_large_resp.status(), StatusCode::BAD_GATEWAY);

    // Chunked response exceeding streaming proxy's response limit mid-stream -> stream aborted
    let chunked_stream_outcome = match client
        .get(proxy_url(
            panier_port,
            "streaming",
            &format!("http://allowed.example.test:{origin_port}/large-chunked"),
        ))
        .send()
        .await
    {
        Ok(resp) => resp.bytes().await,
        Err(err) => Err(err),
    };
    assert!(chunked_stream_outcome.is_err());
}

#[tokio::test]
async fn test_proxy_filters_url_userinfo_according_to_authorization_header_policy() {
    let origin_port = spawn_mock_origin().await;

    let base_proxy = build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));

    let mut drop_auth_proxy = base_proxy.clone();
    drop_auth_proxy.http_request_drop_headers = Some(vec!["Authorization".to_string()]);

    let mut pass_without_auth_proxy = base_proxy.clone();
    pass_without_auth_proxy.http_request_pass_headers = Some(vec!["Accept".to_string()]);

    let mut pass_with_auth_proxy = base_proxy.clone();
    pass_with_auth_proxy.http_request_pass_headers =
        Some(vec!["Accept".to_string(), "Authorization".to_string()]);

    let mut pass_and_drop_auth_proxy = pass_with_auth_proxy.clone();
    pass_and_drop_auth_proxy.http_request_drop_headers = Some(vec!["authorization".to_string()]);

    let panier_port = spawn_panier_server(HashMap::from([
        ("allow-all".to_string(), base_proxy),
        ("drop-auth".to_string(), drop_auth_proxy),
        ("pass-no-auth".to_string(), pass_without_auth_proxy),
        ("pass-with-auth".to_string(), pass_with_auth_proxy),
        ("pass-and-drop-auth".to_string(), pass_and_drop_auth_proxy),
    ]))
    .await;
    let client = reqwest::Client::new();
    let target_with_userinfo =
        format!("http://user:secret@allowed.example.test:{origin_port}/echo-auth");

    // 1. `http_request_drop_headers: ["Authorization"]` strips URL userinfo so `reqwest` does not synthesize Basic auth.
    let drop_resp = client
        .get(proxy_url(panier_port, "drop-auth", &target_with_userinfo))
        .header(header::AUTHORIZATION, "Bearer client-token")
        .send()
        .await
        .unwrap();
    assert_eq!(drop_resp.status(), StatusCode::OK);
    assert_eq!(drop_resp.text().await.unwrap(), "<none>");

    // 2. `http_request_pass_headers` excluding `Authorization` also strips URL userinfo.
    let pass_no_auth_resp = client
        .get(proxy_url(
            panier_port,
            "pass-no-auth",
            &target_with_userinfo,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(pass_no_auth_resp.status(), StatusCode::OK);
    assert_eq!(pass_no_auth_resp.text().await.unwrap(), "<none>");

    // 3. `http_request_drop_headers` takes precedence over `http_request_pass_headers`.
    let pass_and_drop_resp = client
        .get(proxy_url(
            panier_port,
            "pass-and-drop-auth",
            &target_with_userinfo,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(pass_and_drop_resp.status(), StatusCode::OK);
    assert_eq!(pass_and_drop_resp.text().await.unwrap(), "<none>");

    // 4. When `Authorization` is allowed (default or explicitly in `http_request_pass_headers`), URL userinfo is preserved.
    for allowed_profile in ["allow-all", "pass-with-auth"] {
        let allowed_resp = client
            .get(proxy_url(
                panier_port,
                allowed_profile,
                &target_with_userinfo,
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(allowed_resp.status(), StatusCode::OK);
        assert_eq!(
            allowed_resp.text().await.unwrap(),
            "Basic dXNlcjpzZWNyZXQ=",
            "expected Basic auth from URL userinfo for profile `{allowed_profile}`"
        );
    }

    // 5. Redirect `Location` with userinfo does not synthesize an `Authorization` header upstream.
    let redir_userinfo_resp = client
        .get(proxy_url(
            panier_port,
            "drop-auth",
            &format!("http://redirect.example.test:{origin_port}/redirect-with-userinfo"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_userinfo_resp.status(), StatusCode::OK);
    assert_eq!(redir_userinfo_resp.text().await.unwrap(), "<none>");
}

#[tokio::test]
async fn test_proxy_strips_hop_by_hop_preserves_content_length_and_reuses_client_pool_per_profile()
{
    let origin_port = spawn_mock_origin().await;

    let mut pass_headers_proxy =
        build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));
    pass_headers_proxy.http_request_pass_headers = Some(vec![
        "Accept".to_string(),
        "Content-Type".to_string(),
        "X-Custom-Hop".to_string(),
        "Proxy-Authorization".to_string(),
    ]);
    pass_headers_proxy.http_request_size_limit = Some(ByteSize::b(64));

    let other_proxy = pass_headers_proxy.clone();

    let panier_port = spawn_panier_server(HashMap::from([
        ("api".to_string(), pass_headers_proxy),
        ("other".to_string(), other_proxy),
    ]))
    .await;
    let client = reqwest::Client::new();
    let target = format!("http://allowed.example.test:{origin_port}/echo");

    let resp1 = client
        .post(proxy_url(panier_port, "api", &target))
        .header("accept", "application/json")
        .header("content-type", "text/plain")
        .header("connection", "keep-alive, x-custom-hop")
        .header("x-custom-hop", "should-strip")
        .header(header::PROXY_AUTHORIZATION, "Basic c2VjcmV0")
        .body("fixed-13-byte")
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp1.headers()["x-received-content-length"], "13");
    assert_eq!(resp1.headers()["x-received-transfer-encoding"], "<none>");
    assert_eq!(resp1.headers()["x-received-proxy-auth"], "no");
    assert_eq!(resp1.headers()["x-received-custom-hop"], "no");
    let peer_port_1 = resp1.headers()["x-upstream-peer-port"]
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(resp1.bytes().await.unwrap().as_ref(), b"fixed-13-byte");

    // Second request to the same profile reuses the pooled Keep-Alive TCP connection.
    let resp2 = client
        .post(proxy_url(panier_port, "api", &target))
        .body("fixed-13-byte")
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let peer_port_2 = resp2.headers()["x-upstream-peer-port"]
        .to_str()
        .unwrap()
        .to_string();
    let _ = resp2.bytes().await.unwrap();
    assert_eq!(peer_port_1, peer_port_2);

    // Separate proxy profile uses an isolated connection pool.
    let resp_other = client
        .post(proxy_url(panier_port, "other", &target))
        .body("fixed-13-byte")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_other.status(), StatusCode::OK);
    let peer_port_other = resp_other.headers()["x-upstream-peer-port"]
        .to_str()
        .unwrap()
        .to_string();
    let _ = resp_other.bytes().await.unwrap();
    assert_ne!(peer_port_1, peer_port_other);
}

#[tokio::test]
async fn test_proxy_validates_content_type_blocks_decompression_bomb_and_preserves_non_2xx_and_redirects()
 {
    let origin_port = spawn_mock_origin().await;

    let unbounded_json_proxy = Proxy {
        http_follow_redirects: false,
        http_response_validate_content: Some(HttpResponseValidateContent::Json {
            max_nest_depth: Some(4),
        }),
        ..Proxy::new()
    };

    let panier_port =
        spawn_panier_server(HashMap::from([("json".to_string(), unbounded_json_proxy)])).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Valid JSON string served as `Content-Type: text/html` -> 502 Bad Gateway
    let html_resp = client
        .get(proxy_url(
            panier_port,
            "json",
            &format!("http://allowed.example.test:{origin_port}/json-as-html"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::BAD_GATEWAY);

    // 2. Decompression bomb (>10 MiB expanded zstd) when `http_response_size_limit` is `None` -> 502 Bad Gateway
    let bomb_resp = client
        .get(proxy_url(
            panier_port,
            "json",
            &format!("http://allowed.example.test:{origin_port}/zstd-bomb"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bomb_resp.status(), StatusCode::BAD_GATEWAY);
    let bomb_json: Value = serde_json::from_slice(&bomb_resp.bytes().await.unwrap()).unwrap();
    assert!(
        bomb_json["message"]
            .as_str()
            .unwrap()
            .contains("Response body size exceeds limit"),
        "unexpected bomb message: {bomb_json}"
    );

    // 3. Upstream 404 plain-text error response is preserved (not crushed into 502)
    let not_found_resp = client
        .get(proxy_url(
            panier_port,
            "json",
            &format!("http://allowed.example.test:{origin_port}/upstream-not-found-text"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(not_found_resp.text().await.unwrap(), "resource not found");

    // 4. Upstream 205 Reset Content is preserved without JSON parsing failure
    let reset_resp = client
        .get(proxy_url(
            panier_port,
            "json",
            &format!("http://allowed.example.test:{origin_port}/reset-content"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::RESET_CONTENT);

    // 5. `http_follow_redirects: false` returns upstream 302 + Location as-is
    let redir_passthrough = client
        .get(proxy_url(
            panier_port,
            "json",
            &format!("http://redirect.example.test:{origin_port}/redirect-ok"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_passthrough.status(), StatusCode::FOUND);
    assert_eq!(
        redir_passthrough.headers()[header::LOCATION],
        format!("http://allowed.example.test:{origin_port}/json-valid")
    );
}

#[tokio::test(start_paused = true)]
async fn test_proxy_returns_504_gateway_timeout_and_sanitizes_upstream_errors() {
    // Spawn a stalled TCP server that accepts and never responds.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_port = stalled_listener.local_addr().unwrap().port();
    let _held_sockets = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = stalled_listener.accept().await {
            sockets.push(socket);
        }
    });

    let panier_port =
        spawn_panier_server(HashMap::from([("default".to_string(), Proxy::new())])).await;
    let client = reqwest::Client::new();

    let timeout_resp = client
        .get(proxy_url(
            panier_port,
            "default",
            &format!("http://allowed.example.test:{stalled_port}/hang"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(timeout_resp.status(), StatusCode::GATEWAY_TIMEOUT);
    let timeout_json: Value = serde_json::from_slice(&timeout_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(timeout_json["message"], "Upstream request timed out");
}
