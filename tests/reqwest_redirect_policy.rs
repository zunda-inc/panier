mod common;

use anyhow::Chain;
use axum::Router;
use axum::http::{Method, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{any, get};
use common::{build_offline_resolver, build_proxy_with_hosts};
use panier::before_request_inspection::BeforeRequestInspectionErrors;
use panier::config_file::{HttpMethods, Protocol, Proxy};
use panier::during_request_inspection::DuringRequestInspectionErrors;
use panier::reqwest_redirect_policy::build_reqwest_redirect_policy;
use panier::resolved_host_policy::ResolvedHostPolicy;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::net::TcpListener;

async fn spawn_redirect_test_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let app = Router::new()
        .route(
            "/hop1",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/hop2"))],
                )
            }),
        )
        .route(
            "/hop2",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/final"))],
                )
            }),
        )
        .route(
            "/final",
            any(|method: Method| async move {
                if method == Method::GET {
                    "reached final".to_string()
                } else {
                    format!("reached final via {method}")
                }
            }),
        )
        .route(
            "/loop",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/loop"))],
                )
            }),
        )
        .route(
            "/to-denied-host",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://10.0.0.5/secret")],
                )
            }),
        )
        .route(
            "/to-denied-port",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://127.0.0.1:9999/secret")],
                )
            }),
        )
        .route(
            "/to-ftp",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "ftp://127.0.0.1/file.txt")],
                )
            }),
        )
        .route(
            "/to-http",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/final"))],
                )
                    .into_response()
            }),
        )
        .route(
            "/redir-301",
            any(move || async move {
                (
                    StatusCode::MOVED_PERMANENTLY,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/final"))],
                )
            }),
        )
        .route(
            "/redir-302",
            any(move || async move {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/final"))],
                )
            }),
        )
        .route(
            "/redir-303",
            any(move || async move {
                (
                    StatusCode::SEE_OTHER,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/final"))],
                )
            }),
        )
        .route(
            "/redir-307",
            any(move || async move {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, format!("http://127.0.0.1:{port}/final"))],
                )
            }),
        )
        .route(
            "/hop-307-then-302",
            any(move || async move {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(
                        header::LOCATION,
                        format!("http://127.0.0.1:{port}/redir-302"),
                    )],
                )
            }),
        )
        .route(
            "/hop-302-then-307",
            any(move || async move {
                (
                    StatusCode::FOUND,
                    [(
                        header::LOCATION,
                        format!("http://127.0.0.1:{port}/redir-307"),
                    )],
                )
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    port
}

fn build_client_for_method(proxy: &Proxy, method: &HttpMethods) -> reqwest::Client {
    let host_policy = Arc::new(ResolvedHostPolicy::default());
    reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(proxy, host_policy, method))
        .build()
        .unwrap()
}

#[tokio::test]
async fn test_redirect_policy_unconfigured_max_redirects_follows_and_still_inspects_url() {
    let port = spawn_redirect_test_server().await;
    let proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    assert_eq!(proxy.http_max_redirects, 10);

    let resp = build_client_for_method(&proxy, &HttpMethods::GET)
        .get(format!("http://127.0.0.1:{port}/hop1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "reached final");

    let loop_err = build_client_for_method(&proxy, &HttpMethods::GET)
        .get(format!("http://127.0.0.1:{port}/loop"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&loop_err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::MaxRedirectsExceeded { max_redirects: 10 })
    ));

    let host_err = build_client_for_method(&proxy, &HttpMethods::GET)
        .get(format!("http://127.0.0.1:{port}/to-denied-host"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&host_err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::HostNotAllowed {
            requested_host: "10.0.0.5".to_string(),
        })
    );
}

#[tokio::test]
async fn test_redirect_policy_follows_within_max_redirects_and_rejects_excess() {
    let port = spawn_redirect_test_server().await;

    let allow_two = Proxy {
        http_max_redirects: 2,
        ..Proxy::new()
    };
    let client_ok = build_client_for_method(&allow_two, &HttpMethods::GET);
    let resp = client_ok
        .get(format!("http://127.0.0.1:{port}/hop1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "reached final");

    let allow_one = Proxy {
        http_max_redirects: 1,
        ..Proxy::new()
    };
    let client_exceed = build_client_for_method(&allow_one, &HttpMethods::GET);
    let err = client_exceed
        .get(format!("http://127.0.0.1:{port}/hop1"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::MaxRedirectsExceeded { max_redirects: 1 })
    ));

    let allow_zero = Proxy {
        http_max_redirects: 0,
        ..Proxy::new()
    };
    let client_zero = build_client_for_method(&allow_zero, &HttpMethods::GET);
    let zero_err = client_zero
        .get(format!("http://127.0.0.1:{port}/hop2"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&zero_err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::MaxRedirectsExceeded { max_redirects: 0 })
    ));

    let no_follow = Proxy {
        http_follow_redirects: false,
        http_max_redirects: 0,
        ..Proxy::new()
    };
    let client_no_follow = build_client_for_method(&no_follow, &HttpMethods::GET);
    let passthrough_resp = client_no_follow
        .get(format!("http://127.0.0.1:{port}/hop2"))
        .send()
        .await
        .unwrap();
    assert_eq!(passthrough_resp.status(), StatusCode::FOUND);
    assert_eq!(
        passthrough_resp.headers()[header::LOCATION],
        format!("http://127.0.0.1:{port}/final")
    );
}

#[tokio::test]
async fn test_redirect_policy_runs_url_before_request_inspections_on_each_hop() {
    let port = spawn_redirect_test_server().await;

    // 1. Disallowed host / CIDR on redirect
    let mut host_proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    host_proxy.http_max_redirects = 3;
    let client_host = build_client_for_method(&host_proxy, &HttpMethods::GET);
    let host_err = client_host
        .get(format!("http://127.0.0.1:{port}/to-denied-host"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&host_err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::HostNotAllowed {
            requested_host: "10.0.0.5".to_string(),
        })
    );

    // 2. Disallowed port on redirect
    let port_proxy = Proxy {
        http_max_redirects: 3,
        deny_ports: Some(vec![9999]),
        ..Proxy::new()
    };
    let client_port = build_client_for_method(&port_proxy, &HttpMethods::GET);
    let port_err = client_port
        .get(format!("http://127.0.0.1:{port}/to-denied-port"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&port_err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::PortNotAllowed {
            requested_port: 9999,
        })
    );

    // 3. Disallowed protocol (Http denied after initial request) & unsupported protocol (ftp)
    let proto_proxy = Proxy {
        http_max_redirects: 3,
        allow_protocols: Some(vec![Protocol::Https]),
        ..Proxy::new()
    };
    let client_proto = build_client_for_method(&proto_proxy, &HttpMethods::GET);
    let proto_err = client_proto
        .get(format!("http://127.0.0.1:{port}/to-http"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&proto_err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::ProtocolNotAllowed {
            requested_protocol: Protocol::Http,
        })
    );

    let unsupported_proxy = Proxy {
        http_max_redirects: 3,
        ..Proxy::new()
    };
    let client_unsupported = build_client_for_method(&unsupported_proxy, &HttpMethods::GET);
    let ftp_err = client_unsupported
        .get(format!("http://127.0.0.1:{port}/to-ftp"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&ftp_err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::ProtocolNotSupported {
            requested_protocol: "ftp".to_string(),
        })
    );
}

#[tokio::test]
async fn test_redirect_policy_rechecks_http_method_across_single_and_multi_hop_redirects() {
    let port = spawn_redirect_test_server().await;

    // 1. POST -> 301 / 302 / 303 rewrites to GET and is blocked when only POST is allowed
    let post_only = Proxy {
        http_allow_methods: Some(vec![HttpMethods::POST]),
        ..Proxy::new()
    };
    for path in ["/redir-301", "/redir-302", "/redir-303"] {
        let err = build_client_for_method(&post_only, &HttpMethods::POST)
            .post(format!("http://127.0.0.1:{port}{path}"))
            .send()
            .await
            .unwrap_err();
        assert_eq!(
            Chain::new(&err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
            Some(&BeforeRequestInspectionErrors::HttpMethodNotAllowed {
                requested_method: HttpMethods::GET,
            }),
            "expected GET rejection on POST -> {path}"
        );
    }

    // 2. PUT -> 302 keeps PUT (allowed), whereas PUT -> 303 rewrites to GET (rejected)
    let put_only = Proxy {
        http_allow_methods: Some(vec![HttpMethods::PUT]),
        ..Proxy::new()
    };
    let put_302_ok = build_client_for_method(&put_only, &HttpMethods::PUT)
        .put(format!("http://127.0.0.1:{port}/redir-302"))
        .send()
        .await
        .unwrap();
    assert_eq!(put_302_ok.status(), StatusCode::OK);
    assert_eq!(put_302_ok.text().await.unwrap(), "reached final via PUT");

    let put_303_err = build_client_for_method(&put_only, &HttpMethods::PUT)
        .put(format!("http://127.0.0.1:{port}/redir-303"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&put_303_err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::HttpMethodNotAllowed {
            requested_method: HttpMethods::GET,
        })
    );

    // 3. HEAD -> 303 keeps HEAD (not rewritten to GET)
    let head_only = Proxy {
        http_allow_methods: Some(vec![HttpMethods::HEAD]),
        ..Proxy::new()
    };
    let head_303_ok = build_client_for_method(&head_only, &HttpMethods::HEAD)
        .head(format!("http://127.0.0.1:{port}/redir-303"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_303_ok.status(), StatusCode::OK);

    // 4. Multi-hop: POST -> 307 (keeps POST) -> 302 (rewrites to GET, rejected on 2nd hop)
    let hop_307_302_err = build_client_for_method(&post_only, &HttpMethods::POST)
        .post(format!("http://127.0.0.1:{port}/hop-307-then-302"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        Chain::new(&hop_307_302_err)
            .find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
        Some(&BeforeRequestInspectionErrors::HttpMethodNotAllowed {
            requested_method: HttpMethods::GET,
        })
    );

    // 5. Multi-hop state update: POST -> 302 (rewrites internal state to GET) -> 307 (keeps GET)
    let get_only = Proxy {
        http_allow_methods: Some(vec![HttpMethods::GET]),
        ..Proxy::new()
    };
    let hop_302_307_ok = build_client_for_method(&get_only, &HttpMethods::POST)
        .post(format!("http://127.0.0.1:{port}/hop-302-then-307"))
        .send()
        .await
        .unwrap();
    assert_eq!(hop_302_307_ok.status(), StatusCode::OK);
    assert_eq!(hop_302_307_ok.text().await.unwrap(), "reached final");
}

#[tokio::test]
async fn test_redirect_policy_blocks_ip_literal_redirect_matching_denied_hostname() {
    let port = spawn_redirect_test_server().await;
    let proxy = build_proxy_with_hosts(None, Some(vec!["internal.example.test"]));
    let resolver = build_offline_resolver("10.0.0.5 internal.example.test\n");
    let host_policy = Arc::new(
        ResolvedHostPolicy::from_config_hosts(
            proxy.allow_hosts.as_deref(),
            proxy.deny_hosts.as_deref(),
            &resolver,
        )
        .await
        .unwrap(),
    );

    let client = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(
            &proxy,
            host_policy,
            &HttpMethods::GET,
        ))
        .build()
        .unwrap();

    let err = client
        .get(format!("http://127.0.0.1:{port}/to-denied-host"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::from_str("10.0.0.5").unwrap()
    ));
}
