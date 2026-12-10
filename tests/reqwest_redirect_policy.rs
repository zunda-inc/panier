mod common;

use anyhow::Chain;
use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use common::build_proxy_with_hosts;
use panier::before_request_inspection::BeforeRequestInspectionErrors;
use panier::config_file::{Protocol, Proxy};
use panier::during_request_inspection::DuringRequestInspectionErrors;
use panier::reqwest_redirect_policy::build_reqwest_redirect_policy;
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
        .route("/final", get(|| async { "reached final" }))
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
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    port
}

#[tokio::test]
async fn test_redirect_policy_unconfigured_max_redirects_follows_and_still_inspects_url() {
    let port = spawn_redirect_test_server().await;
    let proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    assert_eq!(proxy.http_max_redirects, None);

    let client = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&proxy))
        .build()
        .unwrap();

    let resp = client
        .get(format!("http://127.0.0.1:{port}/hop1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "reached final");

    let loop_err = client
        .get(format!("http://127.0.0.1:{port}/loop"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&loop_err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::MaxRedirectsExceeded { max_redirects: 10 })
    ));

    let host_err = client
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
        http_max_redirects: Some(2),
        ..Proxy::new()
    };
    let client_ok = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&allow_two))
        .build()
        .unwrap();
    let resp = client_ok
        .get(format!("http://127.0.0.1:{port}/hop1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "reached final");

    let allow_one = Proxy {
        http_max_redirects: Some(1),
        ..Proxy::new()
    };
    let client_exceed = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&allow_one))
        .build()
        .unwrap();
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
        http_max_redirects: Some(0),
        ..Proxy::new()
    };
    let client_zero = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&allow_zero))
        .build()
        .unwrap();
    let zero_err = client_zero
        .get(format!("http://127.0.0.1:{port}/hop2"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&zero_err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::MaxRedirectsExceeded { max_redirects: 0 })
    ));
}

#[tokio::test]
async fn test_redirect_policy_runs_url_before_request_inspections_on_each_hop() {
    let port = spawn_redirect_test_server().await;

    // 1. Disallowed host / CIDR on redirect
    let mut host_proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    host_proxy.http_max_redirects = Some(3);
    let client_host = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&host_proxy))
        .build()
        .unwrap();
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
        http_max_redirects: Some(3),
        deny_ports: Some(vec![9999]),
        ..Proxy::new()
    };
    let client_port = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&port_proxy))
        .build()
        .unwrap();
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
        http_max_redirects: Some(3),
        allow_protocols: Some(vec![Protocol::Https]),
        ..Proxy::new()
    };
    let client_proto = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&proto_proxy))
        .build()
        .unwrap();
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
        http_max_redirects: Some(3),
        ..Proxy::new()
    };
    let client_unsupported = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(&unsupported_proxy))
        .build()
        .unwrap();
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
