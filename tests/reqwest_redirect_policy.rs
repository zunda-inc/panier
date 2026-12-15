mod common;

use anyhow::Chain;
use axum::Router;
use axum::http::{Method, StatusCode, header};
use axum::routing::{any, get};
use common::{build_offline_resolver, build_proxy_with_hosts};
use panier::before_request_inspection::BeforeRequestInspectionErrors;
use panier::config_file::{HttpMethods, Proxy};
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
    let loc = move |status: StatusCode, target: String| {
        any(move || {
            let target = target.clone();
            async move { (status, [(header::LOCATION, target)]) }
        })
    };

    let app = Router::new()
        .route(
            "/hop1",
            loc(StatusCode::FOUND, format!("http://127.0.0.1:{port}/hop2")),
        )
        .route(
            "/hop2",
            loc(StatusCode::FOUND, format!("http://127.0.0.1:{port}/final")),
        )
        .route(
            "/final",
            any(|method: Method| async move { format!("final:{method}") }),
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
            "/redir-302",
            loc(StatusCode::FOUND, format!("http://127.0.0.1:{port}/final")),
        )
        .route(
            "/redir-307",
            loc(
                StatusCode::TEMPORARY_REDIRECT,
                format!("http://127.0.0.1:{port}/final"),
            ),
        )
        .route(
            "/hop-307-then-302",
            loc(
                StatusCode::TEMPORARY_REDIRECT,
                format!("http://127.0.0.1:{port}/redir-302"),
            ),
        )
        .route(
            "/hop-302-then-307",
            loc(
                StatusCode::FOUND,
                format!("http://127.0.0.1:{port}/redir-307"),
            ),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    port
}

fn build_client(proxy: &Proxy, method: &HttpMethods) -> reqwest::Client {
    let host_policy = Arc::new(ResolvedHostPolicy::default());
    reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(proxy, host_policy, method))
        .build()
        .unwrap()
}

#[tokio::test]
async fn test_redirect_policy_enforces_max_redirects() {
    let port = spawn_redirect_test_server().await;

    let allow_two = Proxy {
        http_max_redirects: 2,
        ..Proxy::new()
    };
    let resp = build_client(&allow_two, &HttpMethods::GET)
        .get(format!("http://127.0.0.1:{port}/hop1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "final:GET");

    for (max_redirects, path) in [(1, "/hop1"), (0, "/hop2")] {
        let proxy = Proxy {
            http_max_redirects: max_redirects,
            ..Proxy::new()
        };
        let err = build_client(&proxy, &HttpMethods::GET)
            .get(format!("http://127.0.0.1:{port}{path}"))
            .send()
            .await
            .unwrap_err();
        assert!(matches!(
            Chain::new(&err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
            Some(DuringRequestInspectionErrors::MaxRedirectsExceeded { max_redirects: actual })
                if *actual == max_redirects
        ));
    }
}

#[tokio::test]
async fn test_redirect_policy_inspects_each_hop_url_and_ip_literal() {
    let port = spawn_redirect_test_server().await;

    let mut proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    proxy.deny_ports = Some(vec![9999]);

    let host_err = build_client(&proxy, &HttpMethods::GET)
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

    let port_err = build_client(&proxy, &HttpMethods::GET)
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

    let hostname_deny = build_proxy_with_hosts(None, Some(vec!["internal.example.test"]));
    let resolver = build_offline_resolver("10.0.0.5 internal.example.test\n");
    let host_policy = Arc::new(
        ResolvedHostPolicy::from_config_hosts(
            hostname_deny.allow_hosts.as_deref(),
            hostname_deny.deny_hosts.as_deref(),
            &resolver,
        )
        .await
        .unwrap(),
    );
    let client = reqwest::Client::builder()
        .redirect(build_reqwest_redirect_policy(
            &hostname_deny,
            host_policy,
            &HttpMethods::GET,
        ))
        .build()
        .unwrap();
    let ip_err = client
        .get(format!("http://127.0.0.1:{port}/to-denied-host"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(
        Chain::new(&ip_err).find_map(|e| e.downcast_ref::<DuringRequestInspectionErrors>()),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::from_str("10.0.0.5").unwrap()
    ));
}

#[tokio::test]
async fn test_redirect_policy_tracks_http_method_across_hops() {
    let port = spawn_redirect_test_server().await;

    let post_only = Proxy {
        http_allow_methods: Some(vec![HttpMethods::POST]),
        ..Proxy::new()
    };
    for path in ["/redir-302", "/hop-307-then-302"] {
        let err = build_client(&post_only, &HttpMethods::POST)
            .post(format!("http://127.0.0.1:{port}{path}"))
            .send()
            .await
            .unwrap_err();
        assert_eq!(
            Chain::new(&err).find_map(|e| e.downcast_ref::<BeforeRequestInspectionErrors>()),
            Some(&BeforeRequestInspectionErrors::HttpMethodNotAllowed {
                requested_method: HttpMethods::GET,
            })
        );
    }

    let get_only = Proxy {
        http_allow_methods: Some(vec![HttpMethods::GET]),
        ..Proxy::new()
    };
    let resp = build_client(&get_only, &HttpMethods::POST)
        .post(format!("http://127.0.0.1:{port}/hop-302-then-307"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "final:GET");
}
