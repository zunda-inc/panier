mod common;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use common::{proxy_url, spawn_panier_server};
use panier::config_file::Proxy;
use std::collections::HashMap;
use tokio::net::TcpListener;

const HOSTS_CONF: &str = "127.0.0.1 origin.example.test\n";

// Alone in this file: it sets a process-wide environment variable.
#[tokio::test]
async fn test_proxy_ignores_system_proxy_environment_variables() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let forward_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward_proxy_port = forward_proxy_listener.local_addr().unwrap().port();

    // SAFETY: No other thread touches the environment yet.
    unsafe {
        std::env::set_var(
            "HTTP_PROXY",
            format!("http://127.0.0.1:{forward_proxy_port}"),
        );
    }

    tokio::spawn(async move {
        let app = Router::new().route("/", get(|| async { "from origin" }));
        axum::serve(origin_listener, app).await.unwrap();
    });
    tokio::spawn(async move {
        let app =
            Router::new().fallback(|| async { (StatusCode::IM_A_TEAPOT, "from forward proxy") });
        axum::serve(forward_proxy_listener, app).await.unwrap();
    });

    let panier_port = spawn_panier_server(
        HashMap::from([("default".to_string(), Proxy::new())]),
        HOSTS_CONF,
    )
    .await;

    // The test client must not use the proxy either.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(proxy_url(
            panier_port,
            "default",
            &format!("http://origin.example.test:{origin_port}/"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "from origin");
}
