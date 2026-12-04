use crate::config_file::PanierConfig;
use crate::request_handler::on_proxy_request;
use axum::Router;
use axum::http::StatusCode;
use axum::routing::{any, get};

pub async fn start_server(config: &PanierConfig) -> Result<(), Box<dyn std::error::Error>> {
    // initialize tracing
    tracing_subscriber::fmt::init();

    // build our application with a route
    let app = Router::new()
        .route("/proxy/{proxy_name}", any(on_proxy_request))
        .route("/health", get(health));

    let listener = tokio::net::TcpListener::bind(config.listen.to_str()).await?;

    axum::serve(listener, app).await?;

    Ok(())
}

async fn health() -> (StatusCode, &'static str) {
    (StatusCode::OK, "OK")
}
