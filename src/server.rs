use crate::appstate::{AppState, build_app_state_from_config};
use crate::config_file::PanierConfig;
use crate::http_errors::{create_panier_error_header, PanierHttpJsonError};
use crate::request_handler::on_proxy_request;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use axum_client_addr::ClientIp;
use std::net::SocketAddr;
use tokio::signal;
use uuid::Uuid;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/proxy/{proxy_name}", any(on_proxy_request))
        .route("/health", get(health))
        .fallback(any(any_not_found))
        .with_state(state)
}

pub async fn start_server(config: &PanierConfig) -> Result<(), Box<dyn std::error::Error>> {
    // build our application with a route
    let app = build_router(build_app_state_from_config(config)?);

    let listener = tokio::net::TcpListener::bind(config.listen.to_str()).await?;
    tracing::info!(listen = %config.listen.to_str(), "Listening");

    // `ClientIp` needs the socket peer address from `ConnectInfo`.
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[derive(serde::Serialize)]
pub struct HealthResponse {
    pub ok: bool,
}

async fn health(client_ip: ClientIp) -> (StatusCode, Json<HealthResponse>) {
    let request_id = Uuid::now_v7();
    let span = tracing::error_span!("health_request", req_id = %request_id, %client_ip);
    tracing::info!(parent: &span, "health request received");

    (StatusCode::OK, Json(HealthResponse { ok: true }))
}

async fn any_not_found(client_ip: ClientIp, request: Request) -> Response {
    let request_id = Uuid::now_v7();
    let span = tracing::error_span!("any_not_found_handler", req_id = %request_id, %client_ip);
    tracing::warn!(parent: &span, request_url = %request.uri(), "Requested path not found.");

    (
        StatusCode::NOT_FOUND,
        create_panier_error_header(),
        Json(PanierHttpJsonError::new(Some("Not found.".to_string()))),
    )
        .into_response()
}
