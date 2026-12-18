use crate::config_file::PanierConfig;
use crate::dns::build_hickory_resolver;
use crate::http_errors::PanierHttpJsonError;
use crate::request_handler::on_proxy_request;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::{any, get};
use axum::{Json, Router};
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::sync::Arc;
use tokio::signal;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<PanierConfig>,
    pub resolver: Arc<Resolver<TokioRuntimeProvider>>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/proxy/{proxy_name}", any(on_proxy_request))
        .route("/health", get(health))
        .fallback(any(any_not_found))
        .with_state(state)
}

pub async fn start_server(config: &PanierConfig) -> Result<(), Box<dyn std::error::Error>> {
    // build our application with a route
    let app = build_router(AppState {
        config: Arc::new(config.clone()),
        resolver: Arc::new(build_hickory_resolver()?),
    });

    let listener = tokio::net::TcpListener::bind(config.listen.to_str()).await?;
    tracing::info!("Listening on {}", config.listen.to_str());

    axum::serve(listener, app)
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

async fn health() -> (StatusCode, Json<HealthResponse>) {
    let request_id = Uuid::now_v7();
    let span = tracing::error_span!("health_request", req_id = %request_id);
    tracing::info!(parent: &span, "health request received");

    (StatusCode::OK, Json(HealthResponse { ok: true }))
}

async fn any_not_found(request: Request) -> (StatusCode, Json<PanierHttpJsonError>) {
    let request_id = Uuid::now_v7();
    let span = tracing::error_span!("any_not_found_handler", req_id = %request_id);
    tracing::warn!(parent: &span, "Requested path `{request_url}` not found.", request_url = request.uri());

    (
        StatusCode::NOT_FOUND,
        Json(PanierHttpJsonError::new(Some("Not found.".to_string()))),
    )
}
