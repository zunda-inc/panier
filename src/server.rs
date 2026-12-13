use crate::config_file::{PanierConfig, Proxy};
use crate::dns::build_hickory_resolver;
use crate::http_errors::PanierHttpJsonError;
use crate::request_handler::on_proxy_request;
use crate::reqwest_dns_resolver::PanierReqwestDnsResolver;
use crate::reqwest_redirect_policy::build_shared_reqwest_redirect_policy;
use axum::http::StatusCode;
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use log::info;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) type ProxyClients = Arc<HashMap<String, reqwest::Client>>;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<PanierConfig>,
    pub resolver: Arc<Resolver<TokioRuntimeProvider>>,
}

pub(crate) fn build_proxy_client(
    proxy: &Proxy,
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
) -> reqwest::Client {
    let should_decompress = proxy.http_response_validate_content.is_some();
    reqwest::Client::builder()
        .dns_resolver(PanierReqwestDnsResolver::new_shared(resolver))
        .redirect(build_shared_reqwest_redirect_policy(proxy))
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .read_timeout(DEFAULT_READ_TIMEOUT)
        .timeout(DEFAULT_REQUEST_TIMEOUT)
        .gzip(should_decompress)
        .brotli(should_decompress)
        .zstd(should_decompress)
        .deflate(should_decompress)
        .build()
        .expect("failed to build upstream HTTP client")
}

pub fn build_router(state: AppState) -> Router {
    let clients: ProxyClients = Arc::new(
        state
            .config
            .proxies
            .iter()
            .map(|(name, proxy)| {
                (
                    name.clone(),
                    build_proxy_client(proxy, state.resolver.clone()),
                )
            })
            .collect(),
    );

    Router::new()
        .route("/proxy/{proxy_name}", any(on_proxy_request))
        .route("/health", get(health))
        .fallback(any(any_not_found))
        .layer(Extension(clients))
        .with_state(state)
}

pub async fn start_server(config: &PanierConfig) -> Result<(), Box<dyn std::error::Error>> {
    config.validate()?;

    // build our application with a route
    let app = build_router(AppState {
        config: Arc::new(config.clone()),
        resolver: Arc::new(build_hickory_resolver()?),
    });

    let listen_addr = config.listen.to_str();
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    info!("Listening on {}", listen_addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    info!("Shutdown signal received, stopping server gracefully.");
}

#[derive(serde::Serialize)]
pub struct HealthResponse {
    pub ok: bool,
}

async fn health() -> (StatusCode, Json<HealthResponse>) {
    (StatusCode::OK, Json(HealthResponse { ok: true }))
}

async fn any_not_found() -> (StatusCode, Json<PanierHttpJsonError>) {
    (
        StatusCode::NOT_FOUND,
        Json(PanierHttpJsonError::new(Some("Not found.".to_string()))),
    )
}
