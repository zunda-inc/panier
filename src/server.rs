use crate::config_file::{PanierConfig, Proxy};
use crate::dns::build_hickory_resolver;
use crate::http_errors::PanierHttpJsonError;
use crate::request_handler::on_proxy_request;
use crate::reqwest_dns_resolver::PanierReqwestDnsResolver;
use axum::http::StatusCode;
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use log::info;
use reqwest::dns::{Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub(crate) type ProxyClients = Arc<HashMap<String, reqwest::Client>>;

tokio::task_local! {
    pub(crate) static REQUEST_POLICY: (PanierReqwestDnsResolver, Policy);
}

struct TaskLocalDnsResolver;

impl Resolve for TaskLocalDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        // Invoked synchronously on the request task before hyper spawns any background pool work.
        match REQUEST_POLICY.try_with(|(dns, _)| dns.resolve(name)) {
            Ok(fut) => fut,
            Err(_) => Box::pin(async { Err(std::io::Error::other("missing request policy").into()) }),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<PanierConfig>,
    pub resolver: Arc<Resolver<TokioRuntimeProvider>>,
}

fn build_proxy_client(proxy: &Proxy) -> reqwest::Client {
    let should_decompress = proxy.http_response_validate_content.is_some();
    reqwest::Client::builder()
        .dns_resolver(TaskLocalDnsResolver)
        .redirect(Policy::custom(|attempt| {
            match REQUEST_POLICY.try_with(|(_, policy)| policy.redirect(attempt)) {
                Ok(action) => action,
                Err(_) => panic!("redirect policy evaluated outside REQUEST_POLICY scope"),
            }
        }))
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(60))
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
            .map(|(name, proxy)| (name.clone(), build_proxy_client(proxy)))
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
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    #[cfg(unix)]
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;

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
