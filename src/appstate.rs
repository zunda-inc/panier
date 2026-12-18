use crate::config_file::PanierConfig;
use crate::dns::build_hickory_resolver;
use axum_client_addr::{
    ClientIpConfig, ClientIpConfigBuildError, ClientIpConfigSource, TrustedProxyRule,
};
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<PanierConfig>,
    pub resolver: Arc<Resolver<TokioRuntimeProvider>>,
    pub client_ip_config: Arc<ClientIpConfig>,
}

impl ClientIpConfigSource for AppState {
    fn client_ip_config(&self) -> &ClientIpConfig {
        &self.client_ip_config
    }
}

pub fn build_client_ip_config(
    config: &PanierConfig,
) -> Result<ClientIpConfig, ClientIpConfigBuildError> {
    let cidrs = config.trusted_proxies.clone();
    let proxies = cidrs
        .iter()
        .map(|cidr| TrustedProxyRule::new(cidr.clone()))
        .collect::<Vec<_>>();

    ClientIpConfig::builder()
        .trusted_proxies()
        .proxies(proxies)
        .build()
}

pub fn build_app_state_from_config(
    config: &PanierConfig,
) -> Result<AppState, Box<dyn std::error::Error>> {
    Ok(AppState {
        config: Arc::new(config.clone()),
        resolver: Arc::new(build_hickory_resolver()?),
        client_ip_config: Arc::new(build_client_ip_config(config)?),
    })
}
