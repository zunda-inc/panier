use crate::config_file::Proxy;
use crate::during_request_inspection::check_is_allowed_ip_address_and_host;
use hickory_resolver::Resolver;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;

struct PanierReqwestDnsResolverInner {
    proxy: Proxy,
    // To avoid causing TOCTOU vulnerabilities, we use a shared HashMap to cache resolved hosts.
    resolved_hosts: Mutex<HashMap<String, LookupIp>>,
    // Shared resolver
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
}

pub struct PanierReqwestDnsResolver {
    inner: Arc<PanierReqwestDnsResolverInner>,
}

impl PanierReqwestDnsResolver {
    pub fn new(proxy: &Proxy, resolver: Arc<Resolver<TokioRuntimeProvider>>) -> Self {
        Self {
            inner: Arc::new(PanierReqwestDnsResolverInner {
                proxy: proxy.clone(),
                resolved_hosts: Mutex::new(HashMap::new()),
                resolver,
            }),
        }
    }
}

impl Resolve for PanierReqwestDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let inner = self.inner.clone();

        Box::pin(async move {
            let resolved_results = inner.resolver.lookup_ip(name.as_str()).await?;

            {
                let mut resolved_hosts = inner.resolved_hosts.lock().await;
                // Trade-off: `name` is passed so matching `allow_hosts` wildcards can skip allow-list IP checks (while `deny_hosts` IPs still apply).
                check_is_allowed_ip_address_and_host(
                    &inner.proxy,
                    name.as_str(),
                    &resolved_results,
                    &inner.resolver,
                    &mut resolved_hosts,
                )
                .await?;
            }

            let addrs: Addrs = Box::new(
                resolved_results
                    .iter()
                    .map(|ip| SocketAddr::new(ip, 0))
                    .collect::<Vec<_>>()
                    .into_iter(),
            );

            Ok(addrs)
        })
    }
}
