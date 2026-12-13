use crate::during_request_inspection::check_is_allowed_ip_address_and_host;
use crate::resolved_host_policy::ResolvedHostPolicy;
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

struct PanierReqwestDnsResolverInner {
    host_policy: Arc<ResolvedHostPolicy>,
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
}

pub struct PanierReqwestDnsResolver {
    inner: Arc<PanierReqwestDnsResolverInner>,
}

impl PanierReqwestDnsResolver {
    pub fn new(
        host_policy: Arc<ResolvedHostPolicy>,
        resolver: Arc<Resolver<TokioRuntimeProvider>>,
    ) -> Self {
        Self {
            inner: Arc::new(PanierReqwestDnsResolverInner {
                host_policy,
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
            let target_ips: Vec<IpAddr> = resolved_results.iter().collect();

            // Trade-off: `name` is passed so matching `allow_hosts` wildcards can skip allow-list IP checks (while `deny_hosts` IPs still apply).
            check_is_allowed_ip_address_and_host(&inner.host_policy, name.as_str(), &target_ips)?;

            let addrs: Addrs = Box::new(target_ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));

            Ok(addrs)
        })
    }
}
