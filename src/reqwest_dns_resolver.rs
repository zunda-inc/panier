use crate::during_request_inspection::check_is_allowed_ip_address_and_host;
use crate::resolved_host_policy::ResolvedHostPolicy;
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tracing::{Instrument, Span};

struct PanierReqwestDnsResolverInner {
    host_policy: Arc<ResolvedHostPolicy>,
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
    span: Span,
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
                span: Span::current(),
            }),
        }
    }
}

impl Resolve for PanierReqwestDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let inner = self.inner.clone();
        let span = inner.span.clone();

        Box::pin(
            async move {
                // Reuse pre-resolved IPs for configured hostnames to avoid duplicate lookups and round-robin mismatches.
                let target_ips: Vec<IpAddr> =
                    match inner.host_policy.resolved_ips_for_host(name.as_str()) {
                        Some(pre_resolved_ips) => pre_resolved_ips.to_vec(),
                        None => inner
                            .resolver
                            .lookup_ip(name.as_str())
                            .await?
                            .iter()
                            .collect(),
                    };

                // Trade-off: `name` is passed so matching `allow_hosts` wildcards can skip allow-list IP checks (while `deny_hosts` IPs still apply).
                check_is_allowed_ip_address_and_host(
                    &inner.host_policy,
                    name.as_str(),
                    &target_ips,
                )?;

                let addrs: Addrs =
                    Box::new(target_ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));

                Ok(addrs)
            }
            .instrument(span),
        )
    }
}
