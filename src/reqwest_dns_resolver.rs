use crate::config_file::HttpMethods;
use crate::during_request_inspection::filter_allowed_ip_addresses_and_host;
use crate::resolved_host_policy::ResolvedHostPolicy;
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

pub(crate) struct ActiveProxyRequestContext {
    pub host_policy: Arc<ResolvedHostPolicy>,
    pub request_method: Mutex<HttpMethods>,
}

tokio::task_local! {
    static ACTIVE_REQUEST_CONTEXT: Arc<ActiveProxyRequestContext>;
}

pub(crate) async fn with_active_request_context<F>(
    host_policy: Arc<ResolvedHostPolicy>,
    initial_request_method: HttpMethods,
    fut: F,
) -> F::Output
where
    F: Future,
{
    let ctx = Arc::new(ActiveProxyRequestContext {
        host_policy,
        request_method: Mutex::new(initial_request_method),
    });
    ACTIVE_REQUEST_CONTEXT.scope(ctx, fut).await
}

pub(crate) fn current_active_request_context() -> Option<Arc<ActiveProxyRequestContext>> {
    ACTIVE_REQUEST_CONTEXT.try_with(Arc::clone).ok()
}

struct PanierReqwestDnsResolverInner {
    host_policy: Option<Arc<ResolvedHostPolicy>>,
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
                host_policy: Some(host_policy),
                resolver,
            }),
        }
    }

    pub fn new_shared(resolver: Arc<Resolver<TokioRuntimeProvider>>) -> Self {
        Self {
            inner: Arc::new(PanierReqwestDnsResolverInner {
                host_policy: None,
                resolver,
            }),
        }
    }
}

impl Resolve for PanierReqwestDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let inner = self.inner.clone();
        // Capture task-local `host_policy` synchronously in case hyper polls remaining connect work in a background task.
        let host_policy = inner
            .host_policy
            .clone()
            .or_else(|| current_active_request_context().map(|ctx| ctx.host_policy.clone()));

        Box::pin(async move {
            let host_policy = host_policy
                .ok_or_else(|| std::io::Error::other("missing active proxy request host policy"))?;

            // Reuse pre-resolved IPs for configured hostnames to avoid duplicate lookups and round-robin mismatches.
            let target_ips: Vec<IpAddr> = match host_policy.resolved_ips_for_host(name.as_str()) {
                Some(pre_resolved_ips) => pre_resolved_ips.to_vec(),
                None => inner
                    .resolver
                    .lookup_ip(name.as_str())
                    .await?
                    .iter()
                    .collect(),
            };

            // Trade-off: `name` is passed so matching `allow_hosts` wildcards can skip allow-list IP checks (while `deny_hosts` IPs still apply).
            let allowed_ips =
                filter_allowed_ip_addresses_and_host(&host_policy, name.as_str(), &target_ips)?;

            let addrs: Addrs = Box::new(allowed_ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));

            Ok(addrs)
        })
    }
}
