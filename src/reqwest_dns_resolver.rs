use crate::config_file::Proxy;
use crate::during_request_inspection::check_is_allowed_ip_address;
use hickory_resolver::Resolver;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Name, Resolve, Resolving};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

pub struct PanierReqwestDnsResolver<'a> {
    proxy: Proxy,
    // To avoid causing TOCTOU vulnerabilities, we use a shared HashMap to cache resolved hosts.
    resolved_hosts: HashMap<String, LookupIp>,
    resolver: &'a Resolver<TokioRuntimeProvider>,
}

impl Resolve for PanierReqwestDnsResolver<'_> {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async {
            let resolved_results = self.resolver.lookup_ip(name.as_str()).await?;

            check_is_allowed_ip_address(
                &self.proxy,
                &resolved_results,
                self.resolver,
                &mut self.resolved_hosts,
            )?;

            Ok(Box::new(
                resolved_results
                    .iter()
                    .map(|ip| SocketAddr::new(ip, 0))
                    .collect::<Vec<_>>(),
            ))
        })
    }
}
