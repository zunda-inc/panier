use crate::config_file::Proxy;
use crate::config_host::{
    ConfigHost, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress,
};
use crate::during_request_inspection::DuringRequestInspectionErrors;
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ResolvedConfigHostName {
    host: ConfigHostName,
    ip_addresses: Vec<IpAddr>,
}

impl ResolvedConfigHostName {
    pub fn new(host: ConfigHostName, ip_addresses: Vec<IpAddr>) -> Self {
        Self { host, ip_addresses }
    }

    pub fn host(&self) -> &ConfigHostName {
        &self.host
    }

    pub fn ip_addresses(&self) -> &[IpAddr] {
        &self.ip_addresses
    }

    pub fn is_ip_address_matches(&self, ip_address: IpAddr) -> bool {
        let target = ip_address.to_canonical();
        self.ip_addresses
            .iter()
            .any(|resolved_ip| resolved_ip.to_canonical() == target)
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum ResolvedConfigHost {
    IpAddress(ConfigIpAddress),
    HostName(ResolvedConfigHostName),
    HostNamePattern(ConfigHostNamePattern),
}

impl ResolvedConfigHost {
    pub async fn resolve_from_config_host(
        config_host: &ConfigHost,
        resolver: &Resolver<TokioRuntimeProvider>,
        resolved_cache: &mut HashMap<String, Vec<IpAddr>>,
    ) -> Result<Self, DuringRequestInspectionErrors> {
        match config_host {
            ConfigHost::IpAddress(ip) => Ok(Self::IpAddress(*ip)),
            ConfigHost::HostNamePattern(pattern) => Ok(Self::HostNamePattern(pattern.clone())),
            ConfigHost::HostName(host_name) => {
                let host_key = host_name.as_str().to_ascii_lowercase();
                // Reuse already-resolved IPs within the same request to avoid TOCTOU and duplicate queries.
                let ip_addresses = if let Some(cached) = resolved_cache.get(&host_key) {
                    cached.clone()
                } else {
                    let lookup = resolver.lookup_ip(host_name.as_str()).await.map_err(|e| {
                        DuringRequestInspectionErrors::FailedToLookupHost {
                            host: host_name.as_string(),
                            inner_error: e,
                        }
                    })?;
                    let ips: Vec<IpAddr> = lookup.iter().collect();
                    resolved_cache.insert(host_key, ips.clone());
                    ips
                };

                Ok(Self::HostName(ResolvedConfigHostName::new(
                    host_name.clone(),
                    ip_addresses,
                )))
            }
        }
    }

    pub fn is_ip_address_matches(&self, ip_address: IpAddr) -> bool {
        match self {
            Self::IpAddress(config_ip) => config_ip.is_ip_address_in_range(ip_address),
            Self::HostName(resolved_host_name) => {
                resolved_host_name.is_ip_address_matches(ip_address)
            }
            // Trade-off: Wildcard patterns cannot be pre-resolved to IPs and are matched by hostname only via `is_hostname_pattern_matches`.
            Self::HostNamePattern(_) => false,
        }
    }

    pub fn is_hostname_pattern_matches(&self, hostname: impl AsRef<str>) -> bool {
        match self {
            Self::HostNamePattern(pattern) => pattern.is_host_name_pattern_matches(hostname),
            _ => false,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Default)]
pub struct ResolvedHostPolicy {
    pub deny_hosts: Option<Vec<ResolvedConfigHost>>,
    pub allow_hosts: Option<Vec<ResolvedConfigHost>>,
}

impl ResolvedHostPolicy {
    pub async fn resolve_from_proxy(
        proxy: &Proxy,
        resolver: &Resolver<TokioRuntimeProvider>,
    ) -> Result<Self, DuringRequestInspectionErrors> {
        let mut resolved_cache = HashMap::new();

        let allow_hosts = match &proxy.allow_hosts {
            Some(hosts) => Some(Self::resolve_list(hosts, resolver, &mut resolved_cache).await?),
            None => None,
        };

        let deny_hosts = match &proxy.deny_hosts {
            Some(hosts) => Some(Self::resolve_list(hosts, resolver, &mut resolved_cache).await?),
            None => None,
        };

        Ok(Self {
            deny_hosts,
            allow_hosts,
        })
    }

    async fn resolve_list(
        hosts: &[ConfigHost],
        resolver: &Resolver<TokioRuntimeProvider>,
        resolved_cache: &mut HashMap<String, Vec<IpAddr>>,
    ) -> Result<Vec<ResolvedConfigHost>, DuringRequestInspectionErrors> {
        let mut resolved = Vec::with_capacity(hosts.len());
        for host in hosts {
            resolved.push(
                ResolvedConfigHost::resolve_from_config_host(host, resolver, resolved_cache)
                    .await?,
            );
        }
        Ok(resolved)
    }
}
