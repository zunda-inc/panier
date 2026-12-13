use crate::config_host::{
    ConfigHost, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress,
};
use hickory_resolver::Resolver;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ResolvedHostPolicyError {
    #[error("Failed to lookup host {host}. Inner error: {inner_error}")]
    FailedToLookupHost { host: String, inner_error: NetError },
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ResolvedConfigHostName {
    host: ConfigHostName,
    ip_addresses: Vec<IpAddr>,
}

impl ResolvedConfigHostName {
    pub fn new(host: ConfigHostName, ip_addresses: Vec<IpAddr>) -> Self {
        Self { host, ip_addresses }
    }

    pub async fn resolve(
        host: ConfigHostName,
        resolver: &Resolver<TokioRuntimeProvider>,
    ) -> Result<Self, ResolvedHostPolicyError> {
        let lookup = resolver.lookup_ip(host.as_str()).await.map_err(|e| {
            ResolvedHostPolicyError::FailedToLookupHost {
                host: host.as_string(),
                inner_error: e,
            }
        })?;
        let ip_addresses = lookup.iter().collect();

        Ok(Self { host, ip_addresses })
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
    pub async fn resolve(
        config_host: &ConfigHost,
        resolver: &Resolver<TokioRuntimeProvider>,
    ) -> Result<Self, ResolvedHostPolicyError> {
        match config_host {
            ConfigHost::IpAddress(ip) => Ok(Self::IpAddress(*ip)),
            ConfigHost::HostName(host_name) => Ok(Self::HostName(
                ResolvedConfigHostName::resolve(host_name.clone(), resolver).await?,
            )),
            ConfigHost::HostNamePattern(pattern) => Ok(Self::HostNamePattern(pattern.clone())),
        }
    }
}

#[derive(Debug, PartialEq, Clone, Default)]
pub struct ResolvedHostPolicy {
    pub deny_hosts: Option<Vec<ResolvedConfigHost>>,
    pub allow_hosts: Option<Vec<ResolvedConfigHost>>,
}

impl ResolvedHostPolicy {
    pub async fn resolve(
        allow_hosts: Option<&[ConfigHost]>,
        deny_hosts: Option<&[ConfigHost]>,
        resolver: &Resolver<TokioRuntimeProvider>,
    ) -> Result<Self, ResolvedHostPolicyError> {
        let mut cache = HashMap::new();

        let allow_hosts = match allow_hosts {
            Some(hosts) => Some(Self::resolve_list(hosts, resolver, &mut cache).await?),
            None => None,
        };

        let deny_hosts = match deny_hosts {
            Some(hosts) => Some(Self::resolve_list(hosts, resolver, &mut cache).await?),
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
        cache: &mut HashMap<String, Vec<IpAddr>>,
    ) -> Result<Vec<ResolvedConfigHost>, ResolvedHostPolicyError> {
        let mut resolved = Vec::with_capacity(hosts.len());
        for host in hosts {
            let item = match host {
                ConfigHost::HostName(host_name) => {
                    let key = host_name.as_str().to_ascii_lowercase();
                    let ips = if let Some(cached_ips) = cache.get(&key) {
                        cached_ips.clone()
                    } else {
                        let resolved_host =
                            ResolvedConfigHostName::resolve(host_name.clone(), resolver).await?;
                        let ips = resolved_host.ip_addresses().to_vec();
                        cache.insert(key, ips.clone());
                        ips
                    };
                    ResolvedConfigHost::HostName(ResolvedConfigHostName::new(
                        host_name.clone(),
                        ips,
                    ))
                }
                other => ResolvedConfigHost::resolve(other, resolver).await?,
            };
            resolved.push(item);
        }
        Ok(resolved)
    }
}
