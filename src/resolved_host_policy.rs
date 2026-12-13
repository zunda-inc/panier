use crate::config_host::{ConfigHost, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress};
use futures_util::future::join_all;
use hickory_resolver::Resolver;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use log::{debug, warn};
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

#[derive(Debug, PartialEq, Clone, Default)]
pub struct ResolvedHostPolicy {
    pub deny_hosts: Option<Vec<ResolvedConfigHost>>,
    pub allow_hosts: Option<Vec<ResolvedConfigHost>>,
}

impl ResolvedHostPolicy {
    pub async fn from_config_hosts(
        allow_hosts: Option<&[ConfigHost]>,
        deny_hosts: Option<&[ConfigHost]>,
        resolver: &Resolver<TokioRuntimeProvider>,
    ) -> Result<Self, ResolvedHostPolicyError> {
        let mut unique_hosts: Vec<(String, ConfigHostName, bool)> = Vec::new();
        let mut index_by_key: HashMap<String, usize> = HashMap::new();

        for (hosts, is_deny) in [(allow_hosts, false), (deny_hosts, true)] {
            for host in hosts.into_iter().flatten() {
                if let ConfigHost::HostName(host_name) = host {
                    let key = host_name.as_str().to_ascii_lowercase();
                    if let Some(&idx) = index_by_key.get(&key) {
                        unique_hosts[idx].2 |= is_deny;
                    } else {
                        index_by_key.insert(key.clone(), unique_hosts.len());
                        unique_hosts.push((key, host_name.clone(), is_deny));
                    }
                }
            }
        }

        let resolved_ips = resolve_unique_host_names(unique_hosts, resolver).await?;

        Ok(Self {
            allow_hosts: allow_hosts.map(|hosts| build_resolved_config_hosts(hosts, &resolved_ips)),
            deny_hosts: deny_hosts.map(|hosts| build_resolved_config_hosts(hosts, &resolved_ips)),
        })
    }

    pub fn resolved_ips_for_host(&self, hostname: impl AsRef<str>) -> Option<&[IpAddr]> {
        let hostname = hostname.as_ref();

        self.allow_hosts
            .iter()
            .flatten()
            .chain(self.deny_hosts.iter().flatten())
            .find_map(|host| match host {
                ResolvedConfigHost::HostName(resolved_host)
                    if resolved_host.host().is_host_matches(hostname)
                        && !resolved_host.ip_addresses().is_empty() =>
                {
                    Some(resolved_host.ip_addresses())
                }
                _ => None,
            })
    }
}

async fn resolve_unique_host_names(
    unique_hosts: Vec<(String, ConfigHostName, bool)>,
    resolver: &Resolver<TokioRuntimeProvider>,
) -> Result<HashMap<String, Vec<IpAddr>>, ResolvedHostPolicyError> {
    let lookups = join_all(unique_hosts.into_iter().map(
        |(key, host_name, is_in_deny)| async move {
            let result = ResolvedConfigHostName::resolve(host_name, resolver).await;
            (key, is_in_deny, result)
        },
    ))
    .await;

    let mut resolved_ips = HashMap::with_capacity(lookups.len());

    for (key, is_in_deny, result) in lookups {
        match result {
            Ok(resolved) => {
                resolved_ips.insert(key, resolved.ip_addresses);
            }
            Err(ResolvedHostPolicyError::FailedToLookupHost { host, inner_error }) => {
                if inner_error.is_no_records_found() {
                    debug!(
                        "Configured host `{}` has no DNS records ({}); treating as empty IP set",
                        host, inner_error
                    );
                    resolved_ips.insert(key, Vec::new());
                } else if !is_in_deny {
                    warn!(
                        "Failed to resolve configured allow_hosts entry `{}` ({}); treating as empty IP set",
                        host, inner_error
                    );
                    resolved_ips.insert(key, Vec::new());
                } else {
                    return Err(ResolvedHostPolicyError::FailedToLookupHost { host, inner_error });
                }
            }
        }
    }

    Ok(resolved_ips)
}

fn build_resolved_config_hosts(
    hosts: &[ConfigHost],
    resolved_ips: &HashMap<String, Vec<IpAddr>>,
) -> Vec<ResolvedConfigHost> {
    hosts
        .iter()
        .map(|host| match host {
            ConfigHost::IpAddress(ip) => ResolvedConfigHost::IpAddress(*ip),
            ConfigHost::HostNamePattern(pattern) => {
                ResolvedConfigHost::HostNamePattern(pattern.clone())
            }
            ConfigHost::HostName(host_name) => {
                let key = host_name.as_str().to_ascii_lowercase();
                let ips = resolved_ips.get(&key).cloned().unwrap_or_default();
                ResolvedConfigHost::HostName(ResolvedConfigHostName::new(host_name.clone(), ips))
            }
        })
        .collect()
}
