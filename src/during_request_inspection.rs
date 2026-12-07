use crate::config_file::Proxy;
use crate::config_host::{ConfigHost, ConfigHostName};
use hickory_resolver::Resolver;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum DuringRequestInspectionErrors {
    #[error("IP address {ip_address} is not allowed")]
    IPAddressNotAllowed { ip_address: IpAddr },
    #[error("Failed to lookup host {host}. Inner error: {inner_error}")]
    FailedToLookupHost { host: String, inner_error: NetError },
}

pub async fn check_is_allowed_ip_address(
    proxy: &Proxy,
    target_resolved_results: &LookupIp,
    resolver: &Resolver<TokioRuntimeProvider>,
    resolved_hosts: &mut HashMap<String, LookupIp>,
) -> Result<(), DuringRequestInspectionErrors> {
    let allow_hosts = &proxy.allow_hosts;
    let deny_hosts = &proxy.deny_hosts;

    let mut resolve_list = allow_hosts.as_ref().unwrap_or(&vec![]).clone();
    resolve_list.append(&mut deny_hosts.as_ref().unwrap_or(&vec![]).clone());

    for x in resolve_list {
        match x {
            ConfigHost::HostName(config_host) => {
                // Don't resolve if already resolved(Will cause TOCTOU)
                if resolved_hosts.contains_key(config_host.as_str()) {
                    continue;
                }

                let resolved_ips = config_host.lookup_ip(resolver).await?;
                resolved_hosts.insert(config_host.as_string(), resolved_ips);
            }
            _ => {}
        }
    }

    match deny_hosts {
        Some(deny_hosts) => {
            // target_resolved_resultsの結果の一つでもdeny_hostsに入っていれば拒否する
        }
        None => {}
    };

    match allow_hosts {
        Some(allow_hosts) => {
            // target_resolved_resultsの結果全てがallow_hostsに入ってなければ許可しない
        }
        None => {}
    }

    Ok(())
}

impl ConfigHostName {
    async fn lookup_ip(
        &self,
        resolver: &Resolver<TokioRuntimeProvider>,
    ) -> Result<LookupIp, DuringRequestInspectionErrors> {
        Ok(resolver.lookup_ip(self.as_str()).await.map_err(|e| {
            DuringRequestInspectionErrors::FailedToLookupHost {
                host: self.as_string(),
                inner_error: e,
            }
        })?)
    }
}
