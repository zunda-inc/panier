use crate::before_request_inspection::{
    BeforeRequestInspectionErrors, check_is_allowed_http_methods,
};
use crate::config_file::{HttpMethods, Proxy};
use crate::config_host::{ConfigHost, ConfigHostName};
use hickory_resolver::Resolver;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::StatusCode;
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum DuringRequestInspectionErrors {
    #[error("IP address {ip_address} is not allowed")]
    IPAddressNotAllowed { ip_address: IpAddr },
    #[error("Hostname {hostname} is not allowed")]
    HostnameNotAllowed { hostname: String },
    #[error("Failed to lookup host {host}. Inner error: {inner_error}")]
    FailedToLookupHost { host: String, inner_error: NetError },
    #[error("Redirect count exceeds maximum allowed redirects {max_redirects}")]
    MaxRedirectsExceeded { max_redirects: u32 },
    #[error("Request body size exceeds limit {max_size_bytes}")]
    RequestBodyLimitExceeded { max_size_bytes: u64 },
}

pub async fn check_is_allowed_ip_address_and_host(
    proxy: &Proxy,
    hostname: impl Into<String>,
    target_resolved_results: &LookupIp,
    resolver: &Resolver<TokioRuntimeProvider>,
    resolved_hosts: &mut HashMap<String, LookupIp>,
) -> Result<(), DuringRequestInspectionErrors> {
    let hostname = hostname.into();
    let allow_hosts = &proxy.allow_hosts;
    let deny_hosts = &proxy.deny_hosts;

    let mut resolve_list = allow_hosts.as_ref().unwrap_or(&vec![]).clone();
    resolve_list.append(&mut deny_hosts.as_ref().unwrap_or(&vec![]).clone());

    for x in resolve_list {
        match x {
            ConfigHost::HostName(config_host) => {
                let host_key = config_host.as_str().to_ascii_lowercase();
                // Don't resolve if already resolved(Will cause TOCTOU)
                if resolved_hosts.contains_key(&host_key) {
                    continue;
                }

                let resolved_ips = config_host.lookup_ip(resolver).await?;
                resolved_hosts.insert(host_key, resolved_ips);
            }
            _ => {}
        }
    }

    if let Some(deny_hosts) = deny_hosts {
        // Trade-off: Wildcard patterns cannot be pre-resolved to IPs, so `deny_hosts` patterns match only the hostname string.
        if is_hostname_pattern_matched_in_config_hosts(&hostname, deny_hosts) {
            return Err(DuringRequestInspectionErrors::HostnameNotAllowed {
                hostname: hostname.clone(),
            });
        }

        for ip_address in target_resolved_results.iter() {
            if is_ip_matched_in_config_hosts(ip_address, deny_hosts, resolved_hosts) {
                return Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address });
            }
        }
    }

    if let Some(allow_hosts) = allow_hosts {
        // Trade-off: Matching an `allow_hosts` wildcard skips allow-list IP verification; pair with `deny_hosts` CIDRs to block private IPs.
        if is_hostname_pattern_matched_in_config_hosts(&hostname, allow_hosts) {
            return Ok(());
        }

        for ip_address in target_resolved_results.iter() {
            if !is_ip_matched_in_config_hosts(ip_address, allow_hosts, resolved_hosts) {
                return Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address });
            }
        }
    }

    Ok(())
}

pub fn check_is_allowed_http_methods_during_redirect(
    proxy: &Proxy,
    current_http_method: &HttpMethods,
    current_status_code: &StatusCode,
) -> Result<HttpMethods, BeforeRequestInspectionErrors> {
    let mut changing_to_http_method = current_http_method.clone();

    // 301 or 302 will change to GET when it was POST
    if (*current_status_code == StatusCode::MOVED_PERMANENTLY
        || *current_status_code == StatusCode::FOUND)
        && *current_http_method == HttpMethods::POST
    {
        changing_to_http_method = HttpMethods::GET;
    }

    // 303 and not HEAD will change to GET
    if *current_status_code == StatusCode::SEE_OTHER
        && (*current_http_method != HttpMethods::HEAD && *current_http_method != HttpMethods::GET)
    {
        changing_to_http_method = HttpMethods::GET;
    }

    if let Err(e) = check_is_allowed_http_methods(proxy, &changing_to_http_method) {
        return Err(e);
    }

    Ok(changing_to_http_method)
}

fn is_ip_matched_in_config_hosts(
    ip_address: IpAddr,
    config_hosts: &[ConfigHost],
    resolved_hosts: &HashMap<String, LookupIp>,
) -> bool {
    config_hosts.iter().any(|config_host| match config_host {
        ConfigHost::IpAddress(config_ip) => config_ip.is_ip_address_in_range(ip_address),
        ConfigHost::HostName(config_host_name) => resolved_hosts
            .get(&config_host_name.as_str().to_ascii_lowercase())
            .is_some_and(|lookup| {
                lookup
                    .iter()
                    .any(|resolved_ip| resolved_ip.to_canonical() == ip_address.to_canonical())
            }),
        // Trade-off: Wildcard patterns cannot be pre-resolved to IPs and are matched by hostname only via `is_hostname_pattern_matched_in_config_hosts`.
        ConfigHost::HostNamePattern(_) => false,
    })
}

fn is_hostname_pattern_matched_in_config_hosts(
    hostname: &str,
    config_hosts: &[ConfigHost],
) -> bool {
    config_hosts.iter().any(|config_host| match config_host {
        ConfigHost::HostNamePattern(config_host_name_pattern) => {
            config_host_name_pattern.is_host_name_pattern_matches(hostname)
        }
        _ => false,
    })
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
