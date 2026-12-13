use crate::before_request_inspection::{
    BeforeRequestInspectionErrors, check_is_allowed_http_methods,
};
use crate::config_file::{HttpMethods, Proxy};
use crate::resolved_host_policy::{ResolvedConfigHost, ResolvedHostPolicy};
use reqwest::StatusCode;
use std::net::IpAddr;
use thiserror::Error;
use url::{Host, Url};

#[derive(Error, Debug)]
pub enum DuringRequestInspectionErrors {
    #[error("IP address {ip_address} is not allowed")]
    IPAddressNotAllowed { ip_address: IpAddr },
    #[error("Hostname {hostname} is not allowed")]
    HostnameNotAllowed { hostname: String },
    #[error("Redirect count exceeds maximum allowed redirects {max_redirects}")]
    MaxRedirectsExceeded { max_redirects: u32 },
    #[error("Request body size exceeds limit {max_size_bytes}")]
    RequestBodyLimitExceeded { max_size_bytes: u64 },
}

pub fn check_is_allowed_ip_address_and_host(
    host_policy: &ResolvedHostPolicy,
    hostname: impl Into<String>,
    target_ips: &[IpAddr],
) -> Result<(), DuringRequestInspectionErrors> {
    let hostname = hostname.into();

    if let Some(deny_hosts) = &host_policy.deny_hosts {
        // Trade-off: Wildcard patterns cannot be pre-resolved to IPs, so `deny_hosts` patterns match only the hostname string.
        if is_hostname_pattern_matched_in_config_hosts(&hostname, deny_hosts) {
            return Err(DuringRequestInspectionErrors::HostnameNotAllowed { hostname });
        }

        for &ip_address in target_ips {
            if is_ip_matched_in_config_hosts(ip_address, deny_hosts) {
                return Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address });
            }
        }
    }

    if let Some(allow_hosts) = &host_policy.allow_hosts {
        // Trade-off: Matching an `allow_hosts` wildcard skips allow-list IP verification; pair with `deny_hosts` CIDRs to block private IPs.
        if is_hostname_pattern_matched_in_config_hosts(&hostname, allow_hosts) {
            return Ok(());
        }

        for &ip_address in target_ips {
            if !is_ip_matched_in_config_hosts(ip_address, allow_hosts) {
                return Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address });
            }
        }
    }

    Ok(())
}

// Trade-off: After blocking if any resolved record hits `deny_hosts`, unallowed records (e.g. AAAA on IPv4-only allow CIDRs) are filtered out rather than rejecting the lookup.
pub(crate) fn filter_allowed_ip_addresses_and_host(
    host_policy: &ResolvedHostPolicy,
    hostname: &str,
    target_ips: &[IpAddr],
) -> Result<Vec<IpAddr>, DuringRequestInspectionErrors> {
    let mut allowed = target_ips.to_vec();
    if let Some(allow_hosts) = &host_policy.allow_hosts
        && !target_ips.is_empty()
        && !is_hostname_pattern_matched_in_config_hosts(hostname, allow_hosts)
    {
        allowed.retain(|&ip| is_ip_matched_in_config_hosts(ip, allow_hosts));
        if allowed.is_empty() {
            check_is_allowed_ip_address_and_host(host_policy, hostname, target_ips)?;
        }
    }
    for &ip_address in target_ips {
        if host_policy
            .deny_hosts
            .as_deref()
            .is_some_and(|deny| is_ip_matched_in_config_hosts(ip_address, deny))
        {
            return Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address });
        }
    }
    check_is_allowed_ip_address_and_host(host_policy, hostname, &allowed)?;
    Ok(allowed)
}

pub fn check_is_allowed_url_ip_literal(
    host_policy: &ResolvedHostPolicy,
    url: &Url,
) -> Result<(), DuringRequestInspectionErrors> {
    let (host_str, ip_address) = match (url.host_str(), url.host()) {
        (Some(host_str), Some(Host::Ipv4(v4))) => (host_str, IpAddr::V4(v4)),
        (Some(host_str), Some(Host::Ipv6(v6))) => (host_str, IpAddr::V6(v6)),
        _ => return Ok(()),
    };

    check_is_allowed_ip_address_and_host(host_policy, host_str, &[ip_address])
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

fn is_ip_matched_in_config_hosts(ip_address: IpAddr, config_hosts: &[ResolvedConfigHost]) -> bool {
    config_hosts.iter().any(|config_host| match config_host {
        ResolvedConfigHost::IpAddress(config_ip) => config_ip.is_ip_address_in_range(ip_address),
        ResolvedConfigHost::HostName(resolved_host_name) => {
            resolved_host_name.is_ip_address_matches(ip_address)
        }
        // Trade-off: Wildcard patterns cannot be pre-resolved to IPs and are matched by hostname only via `is_hostname_pattern_matched_in_config_hosts`.
        ResolvedConfigHost::HostNamePattern(_) => false,
    })
}

fn is_hostname_pattern_matched_in_config_hosts(
    hostname: &str,
    config_hosts: &[ResolvedConfigHost],
) -> bool {
    config_hosts.iter().any(|config_host| match config_host {
        ResolvedConfigHost::HostNamePattern(config_host_name_pattern) => {
            config_host_name_pattern.is_host_name_pattern_matches(hostname)
        }
        _ => false,
    })
}
