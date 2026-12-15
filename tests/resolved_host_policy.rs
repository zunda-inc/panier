mod common;

use common::{MockDnsZone, build_offline_resolver, build_proxy_with_hosts, spawn_mock_dns_server};
use hickory_resolver::net::NetError;
use panier::config_host::ConfigHostName;
use panier::resolved_host_policy::{
    ResolvedConfigHost, ResolvedConfigHostName, ResolvedHostPolicy, ResolvedHostPolicyError,
};
use rstest::rstest;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

const DEFAULT_HOSTS_CONF: &str = "\
203.0.113.10 allowed.example.com
192.168.10.20 denied.example.com
2001:db8:bad::1 denied.example.com
";

#[test]
fn test_resolved_config_host_name_matches_canonical_ip_addresses() {
    let host = ConfigHostName::new("internal.example.com").unwrap();
    let ips = vec![
        IpAddr::from_str("192.168.10.20").unwrap(),
        IpAddr::from_str("2001:db8::1").unwrap(),
    ];
    let resolved = ResolvedConfigHostName::new(host, ips);

    assert!(resolved.is_ip_address_matches(IpAddr::from_str("192.168.10.20").unwrap()));
    assert!(resolved.is_ip_address_matches(IpAddr::from_str("::ffff:192.168.10.20").unwrap()));
    assert!(resolved.is_ip_address_matches(IpAddr::from_str("2001:db8::1").unwrap()));
    assert!(!resolved.is_ip_address_matches(IpAddr::from_str("192.168.10.21").unwrap()));
}

#[tokio::test]
async fn test_from_config_hosts_resolves_hostnames_and_preserves_cidr_and_patterns() {
    let proxy = build_proxy_with_hosts(
        Some(vec!["allowed.example.com", "*.trusted.example.com"]),
        Some(vec!["denied.example.com", "10.0.0.0/8"]),
    );
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);

    let policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();

    let expected_allowed = [IpAddr::from_str("203.0.113.10").unwrap()];
    let allow = policy.allow_hosts.as_ref().unwrap();
    assert!(matches!(
        &allow[0],
        ResolvedConfigHost::HostName(h)
            if h.host().as_str() == "allowed.example.com" && h.ip_addresses() == expected_allowed
    ));
    assert!(matches!(&allow[1], ResolvedConfigHost::HostNamePattern(_)));

    let deny = policy.deny_hosts.as_ref().unwrap();
    assert!(matches!(
        &deny[0],
        ResolvedConfigHost::HostName(h)
            if h.is_ip_address_matches(IpAddr::from_str("192.168.10.20").unwrap())
                && h.is_ip_address_matches(IpAddr::from_str("2001:db8:bad::1").unwrap())
    ));
    assert!(matches!(&deny[1], ResolvedConfigHost::IpAddress(_)));

    assert_eq!(
        policy.resolved_ips_for_host("ALLOWED.EXAMPLE.COM."),
        Some(expected_allowed.as_slice())
    );
    assert!(policy.resolved_ips_for_host("denied.example.com").is_some());
    assert_eq!(
        policy.resolved_ips_for_host("sub.trusted.example.com"),
        None
    );
    assert_eq!(policy.resolved_ips_for_host("unknown.example.com"), None);
}

#[rstest]
#[case::unresolvable_in_allow_hosts(
    Some(vec!["missing-allow.example.com"]),
    None,
    "missing-allow.example.com"
)]
#[case::unresolvable_in_deny_hosts(
    None,
    Some(vec!["missing-deny.example.com"]),
    "missing-deny.example.com"
)]
#[tokio::test]
async fn test_from_config_hosts_returns_failed_to_lookup_host(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] expected_host: &str,
) {
    let proxy = build_proxy_with_hosts(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);

    let err = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        ResolvedHostPolicyError::FailedToLookupHost {
            host,
            inner_error: NetError::NoConnections,
        } if host == expected_host
    ));
}

#[tokio::test]
async fn test_from_config_hosts_deduplicates_case_insensitive_hostnames() {
    let expected_ip = Ipv4Addr::new(203, 0, 113, 42);
    let zone: MockDnsZone = Arc::new(Mutex::new(HashMap::from([(
        "shared.example.test",
        (expected_ip, 0),
    )])));
    let resolver = spawn_mock_dns_server(zone.clone()).await;

    let proxy = build_proxy_with_hosts(
        Some(vec!["Shared.EXAMPLE.test"]),
        Some(vec!["shared.example.test"]),
    );
    let policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();

    assert_eq!(zone.lock().unwrap()["shared.example.test"].1, 1);
    let expected_addrs = [IpAddr::V4(expected_ip)];
    assert!(matches!(
        &policy.allow_hosts.unwrap()[0],
        ResolvedConfigHost::HostName(h) if h.ip_addresses() == expected_addrs
    ));
    assert!(matches!(
        &policy.deny_hosts.unwrap()[0],
        ResolvedConfigHost::HostName(h) if h.ip_addresses() == expected_addrs
    ));
}
