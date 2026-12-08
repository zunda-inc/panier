mod common;

use common::{build_lookup_ip, build_offline_resolver, build_proxy_with_hosts};
use hickory_resolver::net::NetError;
use panier::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_ip_address,
};
use rstest::rstest;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

const DEFAULT_HOSTS_CONF: &str = "\
203.0.113.10 allowed.example.com
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
192.168.10.20 denied.example.com
2001:db8:bad::1 denied6.example.com
";

#[rstest]
#[case::both_none_allows_any_ip(None, None, vec!["93.184.216.34", "2001:db8::1"], Ok(()))]
#[case::empty_deny_allows_any_ip(None, Some(vec![]), vec!["10.0.0.1"], Ok(()))]
#[case::empty_allow_rejects_ip(Some(vec![]), None, vec!["93.184.216.34"], Err("93.184.216.34"))]
#[case::empty_target_lookup_passes(Some(vec!["93.184.216.0/24"]), Some(vec!["10.0.0.0/8"]), vec![], Ok(()))]
#[case::deny_blocks_cidr_on_second_resolved_ip(
    None,
    Some(vec!["10.0.0.0/8"]),
    vec!["93.184.216.34", "10.0.0.5"],
    Err("10.0.0.5")
)]
#[case::deny_blocks_resolved_ipv4_and_ipv6_hostnames(
    None,
    Some(vec!["denied6.example.com", "multi.example.com"]),
    vec!["2001:db8::1", "203.0.113.21"],
    Err("203.0.113.21")
)]
#[case::deny_allows_unmatched_and_ignores_hostname_pattern(
    None,
    Some(vec!["10.0.0.0/8", "denied.example.com", "*.example.com"]),
    vec!["93.184.216.34", "2001:db8::1"],
    Ok(())
)]
#[case::allow_permits_when_all_ips_match_cidr_and_hostname(
    Some(vec!["93.184.216.0/24", "multi.example.com"]),
    None,
    vec!["93.184.216.34", "203.0.113.20", "2001:db8::20"],
    Ok(())
)]
#[case::allow_rejects_when_any_ip_outside_allow_list(
    Some(vec!["93.184.216.0/24"]),
    None,
    vec!["93.184.216.34", "198.51.100.9"],
    Err("198.51.100.9")
)]
#[case::allow_ignores_hostname_pattern(
    Some(vec!["*.example.com"]),
    None,
    vec!["93.184.216.34"],
    Err("93.184.216.34")
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec!["192.168.0.0/16"]),
    Some(vec!["denied.example.com"]),
    vec!["192.168.10.20"],
    Err("192.168.10.20")
)]
#[tokio::test]
async fn test_check_is_allowed_ip_address(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] target_ips: Vec<&str>,
    #[case] expected: Result<(), &str>,
) {
    let proxy = build_proxy_with_hosts(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &target_ips);
    let mut resolved_hosts = HashMap::new();

    let result =
        check_is_allowed_ip_address(&proxy, &target_lookup, &resolver, &mut resolved_hosts).await;

    match (result, expected) {
        (Ok(()), Ok(())) => {}
        (
            Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }),
            Err(expected_ip),
        ) => assert_eq!(ip_address, IpAddr::from_str(expected_ip).unwrap()),
        (actual, expected) => panic!("unexpected result: actual={actual:?}, expected={expected:?}"),
    }
}

#[tokio::test]
async fn test_check_is_allowed_ip_address_populates_resolved_hosts_for_allow_and_deny() {
    let proxy = build_proxy_with_hosts(
        Some(vec!["allowed.example.com", "*.ignored.example.com"]),
        Some(vec!["denied.example.com", "10.0.0.0/8"]),
    );
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &["203.0.113.10"]);
    let mut resolved_hosts = HashMap::new();

    check_is_allowed_ip_address(&proxy, &target_lookup, &resolver, &mut resolved_hosts)
        .await
        .unwrap();

    assert_eq!(resolved_hosts.len(), 2);
    assert_eq!(
        resolved_hosts["allowed.example.com"].iter().collect::<Vec<_>>(),
        vec![IpAddr::from_str("203.0.113.10").unwrap()]
    );
    assert_eq!(
        resolved_hosts["denied.example.com"].iter().collect::<Vec<_>>(),
        vec![IpAddr::from_str("192.168.10.20").unwrap()]
    );
}

#[tokio::test]
async fn test_check_is_allowed_ip_address_reuses_cached_resolved_hosts_without_re_resolving() {
    let proxy = build_proxy_with_hosts(Some(vec!["cached.example.com"]), None);
    let empty_resolver = build_offline_resolver("");
    let mut resolved_hosts = HashMap::from([(
        "cached.example.com".to_string(),
        build_lookup_ip("cached.example.com.", &["203.0.113.50"]),
    )]);

    let allowed_target = build_lookup_ip("target.example.com.", &["203.0.113.50"]);
    check_is_allowed_ip_address(&proxy, &allowed_target, &empty_resolver, &mut resolved_hosts)
        .await
        .unwrap();

    // Even if resolver later returns a different IP, cached entry wins (TOCTOU prevention).
    let updated_resolver = build_offline_resolver("198.51.100.99 cached.example.com\n");
    let new_ip_target = build_lookup_ip("target.example.com.", &["198.51.100.99"]);
    let err = check_is_allowed_ip_address(
        &proxy,
        &new_ip_target,
        &updated_resolver,
        &mut resolved_hosts,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }
            if ip_address == IpAddr::from_str("198.51.100.99").unwrap()
    ));
}

#[rstest]
#[case::unresolvable_in_allow_hosts(Some(vec!["missing-allow.example.com"]), None, "missing-allow.example.com")]
#[case::unresolvable_in_deny_hosts(None, Some(vec!["missing-deny.example.com"]), "missing-deny.example.com")]
#[tokio::test]
async fn test_check_is_allowed_ip_address_returns_failed_to_lookup_host(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] expected_host: &str,
) {
    let proxy = build_proxy_with_hosts(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &["93.184.216.34"]);
    let mut resolved_hosts = HashMap::new();

    let err = check_is_allowed_ip_address(&proxy, &target_lookup, &resolver, &mut resolved_hosts)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DuringRequestInspectionErrors::FailedToLookupHost {
            host,
            inner_error: NetError::NoConnections,
        } if host == expected_host
    ));
}

#[test]
fn test_during_request_inspection_errors_display() {
    let not_allowed = DuringRequestInspectionErrors::IPAddressNotAllowed {
        ip_address: IpAddr::from_str("10.0.0.1").unwrap(),
    };
    assert_eq!(not_allowed.to_string(), "IP address 10.0.0.1 is not allowed");

    let lookup_failed = DuringRequestInspectionErrors::FailedToLookupHost {
        host: "unreachable.example.com".to_string(),
        inner_error: NetError::NoConnections,
    };
    assert!(
        lookup_failed
            .to_string()
            .starts_with("Failed to lookup host unreachable.example.com. Inner error: ")
    );
}
