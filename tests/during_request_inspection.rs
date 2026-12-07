use hickory_resolver::config::{LookupIpStrategy, ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::Query;
use hickory_resolver::proto::rr::rdata::{A, AAAA};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::{Hosts, MAX_TTL, Resolver};
use panier::config_file::Proxy;
use panier::config_host::ConfigHost;
use panier::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_ip_address,
};
use rstest::rstest;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

fn build_lookup_ip(host: &str, ips: &[&str]) -> LookupIp {
    let name = Name::from_str(host).unwrap();
    let query = Query::query(name.clone(), RecordType::A);
    let records = ips.iter().map(|raw_ip| {
        let rdata = match IpAddr::from_str(raw_ip).unwrap() {
            IpAddr::V4(v4) => RData::A(A(v4)),
            IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
        };
        Record::from_rdata(name.clone(), MAX_TTL, rdata)
    });
    LookupIp::from(Lookup::new_with_max_ttl(query, records))
}

fn build_offline_resolver(hosts_conf: &str) -> Resolver<TokioRuntimeProvider> {
    let mut hosts = Hosts::default();
    hosts.read_hosts_conf(hosts_conf.as_bytes()).unwrap();

    let mut opts = ResolverOpts::default();
    opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;

    let mut resolver = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], vec![]),
        TokioRuntimeProvider::default(),
    )
    .with_options(opts)
    .build()
    .unwrap();
    resolver.set_hosts(Arc::new(hosts));
    resolver
}

const DEFAULT_HOSTS_CONF: &str = "\
203.0.113.10 allowed.example.com
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
192.168.10.20 denied.example.com
2001:db8:bad::1 denied6.example.com
";

#[rstest]
// Both allow_hosts and deny_hosts are None
#[case::both_none_allows_any_ipv4_and_ipv6(
    None,
    None,
    vec!["93.184.216.34", "10.0.0.1", "2001:db8::1"],
    Ok(())
)]
// Empty list edge cases
#[case::empty_deny_list_allows_any_ip(
    None,
    Some(vec![]),
    vec!["93.184.216.34", "10.0.0.1"],
    Ok(())
)]
#[case::empty_allow_list_rejects_ip(
    Some(vec![]),
    None,
    vec!["93.184.216.34"],
    Err("93.184.216.34")
)]
#[case::empty_target_lookup_with_allow_and_deny_passes(
    Some(vec!["93.184.216.0/24"]),
    Some(vec!["10.0.0.0/8"]),
    vec![],
    Ok(())
)]
// deny_hosts: single IP, CIDR, IPv6, resolved HostName, multi-IP target
#[case::deny_blocks_exact_ipv4(
    None,
    Some(vec!["10.1.2.3"]),
    vec!["10.1.2.3"],
    Err("10.1.2.3")
)]
#[case::deny_blocks_ipv4_cidr(
    None,
    Some(vec!["10.0.0.0/8"]),
    vec!["10.255.255.1"],
    Err("10.255.255.1")
)]
#[case::deny_blocks_exact_ipv6_and_cidr(
    None,
    Some(vec!["fe80::/10"]),
    vec!["fe80::1"],
    Err("fe80::1")
)]
#[case::deny_blocks_if_second_resolved_ip_matches(
    None,
    Some(vec!["10.0.0.0/8"]),
    vec!["93.184.216.34", "10.0.0.5"],
    Err("10.0.0.5")
)]
#[case::deny_blocks_first_matching_ip_when_multiple_denied(
    None,
    Some(vec!["10.0.0.0/8", "192.168.0.0/16"]),
    vec!["192.168.1.1", "10.0.0.5"],
    Err("192.168.1.1")
)]
#[case::deny_blocks_resolved_ipv4_hostname(
    None,
    Some(vec!["denied.example.com"]),
    vec!["93.184.216.34", "192.168.10.20"],
    Err("192.168.10.20")
)]
#[case::deny_blocks_resolved_ipv6_hostname(
    None,
    Some(vec!["denied6.example.com"]),
    vec!["2001:db8::1", "2001:db8:bad::1"],
    Err("2001:db8:bad::1")
)]
#[case::deny_blocks_any_ip_of_multi_record_hostname(
    None,
    Some(vec!["multi.example.com"]),
    vec!["203.0.113.21"],
    Err("203.0.113.21")
)]
#[case::deny_allows_unmatched_ips(
    None,
    Some(vec!["10.0.0.0/8", "fe80::/10", "denied.example.com"]),
    vec!["93.184.216.34", "2001:db8::1"],
    Ok(())
)]
#[case::deny_ignores_hostname_pattern(
    None,
    Some(vec!["*.example.com", "*"]),
    vec!["93.184.216.34"],
    Ok(())
)]
// allow_hosts: single IP, CIDR, IPv6, resolved HostName, multi-IP target
#[case::allow_permits_exact_ipv4(
    Some(vec!["93.184.216.34"]),
    None,
    vec!["93.184.216.34"],
    Ok(())
)]
#[case::allow_permits_when_all_ips_match_across_cidr_hostname_and_ipv6(
    Some(vec!["93.184.216.0/24", "allowed.example.com", "2001:db8::/32"]),
    None,
    vec!["93.184.216.34", "203.0.113.10", "2001:db8::1"],
    Ok(())
)]
#[case::allow_permits_all_records_of_multi_record_hostname(
    Some(vec!["multi.example.com"]),
    None,
    vec!["203.0.113.20", "203.0.113.21", "2001:db8::20"],
    Ok(())
)]
#[case::allow_rejects_when_last_ip_is_outside_allow_list(
    Some(vec!["93.184.216.0/24"]),
    None,
    vec!["93.184.216.34", "198.51.100.9"],
    Err("198.51.100.9")
)]
#[case::allow_rejects_when_first_ip_is_outside_allow_list(
    Some(vec!["93.184.216.0/24"]),
    None,
    vec!["198.51.100.9", "93.184.216.34"],
    Err("198.51.100.9")
)]
#[case::allow_ignores_hostname_pattern_and_rejects_unmatched_ip(
    Some(vec!["*.example.com"]),
    None,
    vec!["93.184.216.34"],
    Err("93.184.216.34")
)]
#[case::allow_permits_ip_matching_other_rule_alongside_hostname_pattern(
    Some(vec!["*.example.com", "93.184.216.0/24"]),
    None,
    vec!["93.184.216.34"],
    Ok(())
)]
// deny_hosts + allow_hosts precedence
#[case::deny_takes_precedence_over_allow_cidr(
    Some(vec!["10.0.0.0/8", "allowed.example.com"]),
    Some(vec!["10.0.0.1"]),
    vec!["203.0.113.10", "10.0.0.1"],
    Err("10.0.0.1")
)]
#[case::deny_hostname_takes_precedence_over_allow_cidr(
    Some(vec!["192.168.0.0/16"]),
    Some(vec!["denied.example.com"]),
    vec!["192.168.10.20"],
    Err("192.168.10.20")
)]
#[case::allow_permits_ip_in_allowed_cidr_outside_denied_subrange(
    Some(vec!["10.0.0.0/8"]),
    Some(vec!["10.1.0.0/16"]),
    vec!["10.2.0.1"],
    Ok(())
)]
#[tokio::test]
async fn test_check_is_allowed_ip_address(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] target_ips: Vec<&str>,
    #[case] expected: Result<(), &str>,
) {
    let mut proxy = Proxy::new();
    proxy.allow_hosts = allow_hosts.map(|hosts| {
        hosts
            .into_iter()
            .map(|h| ConfigHost::new(h).unwrap())
            .collect()
    });
    proxy.deny_hosts = deny_hosts.map(|hosts| {
        hosts
            .into_iter()
            .map(|h| ConfigHost::new(h).unwrap())
            .collect()
    });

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
        ) => {
            assert_eq!(ip_address, IpAddr::from_str(expected_ip).unwrap());
        }
        (actual, expected) => {
            panic!("unexpected result: actual={actual:?}, expected={expected:?}");
        }
    }
}

#[tokio::test]
async fn test_check_is_allowed_ip_address_populates_resolved_hosts_for_allow_and_deny() {
    let mut proxy = Proxy::new();
    proxy.allow_hosts = Some(vec![
        ConfigHost::new("allowed.example.com").unwrap(),
        ConfigHost::new("*.ignored.example.com").unwrap(),
    ]);
    proxy.deny_hosts = Some(vec![
        ConfigHost::new("denied.example.com").unwrap(),
        ConfigHost::new("10.0.0.0/8").unwrap(),
    ]);

    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &["203.0.113.10"]);
    let mut resolved_hosts = HashMap::new();

    check_is_allowed_ip_address(&proxy, &target_lookup, &resolver, &mut resolved_hosts)
        .await
        .unwrap();

    assert_eq!(resolved_hosts.len(), 2);
    let allowed_ips: Vec<IpAddr> = resolved_hosts["allowed.example.com"].iter().collect();
    assert_eq!(allowed_ips, vec![IpAddr::from_str("203.0.113.10").unwrap()]);
    let denied_ips: Vec<IpAddr> = resolved_hosts["denied.example.com"].iter().collect();
    assert_eq!(denied_ips, vec![IpAddr::from_str("192.168.10.20").unwrap()]);
}

#[tokio::test]
async fn test_check_is_allowed_ip_address_reuses_cached_resolved_hosts_without_re_resolving() {
    let mut proxy = Proxy::new();
    proxy.allow_hosts = Some(vec![ConfigHost::new("cached.example.com").unwrap()]);

    // Resolver has no entry for cached.example.com (would fail with FailedToLookupHost if queried)
    // and maps another test case to verify pre-populated cache is preserved (TOCTOU prevention).
    let empty_resolver = build_offline_resolver("");
    let mut resolved_hosts = HashMap::new();
    resolved_hosts.insert(
        "cached.example.com".to_string(),
        build_lookup_ip("cached.example.com.", &["203.0.113.50"]),
    );

    let allowed_target = build_lookup_ip("target.example.com.", &["203.0.113.50"]);
    assert!(
        check_is_allowed_ip_address(
            &proxy,
            &allowed_target,
            &empty_resolver,
            &mut resolved_hosts,
        )
        .await
        .is_ok()
    );

    // Even when the resolver now returns a different IP for cached.example.com, the cached entry wins.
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
    let mut proxy = Proxy::new();
    proxy.allow_hosts = allow_hosts.map(|hosts| {
        hosts
            .into_iter()
            .map(|h| ConfigHost::new(h).unwrap())
            .collect()
    });
    proxy.deny_hosts = deny_hosts.map(|hosts| {
        hosts
            .into_iter()
            .map(|h| ConfigHost::new(h).unwrap())
            .collect()
    });

    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &["93.184.216.34"]);
    let mut resolved_hosts = HashMap::new();

    let err = check_is_allowed_ip_address(&proxy, &target_lookup, &resolver, &mut resolved_hosts)
        .await
        .unwrap_err();

    match err {
        DuringRequestInspectionErrors::FailedToLookupHost { host, inner_error } => {
            assert_eq!(host, expected_host);
            assert!(matches!(inner_error, NetError::NoConnections));
        }
        other => panic!("expected FailedToLookupHost, got {other:?}"),
    }
}

#[test]
fn test_during_request_inspection_errors_display() {
    let not_allowed = DuringRequestInspectionErrors::IPAddressNotAllowed {
        ip_address: IpAddr::from_str("10.0.0.1").unwrap(),
    };
    assert_eq!(
        not_allowed.to_string(),
        "IP address 10.0.0.1 is not allowed"
    );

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
