use hickory_resolver::config::ResolverConfig;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::lookup_ip::LookupIp;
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

fn build_test_resolver(hosts_conf: &str) -> Resolver<TokioRuntimeProvider> {
    let mut hosts = Hosts::default();
    hosts.read_hosts_conf(hosts_conf.as_bytes()).unwrap();

    let mut resolver =
        Resolver::builder_with_config(ResolverConfig::default(), TokioRuntimeProvider::default())
            .build()
            .unwrap();
    resolver.set_hosts(Arc::new(hosts));
    resolver
}

#[rstest]
#[case::both_none_allows_any_ip(None, None, vec!["93.184.216.34", "10.0.0.1"], Ok(()))]
#[case::deny_blocks_single_matched_ip(
    None,
    Some(vec!["10.0.0.0/8"]),
    vec!["10.1.2.3"],
    Err("10.1.2.3")
)]
#[case::deny_blocks_if_any_resolved_ip_matches(
    None,
    Some(vec!["10.0.0.0/8"]),
    vec!["93.184.216.34", "10.0.0.5"],
    Err("10.0.0.5")
)]
#[case::deny_blocks_resolved_hostname_ip(
    None,
    Some(vec!["denied.example.com"]),
    vec!["93.184.216.34", "192.168.10.20"],
    Err("192.168.10.20")
)]
#[case::deny_allows_unmatched_ips(
    None,
    Some(vec!["10.0.0.0/8", "denied.example.com"]),
    vec!["93.184.216.34"],
    Ok(())
)]
#[case::deny_ignores_hostname_pattern(
    None,
    Some(vec!["*.example.com"]),
    vec!["93.184.216.34"],
    Ok(())
)]
#[case::allow_permits_when_all_ips_match_cidr_or_hostname(
    Some(vec!["93.184.216.0/24", "allowed.example.com", "2001:db8::/32"]),
    None,
    vec!["93.184.216.34", "203.0.113.10", "2001:db8::1"],
    Ok(())
)]
#[case::allow_rejects_when_one_of_multiple_ips_is_outside_allow_list(
    Some(vec!["93.184.216.0/24"]),
    None,
    vec!["93.184.216.34", "198.51.100.9"],
    Err("198.51.100.9")
)]
#[case::allow_ignores_hostname_pattern_and_rejects_unmatched_ip(
    Some(vec!["*.example.com"]),
    None,
    vec!["93.184.216.34"],
    Err("93.184.216.34")
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec!["10.0.0.0/8", "allowed.example.com"]),
    Some(vec!["10.0.0.1"]),
    vec!["203.0.113.10", "10.0.0.1"],
    Err("10.0.0.1")
)]
#[tokio::test]
async fn test_check_is_allowed_ip_address(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] target_ips: Vec<&str>,
    #[case] expected: Result<(), &str>,
) {
    let mut proxy = Proxy::new();
    proxy.allow_hosts = allow_hosts
        .map(|hosts| hosts.into_iter().map(|h| ConfigHost::new(h).unwrap()).collect());
    proxy.deny_hosts = deny_hosts
        .map(|hosts| hosts.into_iter().map(|h| ConfigHost::new(h).unwrap()).collect());

    let resolver = build_test_resolver(
        "203.0.113.10 allowed.example.com\n192.168.10.20 denied.example.com\n",
    );
    let target_lookup = build_lookup_ip("target.example.com.", &target_ips);
    let mut resolved_hosts = HashMap::new();

    let result = check_is_allowed_ip_address(
        &proxy,
        &target_lookup,
        &resolver,
        &mut resolved_hosts,
    )
    .await;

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
async fn test_check_is_allowed_ip_address_reuses_cached_resolved_hosts() {
    let mut proxy = Proxy::new();
    proxy.allow_hosts = Some(vec![ConfigHost::new("cached.example.com").unwrap()]);

    // Resolver maps cached.example.com to 198.51.100.99, while pre-populated cache has 203.0.113.50.
    let resolver = build_test_resolver("198.51.100.99 cached.example.com\n");
    let mut resolved_hosts = HashMap::new();
    resolved_hosts.insert(
        "cached.example.com".to_string(),
        build_lookup_ip("cached.example.com.", &["203.0.113.50"]),
    );

    let allowed_target = build_lookup_ip("target.example.com.", &["203.0.113.50"]);
    assert!(
        check_is_allowed_ip_address(&proxy, &allowed_target, &resolver, &mut resolved_hosts)
            .await
            .is_ok()
    );

    let uncached_ip_target = build_lookup_ip("target.example.com.", &["198.51.100.99"]);
    let err = check_is_allowed_ip_address(
        &proxy,
        &uncached_ip_target,
        &resolver,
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
