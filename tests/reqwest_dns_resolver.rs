mod common;

use common::{MockDnsZone, build_offline_resolver, build_proxy_with_hosts, spawn_mock_dns_server};
use hickory_resolver::Resolver;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use panier::config_file::Proxy;
use panier::during_request_inspection::DuringRequestInspectionErrors;
use panier::reqwest_dns_resolver::PanierReqwestDnsResolver;
use panier::resolved_host_policy::ResolvedHostPolicy;
use reqwest::dns::{Name, Resolve};
use std::collections::HashMap;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

const DEFAULT_HOSTS_CONF: &str = "\
93.184.216.34 single.example.com
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
10.0.0.5 denied.example.com
";

async fn build_test_dns_resolver(
    proxy: &Proxy,
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
) -> PanierReqwestDnsResolver {
    let host_policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();
    PanierReqwestDnsResolver::new(Arc::new(host_policy), resolver)
}

async fn resolve_err(
    dns_resolver: &PanierReqwestDnsResolver,
    host: &str,
) -> Box<dyn Error + Send + Sync> {
    match dns_resolver.resolve(Name::from_str(host).unwrap()).await {
        Ok(addrs) => panic!(
            "expected error for `{host}`, got Ok({:?})",
            addrs.collect::<Vec<SocketAddr>>()
        ),
        Err(err) => err,
    }
}

#[tokio::test]
async fn test_resolve_returns_socket_addrs_with_port_zero() {
    let dns_resolver = build_test_dns_resolver(
        &build_proxy_with_hosts(None, None),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    )
    .await;

    let addrs: Vec<SocketAddr> = dns_resolver
        .resolve(Name::from_str("multi.example.com").unwrap())
        .await
        .unwrap()
        .collect();
    let expected: Vec<SocketAddr> = ["203.0.113.20", "203.0.113.21", "2001:db8::20"]
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::from_str(ip).unwrap(), 0))
        .collect();
    assert_eq!(addrs, expected);
}

#[tokio::test]
async fn test_resolve_propagates_policy_and_lookup_errors() {
    // Disallowed IP (including pre-resolved allow_hosts overridden by deny_hosts)
    let ip_denied = build_test_dns_resolver(
        &build_proxy_with_hosts(Some(vec!["denied.example.com"]), Some(vec!["10.0.0.0/8"])),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    )
    .await;
    let err = resolve_err(&ip_denied, "denied.example.com").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::from_str("10.0.0.5").unwrap()
    ));

    // Disallowed wildcard hostname
    let host_denied = build_test_dns_resolver(
        &build_proxy_with_hosts(None, Some(vec!["*.example.com"])),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    )
    .await;
    let err = resolve_err(&host_denied, "single.example.com").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::HostnameNotAllowed { hostname })
            if hostname == "single.example.com"
    ));

    // Target DNS lookup failure
    let unrestricted = build_test_dns_resolver(
        &build_proxy_with_hosts(None, None),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    )
    .await;
    let net_err = resolve_err(&unrestricted, "nonexistent.example.com").await;
    assert!(matches!(
        net_err.downcast_ref::<NetError>(),
        Some(NetError::NoConnections)
    ));
}

#[tokio::test]
async fn test_pre_resolved_hosts_reused_and_prevent_toctou() {
    let initial_ip = Ipv4Addr::new(203, 0, 113, 10);
    let zone: MockDnsZone = Arc::new(Mutex::new(HashMap::from([
        ("cdn.example.test", (initial_ip, 0)),
        ("target.example.test", (initial_ip, 0)),
    ])));
    let dns_resolver = build_test_dns_resolver(
        &build_proxy_with_hosts(Some(vec!["cdn.example.test"]), None),
        spawn_mock_dns_server(zone.clone()).await,
    )
    .await;
    assert_eq!(zone.lock().unwrap()["cdn.example.test"].1, 1);

    // Simulate DNS rotation / rebinding to 127.0.0.1 after policy creation.
    {
        let mut map = zone.lock().unwrap();
        map.get_mut("cdn.example.test").unwrap().0 = Ipv4Addr::LOCALHOST;
        map.get_mut("target.example.test").unwrap().0 = Ipv4Addr::LOCALHOST;
    }

    // 1. Resolving the configured host itself reuses pre-resolved IP without a second DNS lookup.
    let cdn_addrs: Vec<SocketAddr> = dns_resolver
        .resolve(Name::from_str("CDN.EXAMPLE.TEST.").unwrap())
        .await
        .unwrap()
        .collect();
    assert_eq!(cdn_addrs, vec![SocketAddr::new(IpAddr::V4(initial_ip), 0)]);
    assert_eq!(zone.lock().unwrap()["cdn.example.test"].1, 1);

    // 2. Resolving an unconfigured target that rebound to 127.0.0.1 is rejected against the immutable pre-resolved IP.
    let err = resolve_err(&dns_resolver, "target.example.test").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::V4(Ipv4Addr::LOCALHOST)
    ));
    assert_eq!(zone.lock().unwrap()["cdn.example.test"].1, 1);
}
