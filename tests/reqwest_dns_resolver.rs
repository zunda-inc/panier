mod common;

use common::{build_offline_resolver, build_proxy_with_hosts};
use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, Metadata, ResponseCode};
use hickory_resolver::proto::rr::rdata::A;
use hickory_resolver::proto::rr::{RData, Record};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::{Hosts, Resolver};
use panier::during_request_inspection::DuringRequestInspectionErrors;
use panier::reqwest_dns_resolver::PanierReqwestDnsResolver;
use reqwest::dns::{Name, Resolve};
use rstest::rstest;
use std::collections::HashMap;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

const DEFAULT_HOSTS_CONF: &str = "\
93.184.216.34 single.example.com
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
10.0.0.5 denied.example.com
";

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

#[rstest]
#[case::multi_ipv4_and_ipv6_unrestricted(
    None,
    None,
    "multi.example.com",
    vec!["203.0.113.20", "203.0.113.21", "2001:db8::20"]
)]
#[case::allowed_by_allow_and_deny_rules(
    Some(vec!["93.184.216.0/24"]),
    Some(vec!["10.0.0.0/8"]),
    "single.example.com",
    vec!["93.184.216.34"]
)]
#[case::allowed_by_wildcard_hostname_pattern(
    Some(vec!["*.example.com"]),
    Some(vec!["10.0.0.0/8"]),
    "single.example.com",
    vec!["93.184.216.34"]
)]
#[tokio::test]
async fn test_resolve_returns_socket_addrs_with_port_zero(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] target_host: &str,
    #[case] expected_ips: Vec<&str>,
) {
    let dns_resolver = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(allow_hosts, deny_hosts),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    );

    let addrs: Vec<SocketAddr> = dns_resolver
        .resolve(Name::from_str(target_host).unwrap())
        .await
        .unwrap()
        .collect();
    let expected: Vec<SocketAddr> = expected_ips
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::from_str(ip).unwrap(), 0))
        .collect();

    assert_eq!(addrs, expected);
}

#[tokio::test]
async fn test_resolve_propagates_disallowed_ip_error() {
    let dns_resolver = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"])),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    );

    let err = resolve_err(&dns_resolver, "denied.example.com").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::from_str("10.0.0.5").unwrap()
    ));

    let wildcard_allow_with_deny_cidr = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(Some(vec!["*.example.com"]), Some(vec!["10.0.0.0/8"])),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    );
    let err = resolve_err(&wildcard_allow_with_deny_cidr, "denied.example.com").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::from_str("10.0.0.5").unwrap()
    ));

    let wildcard_deny = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(None, Some(vec!["*.example.com"])),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    );
    let err = resolve_err(&wildcard_deny, "single.example.com").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::HostnameNotAllowed { hostname })
            if hostname == "single.example.com"
    ));
}

#[tokio::test]
async fn test_resolve_propagates_target_and_config_lookup_errors() {
    let unrestricted = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(None, None),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    );
    let net_err = resolve_err(&unrestricted, "nonexistent.example.com").await;
    assert!(matches!(
        net_err.downcast_ref::<NetError>(),
        Some(NetError::NoConnections)
    ));

    let with_missing_config_host = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(Some(vec!["missing.example.com"]), None),
        build_offline_resolver(DEFAULT_HOSTS_CONF),
    );
    let config_err = resolve_err(&with_missing_config_host, "single.example.com").await;
    assert!(matches!(
        config_err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::FailedToLookupHost {
            host,
            inner_error: NetError::NoConnections,
        }) if host == "missing.example.com"
    ));
}

type MockDnsZone = Arc<Mutex<HashMap<&'static str, (Ipv4Addr, usize)>>>;

async fn spawn_mock_dns_server(zone: MockDnsZone) -> Arc<Resolver<TokioRuntimeProvider>> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_addr = socket.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(req) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let Some(query) = req.queries.first() else {
                continue;
            };
            let host = query.name().to_ascii();

            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata = Metadata::response_from_request(&req.metadata);
            resp.metadata.authoritative = true;
            resp.add_query(query.clone());

            match zone
                .lock()
                .unwrap()
                .get_mut(host.trim_end_matches('.'))
                .map(|(ip, count)| {
                    *count += 1;
                    *ip
                }) {
                Some(v4) => {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_answer(Record::from_rdata(query.name().clone(), 0, RData::A(A(v4))));
                }
                None => resp.metadata.response_code = ResponseCode::NXDomain,
            }

            if let Ok(bytes) = resp.to_bytes() {
                let _ = socket.send_to(&bytes, peer).await;
            }
        }
    });

    let mut opts = ResolverOpts::default();
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    opts.cache_size = 0;

    let mut conn = ConnectionConfig::udp();
    conn.port = dns_addr.port();
    let ns = NameServerConfig::new(dns_addr.ip(), true, vec![conn]);

    let mut resolver = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], vec![ns]),
        TokioRuntimeProvider::default(),
    )
    .with_options(opts)
    .build()
    .unwrap();
    resolver.set_hosts(Arc::new(Hosts::default()));
    Arc::new(resolver)
}

#[tokio::test]
async fn test_resolve_caches_config_hosts_across_calls_to_prevent_toctou() {
    let initial_ip = Ipv4Addr::new(203, 0, 113, 10);
    let zone: MockDnsZone = Arc::new(Mutex::new(HashMap::from([
        ("allowed-config.example.test", (initial_ip, 0)),
        ("target.example.test", (initial_ip, 0)),
    ])));
    let dns_resolver = PanierReqwestDnsResolver::new(
        &build_proxy_with_hosts(Some(vec!["allowed-config.example.test"]), None),
        spawn_mock_dns_server(zone.clone()).await,
    );

    let first_addrs: Vec<SocketAddr> = dns_resolver
        .resolve(Name::from_str("target.example.test").unwrap())
        .await
        .unwrap()
        .collect();
    assert_eq!(first_addrs, vec![SocketAddr::new(IpAddr::V4(initial_ip), 0)]);
    assert_eq!(zone.lock().unwrap()["allowed-config.example.test"].1, 1);

    // Simulate DNS rebinding: both hosts now return 127.0.0.1.
    {
        let mut map = zone.lock().unwrap();
        map.get_mut("allowed-config.example.test").unwrap().0 = Ipv4Addr::LOCALHOST;
        map.get_mut("target.example.test").unwrap().0 = Ipv4Addr::LOCALHOST;
    }

    let err = resolve_err(&dns_resolver, "target.example.test").await;
    assert!(matches!(
        err.downcast_ref::<DuringRequestInspectionErrors>(),
        Some(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address })
            if *ip_address == IpAddr::V4(Ipv4Addr::LOCALHOST)
    ));
    assert_eq!(zone.lock().unwrap()["allowed-config.example.test"].1, 1);
}
