use axum::Router;
use axum::routing::get;
use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, Metadata, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::{Hosts, Resolver};
use panier::config_file::Proxy;
use panier::config_host::ConfigHost;
use panier::during_request_inspection::DuringRequestInspectionErrors;
use panier::reqwest_dns_resolver::PanierReqwestDnsResolver;
use reqwest::dns::{Name, Resolve};
use rstest::rstest;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;

fn build_offline_resolver(hosts_conf: &str) -> Arc<Resolver<TokioRuntimeProvider>> {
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
    Arc::new(resolver)
}

fn build_proxy(allow_hosts: Option<Vec<&str>>, deny_hosts: Option<Vec<&str>>) -> Proxy {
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
    proxy
}

const DEFAULT_HOSTS_CONF: &str = "\
93.184.216.34 single-v4.example.com
2001:db8::1 single-v6.example.com
203.0.113.10 allowed.example.com
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
192.168.10.20 denied.example.com
10.0.0.5 private.example.com
93.184.216.34 mixed-with-private.example.com
10.0.0.5 mixed-with-private.example.com
";

#[rstest]
#[case::single_ipv4_no_restrictions(
    None,
    None,
    "single-v4.example.com",
    vec!["93.184.216.34"]
)]
#[case::single_ipv6_no_restrictions(
    None,
    None,
    "single-v6.example.com",
    vec!["2001:db8::1"]
)]
#[case::multiple_ipv4_and_ipv6_records(
    None,
    None,
    "multi.example.com",
    vec!["203.0.113.20", "203.0.113.21", "2001:db8::20"]
)]
#[case::allowed_by_cidr_and_ipv6_range(
    Some(vec!["203.0.113.0/24", "2001:db8::/32"]),
    None,
    "multi.example.com",
    vec!["203.0.113.20", "203.0.113.21", "2001:db8::20"]
)]
#[case::allowed_by_matching_hostname_in_allow_hosts(
    Some(vec!["allowed.example.com"]),
    Some(vec!["10.0.0.0/8", "denied.example.com"]),
    "allowed.example.com",
    vec!["203.0.113.10"]
)]
#[tokio::test]
async fn test_resolve_returns_socket_addrs_with_port_zero(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] target_host: &str,
    #[case] expected_ips: Vec<&str>,
) {
    let proxy = build_proxy(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let dns_resolver = PanierReqwestDnsResolver::new(proxy, resolver);

    let name = Name::from_str(target_host).unwrap();
    let addrs: Vec<SocketAddr> = dns_resolver.resolve(name).await.unwrap().collect();

    let expected_addrs: Vec<SocketAddr> = expected_ips
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::from_str(ip).unwrap(), 0))
        .collect();

    assert_eq!(addrs, expected_addrs);
}

#[rstest]
#[case::denied_by_cidr(
    None,
    Some(vec!["10.0.0.0/8"]),
    "private.example.com",
    "10.0.0.5"
)]
#[case::denied_by_resolved_hostname(
    None,
    Some(vec!["denied.example.com"]),
    "denied.example.com",
    "192.168.10.20"
)]
#[case::denied_when_one_of_multiple_ips_is_in_deny_list(
    None,
    Some(vec!["10.0.0.0/8"]),
    "mixed-with-private.example.com",
    "10.0.0.5"
)]
#[case::rejected_when_not_in_allow_hosts(
    Some(vec!["203.0.113.0/24"]),
    None,
    "single-v4.example.com",
    "93.184.216.34"
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec!["192.168.0.0/16"]),
    Some(vec!["denied.example.com"]),
    "denied.example.com",
    "192.168.10.20"
)]
#[tokio::test]
async fn test_resolve_rejects_disallowed_ip_address(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] target_host: &str,
    #[case] expected_rejected_ip: &str,
) {
    let proxy = build_proxy(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let dns_resolver = PanierReqwestDnsResolver::new(proxy, resolver);

    let name = Name::from_str(target_host).unwrap();
    let err = match dns_resolver.resolve(name).await {
        Ok(addrs) => panic!(
            "expected error, got Ok({:?})",
            addrs.collect::<Vec<SocketAddr>>()
        ),
        Err(err) => err,
    };

    let inspection_err = err
        .downcast_ref::<DuringRequestInspectionErrors>()
        .expect("expected DuringRequestInspectionErrors");
    match inspection_err {
        DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address } => {
            assert_eq!(*ip_address, IpAddr::from_str(expected_rejected_ip).unwrap());
        }
        other => panic!("expected IPAddressNotAllowed, got {other:?}"),
    }
}

#[tokio::test]
async fn test_resolve_returns_net_error_when_target_host_lookup_fails() {
    let proxy = build_proxy(None, None);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let dns_resolver = PanierReqwestDnsResolver::new(proxy, resolver);

    let name = Name::from_str("nonexistent.example.com").unwrap();
    let err = match dns_resolver.resolve(name).await {
        Ok(addrs) => panic!(
            "expected error, got Ok({:?})",
            addrs.collect::<Vec<SocketAddr>>()
        ),
        Err(err) => err,
    };

    let net_err = err.downcast_ref::<NetError>().expect("expected NetError");
    assert!(matches!(net_err, NetError::NoConnections));
}

#[rstest]
#[case::unresolvable_allow_host(
    Some(vec!["missing-allow.example.com"]),
    None,
    "missing-allow.example.com"
)]
#[case::unresolvable_deny_host(
    None,
    Some(vec!["missing-deny.example.com"]),
    "missing-deny.example.com"
)]
#[tokio::test]
async fn test_resolve_returns_failed_to_lookup_host_when_config_host_lookup_fails(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] expected_failed_host: &str,
) {
    let proxy = build_proxy(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let dns_resolver = PanierReqwestDnsResolver::new(proxy, resolver);

    let name = Name::from_str("single-v4.example.com").unwrap();
    let err = match dns_resolver.resolve(name).await {
        Ok(addrs) => panic!(
            "expected error, got Ok({:?})",
            addrs.collect::<Vec<SocketAddr>>()
        ),
        Err(err) => err,
    };

    let inspection_err = err
        .downcast_ref::<DuringRequestInspectionErrors>()
        .expect("expected DuringRequestInspectionErrors");
    match inspection_err {
        DuringRequestInspectionErrors::FailedToLookupHost { host, inner_error } => {
            assert_eq!(host, expected_failed_host);
            assert!(matches!(inner_error, NetError::NoConnections));
        }
        other => panic!("expected FailedToLookupHost, got {other:?}"),
    }
}

async fn spawn_mock_dns_server(
    records: Arc<RwLock<HashMap<String, Vec<IpAddr>>>>,
    query_counts: Arc<RwLock<HashMap<String, Arc<AtomicUsize>>>>,
) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = socket.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(request) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let Some(query) = request.queries.first() else {
                continue;
            };

            let host_key = query.name().to_ascii().trim_end_matches('.').to_string();
            {
                let mut counts = query_counts.write().await;
                counts
                    .entry(host_key.clone())
                    .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
                    .fetch_add(1, Ordering::SeqCst);
            }

            let mut metadata = Metadata::response_from_request(&request.metadata);
            metadata.authoritative = true;

            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.add_query(query.clone());

            let map = records.read().await;
            if let Some(ips) = map.get(&host_key) {
                metadata.response_code = ResponseCode::NoError;
                for &ip in ips {
                    match (query.query_type(), ip) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                0,
                                RData::A(A(v4)),
                            ));
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                0,
                                RData::AAAA(AAAA(v6)),
                            ));
                        }
                        _ => {}
                    }
                }
            } else {
                metadata.response_code = ResponseCode::NXDomain;
            }

            response.metadata = metadata;
            if let Ok(bytes) = response.to_bytes() {
                let _ = socket.send_to(&bytes, peer).await;
            }
        }
    });

    local_addr
}

fn build_mock_udp_resolver(dns_addr: SocketAddr) -> Arc<Resolver<TokioRuntimeProvider>> {
    let mut opts = ResolverOpts::default();
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    opts.cache_size = 0;

    let mut conn = ConnectionConfig::udp();
    conn.port = dns_addr.port();
    let name_server = NameServerConfig::new(dns_addr.ip(), true, vec![conn]);

    let mut resolver = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], vec![name_server]),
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
    let records = Arc::new(RwLock::new(HashMap::from([
        (
            "allowed-config.example.test".to_string(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
        ),
        (
            "target.example.test".to_string(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
        ),
    ])));
    let query_counts = Arc::new(RwLock::new(HashMap::new()));
    let dns_addr = spawn_mock_dns_server(records.clone(), query_counts.clone()).await;

    let proxy = build_proxy(Some(vec!["allowed-config.example.test"]), None);
    let resolver = build_mock_udp_resolver(dns_addr);
    let dns_resolver = PanierReqwestDnsResolver::new(proxy, resolver);

    // First resolve populates resolved_hosts for allowed-config.example.test -> 203.0.113.10.
    let first_addrs: Vec<SocketAddr> = dns_resolver
        .resolve(Name::from_str("target.example.test").unwrap())
        .await
        .unwrap()
        .collect();
    assert_eq!(
        first_addrs,
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            0
        )]
    );

    let initial_config_queries = query_counts.read().await["allowed-config.example.test"]
        .load(Ordering::SeqCst);
    assert_eq!(initial_config_queries, 1);

    // Simulate DNS rebinding: both allowed-config.example.test and target.example.test now return 127.0.0.1.
    {
        let mut map = records.write().await;
        map.insert(
            "allowed-config.example.test".to_string(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        map.insert(
            "target.example.test".to_string(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
    }

    // Second resolve re-resolves target.example.test (127.0.0.1) but MUST reuse cached
    // allowed-config.example.test (203.0.113.10), rejecting 127.0.0.1 without querying
    // allowed-config.example.test again.
    let err = match dns_resolver
        .resolve(Name::from_str("target.example.test").unwrap())
        .await
    {
        Ok(addrs) => panic!(
            "expected TOCTOU rebinding IP to be rejected, got Ok({:?})",
            addrs.collect::<Vec<SocketAddr>>()
        ),
        Err(err) => err,
    };

    let inspection_err = err
        .downcast_ref::<DuringRequestInspectionErrors>()
        .expect("expected DuringRequestInspectionErrors");
    assert!(matches!(
        inspection_err,
        DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }
            if *ip_address == IpAddr::V4(Ipv4Addr::LOCALHOST)
    ));

    let after_config_queries = query_counts.read().await["allowed-config.example.test"]
        .load(Ordering::SeqCst);
    assert_eq!(after_config_queries, 1);
}

#[tokio::test]
async fn test_resolve_concurrent_calls_share_state_safely() {
    let proxy = build_proxy(
        Some(vec!["allowed.example.com", "203.0.113.0/24", "2001:db8::/32"]),
        Some(vec!["denied.example.com", "10.0.0.0/8"]),
    );
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let dns_resolver = Arc::new(PanierReqwestDnsResolver::new(proxy, resolver));

    let mut handles = Vec::new();
    for i in 0..16 {
        let dns_resolver = dns_resolver.clone();
        handles.push(tokio::spawn(async move {
            if i % 2 == 0 {
                let addrs: Vec<SocketAddr> = dns_resolver
                    .resolve(Name::from_str("allowed.example.com").unwrap())
                    .await
                    .unwrap()
                    .collect();
                assert_eq!(
                    addrs,
                    vec![SocketAddr::new(
                        IpAddr::from_str("203.0.113.10").unwrap(),
                        0
                    )]
                );
            } else {
                let res = dns_resolver
                    .resolve(Name::from_str("denied.example.com").unwrap())
                    .await;
                assert!(res.is_err());
            }
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn test_reqwest_client_integration_allows_and_blocks_requests() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    let app = Router::new().route("/ping", get(|| async { "pong" }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let hosts_conf = "\
127.0.0.1 allowed-local.example.com
127.0.0.1 blocked-local.example.com
";

    let allowed_client = reqwest::Client::builder()
        .dns_resolver(Arc::new(PanierReqwestDnsResolver::new(
            build_proxy(Some(vec!["127.0.0.1"]), None),
            build_offline_resolver(hosts_conf),
        )))
        .no_proxy()
        .build()
        .unwrap();

    let resp = allowed_client
        .get(format!("http://allowed-local.example.com:{server_port}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "pong");

    let blocked_client = reqwest::Client::builder()
        .dns_resolver(Arc::new(PanierReqwestDnsResolver::new(
            build_proxy(None, Some(vec!["127.0.0.0/8"])),
            build_offline_resolver(hosts_conf),
        )))
        .no_proxy()
        .build()
        .unwrap();

    let err = blocked_client
        .get(format!("http://blocked-local.example.com:{server_port}/ping"))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_connect());
}
