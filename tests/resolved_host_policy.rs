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
use panier::config_host::ConfigHostName;
use panier::resolved_host_policy::{
    ResolvedConfigHost, ResolvedConfigHostName, ResolvedHostPolicy, ResolvedHostPolicyError,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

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
    let resolved = ResolvedConfigHostName::new(host.clone(), ips.clone());

    assert_eq!(resolved.host(), &host);
    assert_eq!(resolved.ip_addresses(), ips.as_slice());
    assert!(resolved.is_ip_address_matches(IpAddr::from_str("192.168.10.20").unwrap()));
    assert!(resolved.is_ip_address_matches(IpAddr::from_str("::ffff:192.168.10.20").unwrap()));
    assert!(resolved.is_ip_address_matches(IpAddr::from_str("2001:db8::1").unwrap()));
    assert!(!resolved.is_ip_address_matches(IpAddr::from_str("192.168.10.21").unwrap()));
}

#[tokio::test]
async fn test_resolved_config_host_name_resolve() {
    let host = ConfigHostName::new("allowed.example.com").unwrap();
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);

    let resolved = ResolvedConfigHostName::resolve(host.clone(), &resolver)
        .await
        .unwrap();
    assert_eq!(resolved.host(), &host);
    assert_eq!(
        resolved.ip_addresses(),
        &[IpAddr::from_str("203.0.113.10").unwrap()]
    );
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

    let allow = policy.allow_hosts.as_ref().unwrap();
    assert_eq!(allow.len(), 2);
    match &allow[0] {
        ResolvedConfigHost::HostName(resolved_host) => {
            assert_eq!(resolved_host.host().as_str(), "allowed.example.com");
            assert_eq!(
                resolved_host.ip_addresses(),
                &[IpAddr::from_str("203.0.113.10").unwrap()]
            );
        }
        other => panic!("expected HostName, got {other:?}"),
    }
    assert!(matches!(&allow[1], ResolvedConfigHost::HostNamePattern(_)));

    let deny = policy.deny_hosts.as_ref().unwrap();
    assert_eq!(deny.len(), 2);
    match &deny[0] {
        ResolvedConfigHost::HostName(resolved_host) => {
            assert!(
                resolved_host.is_ip_address_matches(IpAddr::from_str("192.168.10.20").unwrap())
            );
            assert!(
                resolved_host.is_ip_address_matches(IpAddr::from_str("2001:db8:bad::1").unwrap())
            );
        }
        other => panic!("expected HostName, got {other:?}"),
    }
    assert!(matches!(&deny[1], ResolvedConfigHost::IpAddress(_)));

    let expected_allowed = [IpAddr::from_str("203.0.113.10").unwrap()];
    assert_eq!(
        policy.resolved_ips_for_host("allowed.example.com"),
        Some(expected_allowed.as_slice())
    );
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

#[tokio::test]
async fn test_from_config_hosts_fails_closed_on_deny_transport_error_and_tolerates_allow_failure_or_nxdomain()
 {
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);

    // 1. Transport/resolver failure (`NoConnections`) on `deny_hosts` MUST fail closed.
    let deny_fail_proxy = build_proxy_with_hosts(None, Some(vec!["missing-deny.example.com"]));
    let err = ResolvedHostPolicy::from_config_hosts(
        deny_fail_proxy.allow_hosts.as_deref(),
        deny_fail_proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("Failed to lookup host missing-deny.example.com. Inner error: ")
    );
    assert!(matches!(
        err,
        ResolvedHostPolicyError::FailedToLookupHost {
            host,
            inner_error: NetError::NoConnections,
        } if host == "missing-deny.example.com"
    ));

    // 2. Lookup failure on one `allow_hosts` entry degrades to empty IPs without breaking healthy `allow_hosts`.
    let partial_allow_proxy = build_proxy_with_hosts(
        Some(vec!["missing-allow.example.com", "allowed.example.com"]),
        None,
    );
    let policy = ResolvedHostPolicy::from_config_hosts(
        partial_allow_proxy.allow_hosts.as_deref(),
        partial_allow_proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();
    assert_eq!(
        policy.resolved_ips_for_host("missing-allow.example.com"),
        None
    );
    assert_eq!(
        policy.resolved_ips_for_host("allowed.example.com"),
        Some([IpAddr::from_str("203.0.113.10").unwrap()].as_slice())
    );
}

#[tokio::test]
async fn test_from_config_hosts_tolerates_nxdomain_in_deny_hosts() {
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
            let name = query.name().to_ascii();
            let host = name.trim_end_matches('.');

            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata = Metadata::response_from_request(&req.metadata);
            resp.metadata.authoritative = true;
            resp.add_query(query.clone());
            if host == "allowed.example.test" {
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    0,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 10))),
                ));
            } else {
                resp.metadata.response_code = ResponseCode::NXDomain;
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

    let proxy = build_proxy_with_hosts(
        Some(vec!["allowed.example.test", "expired-allow.example.test"]),
        Some(vec!["expired-deny.example.test"]),
    );
    let policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();

    assert_eq!(
        policy.resolved_ips_for_host("allowed.example.test"),
        Some([IpAddr::from_str("203.0.113.10").unwrap()].as_slice())
    );
    assert_eq!(
        policy.resolved_ips_for_host("expired-allow.example.test"),
        None
    );
    assert_eq!(
        policy.resolved_ips_for_host("expired-deny.example.test"),
        None
    );
}

#[tokio::test]
async fn test_from_config_hosts_deduplicates_case_insensitive_hostnames() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_addr = socket.local_addr().unwrap();
    let query_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let counts_clone = query_counts.clone();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let req = match Message::from_bytes(&buf[..len]) {
                Ok(req) => req,
                Err(_) => continue,
            };
            let query = match req.queries.first() {
                Some(query) => query,
                None => continue,
            };
            let key = query
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            *counts_clone.lock().unwrap().entry(key).or_insert(0) += 1;

            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata = Metadata::response_from_request(&req.metadata);
            resp.metadata.authoritative = true;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(query.clone());
            resp.add_answer(Record::from_rdata(
                query.name().clone(),
                0,
                RData::A(A(Ipv4Addr::new(203, 0, 113, 42))),
            ));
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

    assert_eq!(query_counts.lock().unwrap()["shared.example.test"], 1);
    let expected_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    assert!(matches!(
        &policy.allow_hosts.unwrap()[0],
        ResolvedConfigHost::HostName(h) if h.ip_addresses() == [expected_ip]
    ));
    assert!(matches!(
        &policy.deny_hosts.unwrap()[0],
        ResolvedConfigHost::HostName(h) if h.ip_addresses() == [expected_ip]
    ));
}
