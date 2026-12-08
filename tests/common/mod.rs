#![allow(dead_code)]

use hickory_resolver::config::{LookupIpStrategy, ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::Query;
use hickory_resolver::proto::rr::rdata::{A, AAAA};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::{Hosts, MAX_TTL, Resolver};
use panier::config_file::Proxy;
use panier::config_host::ConfigHost;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

pub fn build_proxy_with_hosts(
    allow_hosts: Option<Vec<&str>>,
    deny_hosts: Option<Vec<&str>>,
) -> Proxy {
    let parse = |hosts: Vec<&str>| {
        hosts
            .into_iter()
            .map(|h| ConfigHost::new(h).unwrap())
            .collect()
    };
    Proxy {
        allow_hosts: allow_hosts.map(parse),
        deny_hosts: deny_hosts.map(parse),
        ..Proxy::new()
    }
}

pub fn build_offline_resolver(hosts_conf: &str) -> Arc<Resolver<TokioRuntimeProvider>> {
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

pub fn build_lookup_ip(host: &str, ips: &[&str]) -> LookupIp {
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
