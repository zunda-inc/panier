#![allow(dead_code)]

use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, Metadata, ResponseCode};
use hickory_resolver::proto::rr::rdata::A;
use hickory_resolver::proto::rr::{RData, Record};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::{Hosts, Resolver};
use panier::appstate::{AppState, build_client_ip_config};
use panier::config_file::{PanierConfig, Proxy};
use panier::config_host::ConfigHost;
use panier::server::build_router;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, UdpSocket};
use url::Url;

pub type MockDnsZone = Arc<Mutex<HashMap<&'static str, (Ipv4Addr, usize)>>>;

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

pub async fn spawn_mock_dns_server(zone: MockDnsZone) -> Arc<Resolver<TokioRuntimeProvider>> {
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
            let key = query
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();

            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata = Metadata::response_from_request(&req.metadata);
            resp.metadata.authoritative = true;
            resp.add_query(query.clone());

            match zone.lock().unwrap().get_mut(key.as_str()).map(|(ip, cnt)| {
                *cnt += 1;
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

pub async fn spawn_panier_server(proxies: HashMap<String, Proxy>, hosts_conf: &str) -> u16 {
    let config = PanierConfig {
        proxies,
        ..PanierConfig::default()
    };

    spawn_panier_server_with_config(config, hosts_conf).await
}

pub async fn spawn_panier_server_with_config(config: PanierConfig, hosts_conf: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let app = build_router(AppState {
        client_ip_config: Arc::new(build_client_ip_config(&config).unwrap()),
        config: Arc::new(config),
        resolver: build_offline_resolver(hosts_conf),
    });

    tokio::spawn(async move {
        let service = app.into_make_service_with_connect_info::<SocketAddr>();
        axum::serve(listener, service).await.unwrap();
    });

    port
}

pub fn proxy_url(panier_port: u16, proxy_name: &str, target_url: &str) -> Url {
    let mut url = Url::parse(&format!(
        "http://127.0.0.1:{panier_port}/proxy/{proxy_name}"
    ))
    .unwrap();
    url.query_pairs_mut().append_pair("req", target_url);
    url
}
