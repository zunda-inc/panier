use crate::config_file::Proxy;
use reqwest::dns::{Name, Resolve, Resolving};
use std::collections::HashMap;
use std::net::IpAddr;

pub struct PanierReqwestDnsResolver {
    proxy: Proxy,
    // To avoid causing TOCTOU vulnerabilities, we use a shared HashMap to cache resolved hosts.
    resolved_hosts: HashMap<String, Vec<IpAddr>>,
}

impl Resolve for PanierReqwestDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async { todo!() })
    }
}
