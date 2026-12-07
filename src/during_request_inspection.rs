use crate::config_file::Proxy;
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum DuringRequestInspectionErrors {
    #[error("IP address {ip_address} is not allowed")]
    IPAddressNotAllowed { ip_address: IpAddr },
}

pub fn check_is_allowed_ip_address(
    proxy: &Proxy,
    ip_address: &IpAddr,
    resolved_hosts: &mut HashMap<String, Vec<IpAddr>>,
) -> Result<(), DuringRequestInspectionErrors> {
    let allow_hosts = &proxy.allow_hosts;
    let deny_hosts = &proxy.deny_hosts;

    for x in allow_hosts.as_ref().unwrap_or(&vec![]) {
    }

    todo!()
}
