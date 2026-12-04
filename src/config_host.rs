use ipnet::{Ipv4Net, Ipv6Net};
use regex::Regex;
use std::str::FromStr;
use std::sync::LazyLock;
use thiserror::Error;

pub struct ConfigHost {
    host: String,
    ip4net: Option<Ipv4Net>,
    ip6net: Option<Ipv6Net>,
    pub is_ip_address_range: bool,
    pub is_host_name_pattern: bool,
    pub is_host: bool,
}

static HOST_NAME_PATTERN: &str = r"^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-\_]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$";
static HOST_NAME_PATTERN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(HOST_NAME_PATTERN).unwrap());
static HOST_NAME_WILD_PATTERN: &str = r"^(([a-zA-Z0-9*?]|[a-zA-Z0-9*?][a-zA-Z0-9\-_*?]*[a-zA-Z0-9*?])\.)*([A-Za-z0-9*?]|[A-Za-z0-9*?][A-Za-z0-9\-*?]*[A-Za-z0-9*?])$";
static HOST_NAME_WILD_PATTERN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(HOST_NAME_WILD_PATTERN).unwrap());

impl ConfigHost {
    pub fn new(host: impl Into<String>) -> Result<ConfigHost, ConfigHostError> {
        let host: String = host.into().trim().to_string();
        // first, check if it can be parsed as IP address(or it's CIDR range)
        let ip4net = Ipv4Net::from_str(&host).ok();
        let ip6net = Ipv6Net::from_str(&host).ok();
        let is_ip_address_range = ip4net.is_some() || ip6net.is_some();
        let is_host_name_pattern = HOST_NAME_WILD_PATTERN_RE.is_match(&host);
        let is_host = HOST_NAME_PATTERN_RE.is_match(&host);

        if !is_ip_address_range && !is_host_name_pattern && !is_host {
            return Err(ConfigHostError::InvalidHost {
                host_name: host.clone(),
            });
        }

        Ok(ConfigHost {
            host: host.into(),
            ip4net,
            ip6net,
            is_ip_address_range,
            is_host_name_pattern: !is_ip_address_range && is_host_name_pattern,
            is_host: !is_ip_address_range && !is_host_name_pattern && is_host,
        })
    }
}

#[derive(Error, Debug)]
pub enum ConfigHostError {
    #[error("Invalid host name: {host_name}")]
    InvalidHost { host_name: String },
}
