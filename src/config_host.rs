use ipnet::{Ipv4Net, Ipv6Net};
use regex::Regex;
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;
use thiserror::Error;
use wildmatch::WildMatch;

#[derive(Debug, PartialEq, Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct ConfigHost {
    pub host: String,
    ip4net: Option<Ipv4Net>,
    ip6net: Option<Ipv6Net>,
    pub config_host_type: ConfigHostType,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum ConfigHostType {
    IpAddress,
    HostName,
    HostNamePattern,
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
        let ip4net = Ipv4Net::from_str(&host)
            .ok()
            // Convert to /32 if it does not have range
            .or_else(|| Ipv4Addr::from_str(&host).ok().map(Ipv4Net::from));
        let ip6net = Ipv6Net::from_str(&host)
            .ok()
            // Convert to /128 if it does not have range
            .or_else(|| Ipv6Addr::from_str(&host).ok().map(Ipv6Net::from));
        let is_ip_address_range = ip4net.is_some() || ip6net.is_some();
        let is_host_name_pattern = HOST_NAME_WILD_PATTERN_RE.is_match(&host);
        let is_host = HOST_NAME_PATTERN_RE.is_match(&host);

        if !is_ip_address_range && !is_host_name_pattern && !is_host {
            return Err(ConfigHostError::InvalidHost {
                host_name: host.clone(),
            });
        }

        Ok(ConfigHost {
            host,
            ip4net,
            ip6net,
            config_host_type: if is_ip_address_range {
                ConfigHostType::IpAddress
            } else if is_host {
                ConfigHostType::HostName
            } else {
                ConfigHostType::HostNamePattern
            },
        })
    }

    pub fn is_host_matches(&self, host: impl Into<String>) -> Result<bool, ConfigHostError> {
        if self.config_host_type != ConfigHostType::HostName {
            return Err(ConfigHostError::WrongMatchUsagePattern {
                host_name: host.into(),
                config_host_type: self.config_host_type,
                expected_config_host_type: ConfigHostType::HostName,
            });
        }

        Ok(self.host == host.into())
    }

    pub fn is_ip_address_in_range(&self, ip_address: IpAddr) -> Result<bool, ConfigHostError> {
        if self.config_host_type != ConfigHostType::IpAddress {
            return Err(ConfigHostError::WrongMatchUsagePattern {
                host_name: ip_address.to_string(),
                config_host_type: self.config_host_type,
                expected_config_host_type: ConfigHostType::IpAddress,
            });
        }

        let in_range = match ip_address {
            IpAddr::V4(v4) => self.ip4net.is_some_and(|net| net.contains(&v4)),
            IpAddr::V6(v6) => self.ip6net.is_some_and(|net| net.contains(&v6)),
        };

        Ok(in_range)
    }

    pub fn is_host_name_pattern_matches(
        &self,
        hostname: impl Into<String>,
    ) -> Result<bool, ConfigHostError> {
        let hostname = hostname.into();
        if self.config_host_type != ConfigHostType::HostNamePattern {
            return Err(ConfigHostError::WrongMatchUsagePattern {
                host_name: hostname,
                config_host_type: self.config_host_type,
                expected_config_host_type: ConfigHostType::HostNamePattern,
            });
        }

        Ok(WildMatch::new(&self.host).matches(&hostname))
    }

    pub fn is_match_from_url_host_str(
        &self,
        url_host: impl Into<String>,
    ) -> Result<bool, ConfigHostError> {
        let url_host = url_host.into();

        match self.config_host_type {
            ConfigHostType::IpAddress => {
                let host = url_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(&url_host);
                match IpAddr::from_str(host) {
                    Ok(ip_address) => self.is_ip_address_in_range(ip_address),
                    Err(_) => Ok(false),
                }
            }
            ConfigHostType::HostName => self.is_host_matches(url_host),
            ConfigHostType::HostNamePattern => self.is_host_name_pattern_matches(url_host),
        }
    }
}

impl TryFrom<String> for ConfigHost {
    type Error = ConfigHostError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        ConfigHost::new(value)
    }
}

#[derive(Error, Debug, PartialEq)]
pub enum ConfigHostError {
    #[error("Invalid host name: {host_name}")]
    InvalidHost { host_name: String },
    #[error(
        "Wrong match usage pattern: {host_name}, expected {expected_config_host_type:?}, got {config_host_type:?}"
    )]
    WrongMatchUsagePattern {
        host_name: String,
        config_host_type: ConfigHostType,
        expected_config_host_type: ConfigHostType,
    },
}
