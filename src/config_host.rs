use hickory_resolver::proto::rr::Name;
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::LazyLock;
use thiserror::Error;
use wildmatch::WildMatch;

#[derive(Debug, PartialEq, Clone, Deserialize)]
#[serde(try_from = "String")]
pub enum ConfigHost {
    IpAddress(ConfigIpAddress),
    HostName(ConfigHostName),
    HostNamePattern(ConfigHostNamePattern),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct ConfigIpAddress {
    ip_net: IpNet,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ConfigHostName {
    host: String,
}

#[derive(Debug, PartialEq, Clone)]
pub struct ConfigHostNamePattern {
    pattern: WildMatch,
}

static HOST_NAME_PATTERN: &str = r"^((([a-zA-Z0-9_]|[a-zA-Z0-9_][a-zA-Z0-9\-_]*[a-zA-Z0-9_])\.)+([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])|([a-zA-Z0-9_]|[a-zA-Z0-9_][a-zA-Z0-9\-_]*[a-zA-Z0-9_]))$";
static HOST_NAME_PATTERN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(HOST_NAME_PATTERN).unwrap());
static HOST_NAME_WILD_PATTERN: &str = r"^((([a-zA-Z0-9_*?]|[a-zA-Z0-9_*?][a-zA-Z0-9\-_*?]*[a-zA-Z0-9_*?])\.)+([A-Za-z0-9*?]|[A-Za-z0-9*?][A-Za-z0-9\-*?]*[A-Za-z0-9*?])|([a-zA-Z0-9_*?]|[a-zA-Z0-9_*?][a-zA-Z0-9\-_*?]*[a-zA-Z0-9_*?]))$";
static HOST_NAME_WILD_PATTERN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(HOST_NAME_WILD_PATTERN).unwrap());

fn is_valid_dns_length(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| (1..=63).contains(&label.len()))
}

fn parse_ip_net(host: &str) -> Option<IpNet> {
    IpNet::from_str(host)
        .ok()
        // Convert single IP address to /32 (IPv4) or /128 (IPv6) if it does not have a CIDR range.
        .or_else(|| IpAddr::from_str(host).ok().map(IpNet::from))
}

impl ConfigIpAddress {
    pub fn new(host: impl AsRef<str>) -> Result<Self, ConfigHostError> {
        let host = host.as_ref().trim();
        parse_ip_net(host)
            .map(|ip_net| Self { ip_net })
            .ok_or_else(|| ConfigHostError::InvalidHost {
                host_name: host.to_string(),
            })
    }

    pub fn ip_net(&self) -> IpNet {
        self.ip_net
    }

    pub fn is_ip_address_in_range(&self, ip_address: IpAddr) -> bool {
        self.ip_net.contains(&ip_address) || self.ip_net.contains(&ip_address.to_canonical())
    }
}

impl ConfigHostName {
    pub fn new(host: impl AsRef<str>) -> Result<Self, ConfigHostError> {
        // Strip dot suffix(ex. `example.com.` is valid host and `example.com` is also valid host)
        let trimmed = host.as_ref().trim();
        let host = trimmed.strip_suffix('.').unwrap_or(trimmed);

        if parse_ip_net(host).is_none()
            && is_valid_dns_length(host)
            && HOST_NAME_PATTERN_RE.is_match(host)
            && Name::from_ascii(host).is_ok()
        {
            Ok(Self {
                host: host.to_string(),
            })
        } else {
            Err(ConfigHostError::InvalidHost {
                host_name: trimmed.to_string(),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.host
    }

    pub fn as_string(&self) -> String {
        self.host.clone()
    }

    pub fn is_host_matches(&self, host: impl AsRef<str>) -> bool {
        // Strip dot suffix(ex. `example.com.` is valid host and `example.com` is also valid host)
        let host = host.as_ref().trim_end_matches('.');
        self.host.eq_ignore_ascii_case(host)
    }
}

impl ConfigHostNamePattern {
    pub fn new(pattern: impl AsRef<str>) -> Result<Self, ConfigHostError> {
        // Strip dot suffix(ex. `example.com.` is valid host and `example.com` is also valid host)
        let trimmed = pattern.as_ref().trim();
        let pattern = trimmed.strip_suffix('.').unwrap_or(trimmed);

        if parse_ip_net(pattern).is_none()
            && is_valid_dns_length(pattern)
            && !HOST_NAME_PATTERN_RE.is_match(pattern)
            && HOST_NAME_WILD_PATTERN_RE.is_match(pattern)
        {
            Ok(Self {
                pattern: WildMatch::new_case_insensitive(pattern),
            })
        } else {
            Err(ConfigHostError::InvalidHost {
                host_name: trimmed.to_string(),
            })
        }
    }

    pub fn is_host_name_pattern_matches(&self, hostname: impl AsRef<str>) -> bool {
        let hostname = hostname.as_ref().trim_end_matches('.');

        self.pattern.matches(hostname)
    }
}

impl ConfigHost {
    pub fn new(host: impl AsRef<str>) -> Result<ConfigHost, ConfigHostError> {
        let host = host.as_ref().trim();

        if let Ok(config_ip_address) = ConfigIpAddress::new(host) {
            return Ok(ConfigHost::IpAddress(config_ip_address));
        }

        if let Ok(hostname) = ConfigHostName::new(host) {
            return Ok(ConfigHost::HostName(hostname));
        }

        if let Ok(hostname_pattern) = ConfigHostNamePattern::new(host) {
            return Ok(ConfigHost::HostNamePattern(hostname_pattern));
        }

        Err(ConfigHostError::InvalidHost {
            host_name: host.to_string(),
        })
    }

    pub fn is_match_from_url_host_str(&self, url_host: impl AsRef<str>) -> bool {
        let url_host = url_host.as_ref();

        match self {
            ConfigHost::IpAddress(ip) => {
                let host = url_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(url_host);
                IpAddr::from_str(host).is_ok_and(|ip_address| ip.is_ip_address_in_range(ip_address))
            }
            ConfigHost::HostName(host) => host.is_host_matches(url_host),
            ConfigHost::HostNamePattern(pattern) => pattern.is_host_name_pattern_matches(url_host),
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
}
