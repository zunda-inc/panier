use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::str::FromStr;

pub struct ConfigHost {
    host: String,
    ipnet: Option<IpNet>,
    pub is_ip_address_range: bool,
    pub is_host_name_pattern: bool,
    pub is_host: bool,
}

impl ConfigHost {
    pub fn new(host: impl Into<String>) -> ConfigHost {
        let host: String = host.into();
        // first, check if it can be parsed as IP address(or it's CIDR range)
        let ip4net = Ipv4Net::from_str(&host);
        let ip6net = Ipv6Net::from_str(&host);
        let ipnet = ip4net.unwrap_or(ip6net);
        ConfigHost { host: host.into() }
    }
}
