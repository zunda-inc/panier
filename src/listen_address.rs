use serde::Deserialize;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, PartialEq, Deserialize, Clone, Copy)]
#[serde(try_from = "String")]
pub struct ListenAddress {
    pub address: IpAddr,
    pub port: u16,
}

impl ListenAddress {
    pub fn new(listen_address: impl Into<String>) -> Result<ListenAddress, ListenAddressError> {
        let listen_address = listen_address.into();

        let separator_pos = match listen_address.rfind(":") {
            Some(s) => Ok(s),
            None => Err(ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            }),
        }?;

        let port_str = &listen_address[(separator_pos + 1)..];
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            })?;
        let address_str = &listen_address[..separator_pos];
        let address = address_str
            // Remove brackets so it can be parsed as an IP address.
            .strip_prefix("[")
            .and_then(|s| s.strip_suffix("]"))
            .unwrap_or(address_str)
            .parse::<IpAddr>()
            .map_err(|_| ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            })?;

        // Check for IPv6 invalid formats
        // For safety, we don't allow formats like "::1:8080"(address is ::1 and port is 8080).
        // It should be "[::1]:8080".
        if address.is_ipv6() && (!address_str.starts_with('[') || !address_str.ends_with(']')) {
            return Err(ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            });
        }

        // Check for IPv4 invalid formats
        if address.is_ipv4() && address_str.contains("[") {
            return Err(ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            });
        }

        // Check for port formats
        if !port_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            });
        }

        Ok(ListenAddress { address, port })
    }

    pub fn to_str(&self) -> String {
        format!(
            "{}:{}",
            match self.address {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{}]", v6),
            },
            self.port
        )
    }
}

impl TryFrom<String> for ListenAddress {
    type Error = ListenAddressError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

#[derive(Error, Debug, PartialEq)]
pub enum ListenAddressError {
    #[error(
        "`{listen_address}` is not a valid listen address format. Write in IPv4 format (e.g. `127.0.0.1:8080`) or IPv6 format (e.g. `[::1]:8080`)"
    )]
    InvalidFormat { listen_address: String },
}
