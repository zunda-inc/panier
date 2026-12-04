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

        let port = listen_address[(separator_pos + 1)..]
            .parse::<u16>()
            .map_err(|_| ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            })?;
        let address = listen_address[..separator_pos]
            .parse::<IpAddr>()
            .map_err(|_| ListenAddressError::InvalidFormat {
                listen_address: listen_address.clone(),
            })?;

        Ok(ListenAddress { address, port })
    }

    pub fn to_str(&self) -> String {
        format!("{}:{}", self.address, self.port)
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
