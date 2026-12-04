use crate::config_file::{Protocol, Proxy};
use thiserror::Error;
use url::Url;

#[derive(Error, Debug, PartialEq)]
pub enum BeforeRequestInspectionErrors {
    #[error("Protocol {requested_protocol} is not allowed")]
    ProtocolNotAllowed { requested_protocol: Protocol },
    #[error("Protocol {requested_protocol} is not supported")]
    ProtocolNotSupported { requested_protocol: String },
    #[error("Port {requested_port} is not allowed")]
    PortNotAllowed { requested_port: u16 },
}

fn extract_url_protocol(url: &Url) -> Result<Protocol, BeforeRequestInspectionErrors> {
    match url.scheme() {
        "https" => Ok(Protocol::Https),
        "http" => Ok(Protocol::Http),
        "" => Ok(Protocol::Http),
        _ => Err(BeforeRequestInspectionErrors::ProtocolNotSupported {
            requested_protocol: url.scheme().to_string(),
        }),
    }
}

pub fn check_is_allowed_protocol_before_request(
    proxy: &Proxy,
    url: &Url,
) -> Result<(), BeforeRequestInspectionErrors> {
    let allow_protocols = &proxy.allow_protocols;
    let deny_protocols = &proxy.deny_protocols;

    let url_protocol = extract_url_protocol(&url)?;

    if allow_protocols.is_none() && deny_protocols.is_none() {
        return Ok(());
    }

    match deny_protocols {
        Some(s) => {
            if s.contains(&url_protocol) {
                return Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
                    requested_protocol: url_protocol,
                });
            }
        }
        None => {}
    }

    match allow_protocols {
        Some(s) => {
            if !s.contains(&url_protocol) {
                return Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
                    requested_protocol: url_protocol,
                });
            }
        }
        None => {}
    }

    Ok(())
}

pub fn check_is_allowed_port_before_request(
    proxy: &Proxy,
    url: &Url,
) -> Result<(), BeforeRequestInspectionErrors> {
    let allow_ports = &proxy.allow_ports;
    let deny_ports = &proxy.deny_ports;

    let url_protocol = extract_url_protocol(&url)?;
    let url_port = match url.port() {
        Some(s) => s,
        None => url_protocol.as_u16(),
    };

    if allow_ports.is_none() && deny_ports.is_none() {
        return Ok(());
    }

    match deny_ports {
        Some(s) => {
            if s.contains(&url_port) {
                return Err(BeforeRequestInspectionErrors::PortNotAllowed {
                    requested_port: url_port,
                });
            }
        }
        None => {}
    }

    match allow_ports {
        Some(s) => {
            if !s.contains(&url_port) {
                return Err(BeforeRequestInspectionErrors::PortNotAllowed {
                    requested_port: url_port,
                });
            }
        }
        None => {}
    }

    Ok(())
}
