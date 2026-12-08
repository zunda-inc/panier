use crate::config_file::{HttpMethods, Protocol, Proxy};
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
    #[error("Host {requested_host} is not allowed")]
    HostNotAllowed { requested_host: String },
    #[error("Host from url `{url}` is unknown")]
    HostUnknown { url: Url },
    #[error("HTTP method {requested_method} is not allowed")]
    HttpMethodNotAllowed { requested_method: HttpMethods },
    #[error("Request body size {estimated_size_bytes} exceeds limit {max_size_bytes}")]
    RequestBodyTooLarge {
        max_size_bytes: u64,
        estimated_size_bytes: u64,
    },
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

pub fn check_is_allowed_host_pattern(
    proxy: &Proxy,
    url: &Url,
) -> Result<(), BeforeRequestInspectionErrors> {
    let allow_hosts = &proxy.allow_hosts;
    let deny_hosts = &proxy.deny_hosts;

    let url_host = match url.host_str() {
        Some(s) => s,
        None => {
            return Err(BeforeRequestInspectionErrors::HostUnknown { url: url.clone() });
        }
    };

    if allow_hosts.is_none() && deny_hosts.is_none() {
        return Ok(());
    }

    match deny_hosts {
        Some(s) => {
            if s.iter().any(|ch| ch.is_match_from_url_host_str(url_host)) {
                return Err(BeforeRequestInspectionErrors::HostNotAllowed {
                    requested_host: url_host.to_string(),
                });
            }
        }
        None => {}
    }

    match allow_hosts {
        Some(s) => {
            if !s.iter().any(|ch| ch.is_match_from_url_host_str(url_host)) {
                return Err(BeforeRequestInspectionErrors::HostNotAllowed {
                    requested_host: url_host.to_string(),
                });
            }
        }
        None => {}
    }

    Ok(())
}

pub fn check_is_allowed_http_methods(
    proxy: &Proxy,
    http_method: &HttpMethods,
) -> Result<(), BeforeRequestInspectionErrors> {
    let allow_methods = &proxy.http_allow_methods;
    let deny_methods = &proxy.http_deny_methods;

    if allow_methods.is_none() && deny_methods.is_none() {
        return Ok(());
    }

    match deny_methods {
        Some(s) => {
            if s.contains(http_method) {
                return Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
                    requested_method: http_method.clone(),
                });
            }
        }
        None => {}
    }

    match allow_methods {
        Some(s) => {
            if !s.contains(http_method) {
                return Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
                    requested_method: http_method.clone(),
                });
            }
        }
        None => {}
    }

    Ok(())
}

pub fn check_is_allowed_estimated_body_size(
    proxy: &Proxy,
    estimated_body_size_bytes: u64,
) -> Result<(), BeforeRequestInspectionErrors> {
    let max_body_size_bytes = proxy.http_request_size_limit.and_then(|s| Some(s.as_u64()));

    if max_body_size_bytes.is_none() {
        return Ok(());
    }

    match max_body_size_bytes {
        Some(max_body_size_bytes) => {
            if estimated_body_size_bytes > max_body_size_bytes {
                return Err(BeforeRequestInspectionErrors::RequestBodyTooLarge {
                    max_size_bytes: max_body_size_bytes,
                    estimated_size_bytes: estimated_body_size_bytes,
                });
            }
        }
        None => {}
    }

    Ok(())
}

pub fn inspect_before_request(
    proxy: &Proxy,
    url: &Url,
    http_method: &HttpMethods,
    estimated_body_size_bytes: u64,
) -> Vec<Result<(), BeforeRequestInspectionErrors>> {
    vec![
        check_is_allowed_protocol_before_request(proxy, url),
        check_is_allowed_port_before_request(proxy, url),
        check_is_allowed_host_pattern(proxy, url),
        check_is_allowed_http_methods(proxy, http_method),
        check_is_allowed_estimated_body_size(proxy, estimated_body_size_bytes),
    ]
}
