use crate::config_file::{Protocol, Proxy};
use thiserror::Error;
use url::Url;

#[derive(Error, Debug, PartialEq)]
pub enum BeforeRequestInspectionErrors {
    #[error("Protocol {requested_protocol:?} is not allowed")]
    ProtocolNotAllowed { requested_protocol: Protocol },
    #[error("Protocol {requested_protocol:?} is not supported")]
    ProtocolNotSupported { requested_protocol: String },
    #[error("Protocol is not specified")]
    ProtocolNotSpecified,
}

pub fn check_is_allowed_protocol(
    proxy: &Proxy,
    url: &Url,
) -> Result<(), BeforeRequestInspectionErrors> {
    let allow_protocols = &proxy.allow_protocols;
    let deny_protocols = &proxy.deny_protocols;

    let url_protocol = match url.scheme() {
        "https" => Protocol::Https,
        "http" => Protocol::Http,
        _ => {
            return Err(BeforeRequestInspectionErrors::ProtocolNotSupported {
                requested_protocol: url.scheme().to_string(),
            });
        }
    };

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
