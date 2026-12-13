use crate::config_host::ConfigHost;
use crate::listen_address::ListenAddress;
use axum::http::HeaderName;
use bytesize::ByteSize;
use enum_display::EnumDisplay;
use log::LevelFilter;
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;

/// Root configuration for Panier.
#[derive(Clone, Deserialize, Debug, PartialEq)]
#[serde(remote = "Self", default, deny_unknown_fields)]
pub struct PanierConfig {
    /// Named proxy profiles keyed by proxy name.
    pub proxies: HashMap<String, Proxy>,
    /// Address and port the server listens on.
    pub listen: ListenAddress,
    /// Minimum log level to output.
    pub log_level: LevelFilter,
}

impl Default for PanierConfig {
    fn default() -> Self {
        PanierConfig {
            proxies: HashMap::new(),
            listen: ListenAddress::new("0.0.0.0:8080").unwrap(),
            log_level: LevelFilter::Info,
        }
    }
}

/// Filtering and validation rules for a single proxy profile.
#[derive(Clone, Deserialize, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Proxy {
    /// Allowed upstream URL schemes.
    pub allow_protocols: Option<Vec<Protocol>>,
    /// Denied upstream URL schemes.
    pub deny_protocols: Option<Vec<Protocol>>,
    /// Allowed destination port numbers.
    pub allow_ports: Option<Vec<u16>>,
    /// Denied destination port numbers.
    pub deny_ports: Option<Vec<u16>>,
    /// Denied destination hosts, wildcard patterns, or CIDR ranges.
    /// Trade-off: Wildcard patterns match hostnames only and cannot block other hosts resolving to the same IP.
    pub deny_hosts: Option<Vec<ConfigHost>>,
    /// Allowed destination hosts, wildcard patterns, or CIDR ranges.
    /// Trade-off: Wildcard patterns skip allow-list IP verification after DNS resolution; pair with `deny_hosts` CIDRs to block private IPs.
    pub allow_hosts: Option<Vec<ConfigHost>>,
    /// Allowed HTTP request methods.
    pub http_allow_methods: Option<Vec<HttpMethods>>,
    /// Denied HTTP request methods.
    pub http_deny_methods: Option<Vec<HttpMethods>>,
    /// Maximum allowed HTTP request body size.
    pub http_request_size_limit: Option<ByteSize>,
    /// Whether to follow upstream HTTP `3xx` redirects. Default is `true`.
    /// When `false`, `3xx` responses are returned directly to the client without following `Location`.
    pub http_follow_redirects: bool,
    /// Maximum number of HTTP redirects to follow when `http_follow_redirects` is `true`. Default is 10.
    pub http_max_redirects: u32,
    /// Request header names explicitly forwarded to the upstream.
    pub http_request_pass_headers: Option<Vec<String>>,
    /// Request header names stripped before forwarding to the upstream.
    pub http_request_drop_headers: Option<Vec<String>>,
    /// Allowed upstream HTTP response status codes.
    pub http_response_allow_status_codes: Option<Vec<u16>>,
    /// Denied upstream HTTP response status codes.
    pub http_response_deny_status_codes: Option<Vec<u16>>,
    /// Maximum allowed upstream HTTP response body size.
    pub http_response_size_limit: Option<ByteSize>,
    /// Content validation settings for the upstream HTTP response body.
    pub http_response_validate_content: Option<HttpResponseValidateContent>,
    /// Response header names explicitly forwarded to the client.
    pub http_response_pass_headers: Option<Vec<String>>,
    /// Response header names stripped before returning to the client.
    pub http_response_drop_headers: Option<Vec<String>>,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            allow_protocols: None,
            deny_protocols: None,
            allow_ports: None,
            deny_ports: None,
            deny_hosts: None,
            allow_hosts: None,
            http_allow_methods: None,
            http_deny_methods: None,
            http_request_size_limit: None,
            http_follow_redirects: true,
            http_max_redirects: 10,
            http_request_pass_headers: None,
            http_request_drop_headers: None,
            http_response_allow_status_codes: None,
            http_response_deny_status_codes: None,
            http_response_size_limit: None,
            http_response_validate_content: None,
            http_response_pass_headers: None,
            http_response_drop_headers: None,
        }
    }
}

impl Proxy {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<'de> Deserialize<'de> for PanierConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let config = Self::deserialize(deserializer)?;
        for (name, proxy) in &config.proxies {
            if name.is_empty()
                || matches!(name.as_str(), "." | "..")
                || name.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '%' | '\\')
                })
            {
                return Err(serde::de::Error::custom(format!(
                    "invalid proxy name `{name}`"
                )));
            }
            for &code in proxy
                .http_response_allow_status_codes
                .iter()
                .chain(&proxy.http_response_deny_status_codes)
                .flatten()
            {
                if !(100..=599).contains(&code) {
                    return Err(serde::de::Error::custom(format!(
                        "invalid HTTP status code `{code}`"
                    )));
                }
            }
            for header_name in [
                &proxy.http_request_pass_headers,
                &proxy.http_request_drop_headers,
                &proxy.http_response_pass_headers,
                &proxy.http_response_drop_headers,
            ]
            .into_iter()
            .flatten()
            .flatten()
            {
                HeaderName::from_bytes(header_name.as_bytes()).map_err(serde::de::Error::custom)?;
            }
        }
        Ok(config)
    }
}

/// Content validation rules for an HTTP response body.
#[derive(Clone, Deserialize, Debug, PartialEq)]
#[serde(tag = "content_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpResponseValidateContent {
    // content_type: json
    Json {
        /// Maximum allowed nesting depth of JSON data.
        max_nest_depth: Option<u32>,
    },
    // content_type: xml
    // Trade-off: DTDs (`<!DOCTYPE ...>`) are rejected to prevent XXE and Billion Laughs entity expansion.
    Xml {
        /// Maximum allowed number of nodes in XML data.
        max_nodes: Option<u32>,
    },
}

/// Supported formats for HTTP response body validation.
#[derive(Clone, Deserialize, Debug, PartialEq, EnumDisplay)]
#[serde(rename_all = "snake_case")]
pub enum HttpResponseValidateContentType {
    Json,
    Xml,
}

/// Supported upstream protocols.
#[derive(Clone, Deserialize, Debug, PartialEq, EnumDisplay)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http,
    Https,
}

impl Protocol {
    /// Returns the default port number for this protocol.
    pub fn as_u16(&self) -> u16 {
        match self {
            Protocol::Http => 80,
            Protocol::Https => 443,
        }
    }
}

/// Supported HTTP request methods.
#[derive(Clone, Deserialize, Debug, PartialEq, EnumDisplay)]
#[serde(rename_all = "lowercase")]
pub enum HttpMethods {
    GET,
    HEAD,
    POST,
    PUT,
    DELETE,
    OPTIONS,
    TRACE,
    PATCH,
}
