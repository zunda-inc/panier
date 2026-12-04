use crate::config_host::ConfigHost;
use crate::listen_address::ListenAddress;
use bytesize::ByteSize;
use log::LevelFilter;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Clone, Deserialize, Debug)]
#[serde(default)]
pub struct PanierConfig {
    pub proxies: HashMap<String, Proxy>,
    pub listen: ListenAddress,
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

#[derive(Clone, Deserialize, Debug)]
pub struct Proxy {
    pub allow_protocols: Option<Vec<Protocol>>,
    pub deny_protocols: Option<Vec<Protocol>>,
    pub allow_ports: Option<Vec<u16>>,
    pub deny_ports: Option<Vec<u16>>,
    pub deny_hosts: Option<Vec<ConfigHost>>,
    pub allow_hosts: Option<Vec<ConfigHost>>,
    pub http_allow_methods: Option<Vec<HttpMethods>>,
    pub http_deny_methods: Option<Vec<HttpMethods>>,
    pub http_request_size_limit: Option<ByteSize>,
    pub http_max_redirects: Option<u32>,
    pub http_request_pass_headers: Option<Vec<String>>,
    pub http_request_drop_headers: Option<Vec<String>>,
    pub http_response_allow_status_codes: Option<Vec<u16>>,
    pub http_response_deny_status_codes: Option<Vec<u16>>,
    pub http_response_size_limit: Option<ByteSize>,
    pub http_response_validate_content: Option<HttpResponseValidateContent>,
    pub http_response_pass_headers: Option<Vec<String>>,
    pub http_response_drop_headers: Option<Vec<String>>,
}

#[derive(Clone, Deserialize, Debug)]
pub struct HttpResponseValidateContent {
    pub content_type: HttpResponseValidateContentType,
    pub max_nest_depth: Option<u32>,
}

#[derive(Clone, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum HttpResponseValidateContentType {
    Json,
    Xml,
}

#[derive(Clone, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http,
    Https,
}

impl Protocol {
    pub fn as_u16(&self) -> u16 {
        match self {
            Protocol::Http => 80,
            Protocol::Https => 443,
        }
    }
}

#[derive(Clone, Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum HttpMethods {
    GET,
    HEAD,
    POST,
    PUT,
    DELETE,
    CONNECT,
    OPTIONS,
    TRACE,
    PATCH,
}
