use bytesize::ByteSize;
use panier::config_file::{
    HttpMethods, HttpResponseValidateContent, PanierConfig, Protocol, Proxy,
};
use panier::config_host::ConfigHost;
use panier::listen_address::ListenAddress;
use rstest::rstest;
use std::collections::HashMap;
use tracing::level_filters::LevelFilter;

#[test]
fn test_deserialize_minimal_config_uses_defaults() {
    let config: PanierConfig = yaml_serde::from_str("proxies:\n  minimal: {}\n").unwrap();

    assert_eq!(config.listen, ListenAddress::new("0.0.0.0:8080").unwrap());
    assert_eq!(config.log_level, LevelFilter::INFO);
    assert!(!config.json_log);
    assert!(config.trusted_proxies.is_empty());
    assert_eq!(config.proxies.get("minimal"), Some(&Proxy::default()));
}

#[test]
fn test_deserialize_full_panier_config() {
    let yaml = r#"
listen: "127.0.0.1:3128"
log_level: debug
json_log: true
trusted_proxies: ["10.0.0.0/8", "192.0.2.1", "fd00::/8"]
proxies:
  api_gateway:
    allow_protocols: [https]
    deny_protocols: [http]
    allow_ports: [443, 8443]
    deny_ports: [22, 80]
    deny_hosts: ["10.0.0.0/8", "127.0.0.1"]
    allow_hosts: ["api.example.com", "*.trusted.example.org"]
    http_allow_methods: [get, post]
    http_deny_methods: [trace]
    http_request_size_limit: "2MB"
    http_max_redirects: 3
    http_request_pass_headers: ["Accept", "Content-Type"]
    http_request_drop_headers: ["Authorization"]
    http_response_allow_status_codes: [200, 201]
    http_response_deny_status_codes: [500, 502]
    http_response_size_limit: "10MB"
    http_response_validate_content:
      content_type: json
      max_nest_depth: 16
    http_response_pass_headers: ["Content-Type"]
    http_response_drop_headers: ["Server"]
  xml_feed:
    http_response_validate_content:
      content_type: xml
      max_nodes: 1000
"#;

    let config: PanierConfig = yaml_serde::from_str(yaml).unwrap();

    let expected = PanierConfig {
        listen: ListenAddress::new("127.0.0.1:3128").unwrap(),
        log_level: LevelFilter::DEBUG,
        json_log: true,
        trusted_proxies: vec![
            "10.0.0.0/8".parse().unwrap(),
            "192.0.2.1/32".parse().unwrap(),
            "fd00::/8".parse().unwrap(),
        ],
        proxies: HashMap::from([
            (
                "api_gateway".to_string(),
                Proxy {
                    allow_protocols: Some(vec![Protocol::Https]),
                    deny_protocols: Some(vec![Protocol::Http]),
                    allow_ports: Some(vec![443, 8443]),
                    deny_ports: Some(vec![22, 80]),
                    deny_hosts: Some(vec![
                        ConfigHost::new("10.0.0.0/8").unwrap(),
                        ConfigHost::new("127.0.0.1").unwrap(),
                    ]),
                    allow_hosts: Some(vec![
                        ConfigHost::new("api.example.com").unwrap(),
                        ConfigHost::new("*.trusted.example.org").unwrap(),
                    ]),
                    http_allow_methods: Some(vec![HttpMethods::GET, HttpMethods::POST]),
                    http_deny_methods: Some(vec![HttpMethods::TRACE]),
                    http_request_size_limit: Some(ByteSize::mb(2)),
                    http_max_redirects: 3,
                    http_request_pass_headers: Some(vec![
                        "Accept".to_string(),
                        "Content-Type".to_string(),
                    ]),
                    http_request_drop_headers: Some(vec!["Authorization".to_string()]),
                    http_response_allow_status_codes: Some(vec![200, 201]),
                    http_response_deny_status_codes: Some(vec![500, 502]),
                    http_response_size_limit: Some(ByteSize::mb(10)),
                    http_response_validate_content: Some(HttpResponseValidateContent::Json {
                        max_nest_depth: Some(16),
                    }),
                    http_response_pass_headers: Some(vec!["Content-Type".to_string()]),
                    http_response_drop_headers: Some(vec!["Server".to_string()]),
                },
            ),
            (
                "xml_feed".to_string(),
                Proxy {
                    http_response_validate_content: Some(HttpResponseValidateContent::Xml {
                        max_nodes: Some(1000),
                    }),
                    ..Proxy::default()
                },
            ),
        ]),
    };

    assert_eq!(config, expected);
}

#[rstest]
#[case::unknown_root_field("listen_addr: \"127.0.0.1:8080\"\n")]
#[case::unknown_proxy_field("proxies:\n  p:\n    deny_host: [\"example.com\"]\n")]
#[case::unknown_validate_content_field(
    "proxies:\n  p:\n    http_response_validate_content:\n      content_type: json\n      max_depth: 10\n"
)]
fn test_deserialize_unknown_fields_fail(#[case] yaml: &str) {
    assert!(yaml_serde::from_str::<PanierConfig>(yaml).is_err());
}
