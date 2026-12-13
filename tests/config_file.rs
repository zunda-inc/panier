use bytesize::ByteSize;
use log::LevelFilter;
use panier::config_file::{
    HttpMethods, HttpResponseValidateContent, PanierConfig, Protocol, Proxy,
};
use panier::config_host::ConfigHost;
use panier::listen_address::ListenAddress;
use rstest::rstest;
use std::collections::HashMap;

#[test]
fn test_panier_config_default() {
    let config = PanierConfig::default();

    assert!(config.proxies.is_empty());
    assert_eq!(config.listen, ListenAddress::new("0.0.0.0:8080").unwrap());
    assert_eq!(config.log_level, LevelFilter::Info);
}

#[rstest]
#[case::empty_string("", "0.0.0.0:8080", LevelFilter::Info)]
#[case::empty_object("{}", "0.0.0.0:8080", LevelFilter::Info)]
#[case::custom_listen("listen: \"[::1]:8443\"\n", "[::1]:8443", LevelFilter::Info)]
#[case::custom_log_level("log_level: debug\n", "0.0.0.0:8080", LevelFilter::Debug)]
fn test_deserialize_partial_panier_config_uses_defaults(
    #[case] yaml: &str,
    #[case] expected_listen: &str,
    #[case] expected_log_level: LevelFilter,
) {
    let config: PanierConfig = yaml_serde::from_str(yaml).unwrap();

    assert!(config.proxies.is_empty());
    assert_eq!(config.listen, ListenAddress::new(expected_listen).unwrap());
    assert_eq!(config.log_level, expected_log_level);
}

#[test]
fn test_deserialize_empty_proxy_sets_all_fields_to_none() {
    let config: PanierConfig = yaml_serde::from_str("proxies:\n  minimal: {}\n").unwrap();
    assert_eq!(config.proxies.get("minimal"), Some(&Proxy::default()));
}

#[test]
fn test_deserialize_full_panier_config() {
    let yaml = r#"
listen: "127.0.0.1:3128"
log_level: debug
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
    http_follow_redirects: false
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
        log_level: LevelFilter::Debug,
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
                    http_follow_redirects: false,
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

#[test]
fn test_deserialize_all_protocols_and_http_methods() {
    let protocols: Vec<Protocol> = yaml_serde::from_str("[http, https]").unwrap();
    assert_eq!(protocols, vec![Protocol::Http, Protocol::Https]);

    let methods: Vec<HttpMethods> =
        yaml_serde::from_str("[get, head, post, put, delete, options, trace, patch]").unwrap();
    assert_eq!(
        methods,
        vec![
            HttpMethods::GET,
            HttpMethods::HEAD,
            HttpMethods::POST,
            HttpMethods::PUT,
            HttpMethods::DELETE,
            HttpMethods::OPTIONS,
            HttpMethods::TRACE,
            HttpMethods::PATCH,
        ]
    );
}

#[rstest]
#[case::uppercase_protocol("\"HTTP\"")]
#[case::unsupported_protocol("\"ftp\"")]
fn test_deserialize_invalid_protocol_fails(#[case] yaml: &str) {
    assert!(yaml_serde::from_str::<Protocol>(yaml).is_err());
}

#[rstest]
#[case::uppercase_method("\"GET\"")]
#[case::unsupported_method("\"purge\"")]
#[case::connect_method("\"connect\"")]
fn test_deserialize_invalid_http_method_fails(#[case] yaml: &str) {
    assert!(yaml_serde::from_str::<HttpMethods>(yaml).is_err());
}

#[rstest]
#[case::missing_content_type("max_nest_depth: 10\n")]
#[case::uppercase_json("content_type: JSON\n")]
#[case::unsupported_html("content_type: html\n")]
#[case::unknown_field("content_type: json\nmax_depth: 10\n")]
#[case::json_with_max_nodes("content_type: json\nmax_nodes: 10\n")]
#[case::xml_with_max_nest_depth("content_type: xml\nmax_nest_depth: 10\n")]
fn test_deserialize_validate_content_invalid_fails(#[case] yaml: &str) {
    assert!(yaml_serde::from_str::<HttpResponseValidateContent>(yaml).is_err());
}

#[rstest]
#[case::invalid_listen("listen: \"localhost:8080\"\n")]
#[case::invalid_log_level("log_level: verbose\n")]
#[case::null_proxy("proxies:\n  default: null\n")]
#[case::invalid_size("proxies:\n  p:\n    http_request_size_limit: \"invalid\"\n")]
#[case::invalid_host("proxies:\n  p:\n    allow_hosts: [\"https://example.com\"]\n")]
#[case::unknown_root_field("listen_addr: \"127.0.0.1:8080\"\n")]
#[case::unknown_proxy_field("proxies:\n  p:\n    deny_host: [\"example.com\"]\n")]
#[case::empty_proxy_name("proxies:\n  \"\": {}\n")]
#[case::slash_in_proxy_name("proxies:\n  \"v1/api\": {}\n")]
#[case::dotdot_proxy_name("proxies:\n  \"..\": {}\n")]
#[case::whitespace_in_proxy_name("proxies:\n  \"my proxy\": {}\n")]
#[case::status_code_999("proxies:\n  p:\n    http_response_allow_status_codes: [999]\n")]
#[case::status_code_600("proxies:\n  p:\n    http_response_deny_status_codes: [600]\n")]
#[case::status_code_below_100("proxies:\n  p:\n    http_response_allow_status_codes: [99]\n")]
#[case::empty_header_name("proxies:\n  p:\n    http_request_pass_headers: [\"\"]\n")]
#[case::invalid_header_name_space(
    "proxies:\n  p:\n    http_request_drop_headers: [\"Bad Header\"]\n"
)]
#[case::invalid_response_header_name_colon(
    "proxies:\n  p:\n    http_response_pass_headers: [\"X-Bad:Header\"]\n"
)]
fn test_deserialize_invalid_panier_config_fails(#[case] yaml: &str) {
    assert!(yaml_serde::from_str::<PanierConfig>(yaml).is_err());
}
