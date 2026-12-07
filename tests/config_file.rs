use bytesize::ByteSize;
use log::LevelFilter;
use panier::config_file::{
    HttpMethods, HttpResponseValidateContent, HttpResponseValidateContentType, PanierConfig,
    Protocol,
};
use panier::config_host::{ConfigHost, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress};
use panier::listen_address::ListenAddress;
use rstest::rstest;

#[test]
fn test_panier_config_default() {
    let config = PanierConfig::default();

    assert!(config.proxies.is_empty());
    assert_eq!(config.listen, ListenAddress::new("0.0.0.0:8080").unwrap());
    assert_eq!(config.log_level, LevelFilter::Info);
}

#[rstest]
#[case::empty_string("", "0.0.0.0:8080", LevelFilter::Info)]
#[case::comment_only("# comment only\n", "0.0.0.0:8080", LevelFilter::Info)]
#[case::empty_object("{}", "0.0.0.0:8080", LevelFilter::Info)]
#[case::only_listen_ipv4("listen: \"127.0.0.1:9090\"\n", "127.0.0.1:9090", LevelFilter::Info)]
#[case::only_listen_ipv6("listen: \"[::1]:8443\"\n", "[::1]:8443", LevelFilter::Info)]
#[case::log_level_off("log_level: off\n", "0.0.0.0:8080", LevelFilter::Off)]
#[case::log_level_error("log_level: error\n", "0.0.0.0:8080", LevelFilter::Error)]
#[case::log_level_warn("log_level: warn\n", "0.0.0.0:8080", LevelFilter::Warn)]
#[case::log_level_info("log_level: info\n", "0.0.0.0:8080", LevelFilter::Info)]
#[case::log_level_debug("log_level: debug\n", "0.0.0.0:8080", LevelFilter::Debug)]
#[case::log_level_trace("log_level: trace\n", "0.0.0.0:8080", LevelFilter::Trace)]
fn test_deserialize_partial_panier_config_uses_defaults(
    #[case] yaml: &str,
    #[case] expected_listen: &str,
    #[case] expected_log_level: LevelFilter,
) {
    let config: PanierConfig =
        yaml_serde::from_str(yaml).expect("should deserialize partial PanierConfig");

    assert!(config.proxies.is_empty());
    assert_eq!(config.listen, ListenAddress::new(expected_listen).unwrap());
    assert_eq!(config.log_level, expected_log_level);
}

#[test]
fn test_deserialize_empty_proxy_sets_all_fields_to_none() {
    let yaml = r#"
proxies:
  minimal: {}
"#;

    let config: PanierConfig =
        yaml_serde::from_str(yaml).expect("should deserialize minimal proxy");
    assert_eq!(config.listen, ListenAddress::new("0.0.0.0:8080").unwrap());
    assert_eq!(config.log_level, LevelFilter::Info);

    let proxy = config
        .proxies
        .get("minimal")
        .expect("minimal proxy should exist");
    assert!(proxy.allow_protocols.is_none());
    assert!(proxy.deny_protocols.is_none());
    assert!(proxy.allow_ports.is_none());
    assert!(proxy.deny_ports.is_none());
    assert!(proxy.deny_hosts.is_none());
    assert!(proxy.allow_hosts.is_none());
    assert!(proxy.http_allow_methods.is_none());
    assert!(proxy.http_deny_methods.is_none());
    assert!(proxy.http_request_size_limit.is_none());
    assert!(proxy.http_max_redirects.is_none());
    assert!(proxy.http_request_pass_headers.is_none());
    assert!(proxy.http_request_drop_headers.is_none());
    assert!(proxy.http_response_allow_status_codes.is_none());
    assert!(proxy.http_response_deny_status_codes.is_none());
    assert!(proxy.http_response_size_limit.is_none());
    assert!(proxy.http_response_validate_content.is_none());
    assert!(proxy.http_response_pass_headers.is_none());
    assert!(proxy.http_response_drop_headers.is_none());
}

#[test]
fn test_deserialize_full_panier_config() {
    let yaml = r#"
listen: "127.0.0.1:3128"
log_level: debug
proxies:
  api_gateway:
    allow_protocols:
      - https
    deny_protocols:
      - http
    allow_ports:
      - 443
      - 8443
    deny_ports:
      - 22
      - 80
    deny_hosts:
      - "10.0.0.0/8"
      - "127.0.0.1"
    allow_hosts:
      - "api.example.com"
      - "*.trusted.example.org"
    http_allow_methods:
      - get
      - post
    http_deny_methods:
      - trace
      - connect
    http_request_size_limit: "2MB"
    http_max_redirects: 3
    http_request_pass_headers:
      - "Accept"
      - "Content-Type"
    http_request_drop_headers:
      - "Authorization"
    http_response_allow_status_codes:
      - 200
      - 201
    http_response_deny_status_codes:
      - 500
      - 502
    http_response_size_limit: "10MB"
    http_response_validate_content:
      content_type: json
      max_nest_depth: 16
    http_response_pass_headers:
      - "Content-Type"
    http_response_drop_headers:
      - "Server"
  xml_feed:
    http_response_validate_content:
      content_type: xml
      max_nodes: 1000
"#;

    let config: PanierConfig = yaml_serde::from_str(yaml).expect("should deserialize full config");

    assert_eq!(config.listen, ListenAddress::new("127.0.0.1:3128").unwrap());
    assert_eq!(config.log_level, LevelFilter::Debug);
    assert_eq!(config.proxies.len(), 2);

    let api = config
        .proxies
        .get("api_gateway")
        .expect("api_gateway should exist");

    let allow_protocols = api.allow_protocols.as_ref().unwrap();
    assert_eq!(allow_protocols.len(), 1);
    assert!(matches!(allow_protocols[0], Protocol::Https));

    let deny_protocols = api.deny_protocols.as_ref().unwrap();
    assert_eq!(deny_protocols.len(), 1);
    assert!(matches!(deny_protocols[0], Protocol::Http));

    assert_eq!(api.allow_ports.as_deref(), Some(&[443, 8443][..]));
    assert_eq!(api.deny_ports.as_deref(), Some(&[22, 80][..]));

    let deny_hosts = api.deny_hosts.as_ref().unwrap();
    assert_eq!(deny_hosts.len(), 2);
    assert_eq!(
        deny_hosts[0],
        ConfigHost::IpAddress(ConfigIpAddress::new("10.0.0.0/8").unwrap())
    );
    assert_eq!(
        deny_hosts[1],
        ConfigHost::IpAddress(ConfigIpAddress::new("127.0.0.1").unwrap())
    );

    let allow_hosts = api.allow_hosts.as_ref().unwrap();
    assert_eq!(allow_hosts.len(), 2);
    assert_eq!(
        allow_hosts[0],
        ConfigHost::HostName(ConfigHostName::new("api.example.com").unwrap())
    );
    assert_eq!(
        allow_hosts[1],
        ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*.trusted.example.org").unwrap())
    );

    let allow_methods = api.http_allow_methods.as_ref().unwrap();
    assert_eq!(allow_methods.len(), 2);
    assert!(matches!(allow_methods[0], HttpMethods::GET));
    assert!(matches!(allow_methods[1], HttpMethods::POST));

    let deny_methods = api.http_deny_methods.as_ref().unwrap();
    assert_eq!(deny_methods.len(), 2);
    assert!(matches!(deny_methods[0], HttpMethods::TRACE));
    assert!(matches!(deny_methods[1], HttpMethods::CONNECT));

    assert_eq!(api.http_request_size_limit, Some(ByteSize::mb(2)));
    assert_eq!(api.http_max_redirects, Some(3));
    assert_eq!(
        api.http_request_pass_headers.as_deref(),
        Some(&["Accept".to_string(), "Content-Type".to_string()][..])
    );
    assert_eq!(
        api.http_request_drop_headers.as_deref(),
        Some(&["Authorization".to_string()][..])
    );
    assert_eq!(
        api.http_response_allow_status_codes.as_deref(),
        Some(&[200, 201][..])
    );
    assert_eq!(
        api.http_response_deny_status_codes.as_deref(),
        Some(&[500, 502][..])
    );
    assert_eq!(api.http_response_size_limit, Some(ByteSize::mb(10)));

    let validate = api.http_response_validate_content.as_ref().unwrap();
    assert!(matches!(
        validate.content_type,
        HttpResponseValidateContentType::Json
    ));
    assert_eq!(validate.max_nest_depth, Some(16));
    assert_eq!(validate.max_nodes, None);

    assert_eq!(
        api.http_response_pass_headers.as_deref(),
        Some(&["Content-Type".to_string()][..])
    );
    assert_eq!(
        api.http_response_drop_headers.as_deref(),
        Some(&["Server".to_string()][..])
    );

    let xml_feed = config
        .proxies
        .get("xml_feed")
        .expect("xml_feed should exist");
    let xml_validate = xml_feed.http_response_validate_content.as_ref().unwrap();
    assert!(matches!(
        xml_validate.content_type,
        HttpResponseValidateContentType::Xml
    ));
    assert_eq!(xml_validate.max_nest_depth, None);
    assert_eq!(xml_validate.max_nodes, Some(1000));
}

#[test]
fn test_deserialize_all_protocols() {
    let parsed: Vec<Protocol> =
        yaml_serde::from_str("[http, https]").expect("should deserialize all protocols");
    assert_eq!(parsed.len(), 2);
    assert!(matches!(parsed[0], Protocol::Http));
    assert!(matches!(parsed[1], Protocol::Https));
}

#[rstest]
#[case::uppercase_http("HTTP")]
#[case::uppercase_https("HTTPS")]
#[case::mixed_case("Http")]
#[case::unsupported_ftp("ftp")]
#[case::unsupported_ws("ws")]
#[case::empty("")]
fn test_deserialize_invalid_protocol_fails(#[case] input: &str) {
    let yaml = format!("\"{input}\"");
    let result = yaml_serde::from_str::<Protocol>(&yaml);
    assert!(
        result.is_err(),
        "`{input}` should fail to deserialize as Protocol"
    );
}

#[test]
fn test_deserialize_all_http_methods() {
    let yaml = "[get, head, post, put, delete, connect, options, trace, patch]";
    let methods: Vec<HttpMethods> =
        yaml_serde::from_str(yaml).expect("should deserialize all lowercase HTTP methods");

    assert_eq!(methods.len(), 9);
    assert!(matches!(methods[0], HttpMethods::GET));
    assert!(matches!(methods[1], HttpMethods::HEAD));
    assert!(matches!(methods[2], HttpMethods::POST));
    assert!(matches!(methods[3], HttpMethods::PUT));
    assert!(matches!(methods[4], HttpMethods::DELETE));
    assert!(matches!(methods[5], HttpMethods::CONNECT));
    assert!(matches!(methods[6], HttpMethods::OPTIONS));
    assert!(matches!(methods[7], HttpMethods::TRACE));
    assert!(matches!(methods[8], HttpMethods::PATCH));
}

#[rstest]
#[case::uppercase_get("GET")]
#[case::uppercase_post("POST")]
#[case::uppercase_delete("DELETE")]
#[case::mixed_case_get("Get")]
#[case::unsupported_purge("purge")]
#[case::empty("")]
fn test_deserialize_invalid_http_method_fails(#[case] input: &str) {
    let yaml = format!("\"{input}\"");
    let result = yaml_serde::from_str::<HttpMethods>(&yaml);
    assert!(
        result.is_err(),
        "`{input}` should fail to deserialize as HttpMethods"
    );
}

#[rstest]
#[case::json_without_limits("content_type: json\n", true, None, None)]
#[case::json_with_depth("content_type: json\nmax_nest_depth: 32\n", true, Some(32), None)]
#[case::json_with_zero_depth("content_type: json\nmax_nest_depth: 0\n", true, Some(0), None)]
#[case::xml_without_limits("content_type: xml\n", false, None, None)]
#[case::xml_with_max_nodes("content_type: xml\nmax_nodes: 1000\n", false, None, Some(1000))]
fn test_deserialize_validate_content_valid(
    #[case] yaml: &str,
    #[case] expect_json: bool,
    #[case] expected_depth: Option<u32>,
    #[case] expected_nodes: Option<u32>,
) {
    let parsed: HttpResponseValidateContent =
        yaml_serde::from_str(yaml).expect("should deserialize HttpResponseValidateContent");

    if expect_json {
        assert!(matches!(
            parsed.content_type,
            HttpResponseValidateContentType::Json
        ));
    } else {
        assert!(matches!(
            parsed.content_type,
            HttpResponseValidateContentType::Xml
        ));
    }
    assert_eq!(parsed.max_nest_depth, expected_depth);
    assert_eq!(parsed.max_nodes, expected_nodes);
}

#[rstest]
#[case::missing_content_type("max_nest_depth: 10\n")]
#[case::uppercase_json("content_type: JSON\n")]
#[case::uppercase_xml("content_type: XML\n")]
#[case::unsupported_html("content_type: html\n")]
#[case::negative_nest_depth("content_type: json\nmax_nest_depth: -1\n")]
#[case::negative_max_nodes("content_type: xml\nmax_nodes: -1\n")]
fn test_deserialize_validate_content_invalid_fails(#[case] yaml: &str) {
    let result = yaml_serde::from_str::<HttpResponseValidateContent>(yaml);
    assert!(result.is_err());
}

#[rstest]
#[case::bytes_str("\"512B\"", ByteSize::b(512))]
#[case::kilobytes("\"10KB\"", ByteSize::kb(10))]
#[case::kibibytes("\"4KiB\"", ByteSize::kib(4))]
#[case::megabytes("\"5MB\"", ByteSize::mb(5))]
#[case::integer_bytes("1024", ByteSize::b(1024))]
fn test_deserialize_size_limits(#[case] size_yaml: &str, #[case] expected: ByteSize) {
    let yaml = format!(
        "proxies:\n  p:\n    http_request_size_limit: {size_yaml}\n    http_response_size_limit: {size_yaml}\n"
    );
    let config: PanierConfig = yaml_serde::from_str(&yaml).expect("should deserialize ByteSize");
    let proxy = config.proxies.get("p").unwrap();

    assert_eq!(proxy.http_request_size_limit, Some(expected));
    assert_eq!(proxy.http_response_size_limit, Some(expected));
}

#[rstest]
#[case::invalid_listen_hostname("listen: \"localhost:8080\"\n")]
#[case::invalid_listen_unbracketed_ipv6("listen: \"::1:8080\"\n")]
#[case::invalid_listen_port_overflow("listen: \"127.0.0.1:65536\"\n")]
#[case::invalid_log_level("log_level: verbose\n")]
#[case::null_proxy("proxies:\n  default: null\n")]
#[case::allow_port_overflow("proxies:\n  p:\n    allow_ports: [65536]\n")]
#[case::deny_port_negative("proxies:\n  p:\n    deny_ports: [-1]\n")]
#[case::status_code_overflow("proxies:\n  p:\n    http_response_allow_status_codes: [70000]\n")]
#[case::negative_max_redirects("proxies:\n  p:\n    http_max_redirects: -1\n")]
#[case::invalid_request_size("proxies:\n  p:\n    http_request_size_limit: \"invalid\"\n")]
#[case::negative_response_size("proxies:\n  p:\n    http_response_size_limit: \"-10MB\"\n")]
#[case::invalid_allow_host("proxies:\n  p:\n    allow_hosts: [\"https://example.com\"]\n")]
#[case::empty_deny_host("proxies:\n  p:\n    deny_hosts: [\"\"]\n")]
fn test_deserialize_invalid_panier_config_fails(#[case] yaml: &str) {
    let result = yaml_serde::from_str::<PanierConfig>(yaml);
    assert!(
        result.is_err(),
        "expected deserialization failure for:\n{yaml}"
    );
}
