mod common;

use bytesize::ByteSize;
use panier::before_request_inspection::{
    BeforeRequestInspectionErrors, check_is_allowed_estimated_request_body_size,
    check_is_allowed_host_pattern, check_is_allowed_http_methods,
    check_is_allowed_port_before_request, check_is_allowed_protocol_before_request,
    inspect_url_before_request,
};
use panier::config_file::{HttpMethods, Protocol, Proxy};
use rstest::rstest;
use url::Url;

#[rstest]
#[case::both_none_allows_supported(None, None, "https://example.com", Ok(()))]
#[case::unsupported_scheme_rejected_even_when_unconfigured(
    None,
    None,
    "ftp://example.com",
    Err(BeforeRequestInspectionErrors::ProtocolNotSupported {
        requested_protocol: "ftp".to_string(),
    })
)]
#[case::deny_only_blocks_matched(
    None,
    Some(vec![Protocol::Http]),
    "http://example.com",
    Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
        requested_protocol: Protocol::Http,
    })
)]
#[case::deny_only_allows_unmatched(None, Some(vec![Protocol::Http]), "https://example.com", Ok(()))]
#[case::allow_only_allows_matched(Some(vec![Protocol::Https]), None, "https://example.com", Ok(()))]
#[case::allow_only_blocks_unmatched(
    Some(vec![Protocol::Https]),
    None,
    "http://example.com",
    Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
        requested_protocol: Protocol::Http,
    })
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec![Protocol::Http, Protocol::Https]),
    Some(vec![Protocol::Http]),
    "http://example.com",
    Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
        requested_protocol: Protocol::Http,
    })
)]
fn test_check_is_allowed_protocol_before_request(
    #[case] allow_protocols: Option<Vec<Protocol>>,
    #[case] deny_protocols: Option<Vec<Protocol>>,
    #[case] raw_url: &str,
    #[case] expected: Result<(), BeforeRequestInspectionErrors>,
) {
    let mut proxy = Proxy::new();
    proxy.allow_protocols = allow_protocols;
    proxy.deny_protocols = deny_protocols;
    let url = Url::parse(raw_url).unwrap();

    assert_eq!(
        check_is_allowed_protocol_before_request(&proxy, &url),
        expected
    );
}

#[rstest]
#[case::both_none_allows_any_port(None, None, "http://example.com:8080", Ok(()))]
#[case::unsupported_scheme_rejected(
    None,
    None,
    "ftp://example.com:21",
    Err(BeforeRequestInspectionErrors::ProtocolNotSupported {
        requested_protocol: "ftp".to_string(),
    })
)]
#[case::default_http_port_80_used_when_omitted(
    None,
    Some(vec![80]),
    "http://example.com",
    Err(BeforeRequestInspectionErrors::PortNotAllowed { requested_port: 80 })
)]
#[case::default_https_port_443_used_when_omitted(
    Some(vec![443]),
    None,
    "https://example.com",
    Ok(())
)]
#[case::explicit_port_allowed(Some(vec![8080]), None, "http://example.com:8080", Ok(()))]
#[case::explicit_port_not_in_allow_list(
    Some(vec![8080]),
    None,
    "http://example.com:3000",
    Err(BeforeRequestInspectionErrors::PortNotAllowed {
        requested_port: 3000,
    })
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec![80, 443]),
    Some(vec![80]),
    "http://example.com:80",
    Err(BeforeRequestInspectionErrors::PortNotAllowed { requested_port: 80 })
)]
fn test_check_is_allowed_port_before_request(
    #[case] allow_ports: Option<Vec<u16>>,
    #[case] deny_ports: Option<Vec<u16>>,
    #[case] raw_url: &str,
    #[case] expected: Result<(), BeforeRequestInspectionErrors>,
) {
    let mut proxy = Proxy::new();
    proxy.allow_ports = allow_ports;
    proxy.deny_ports = deny_ports;
    let url = Url::parse(raw_url).unwrap();

    assert_eq!(check_is_allowed_port_before_request(&proxy, &url), expected);
}

#[rstest]
#[case::both_none_allows_any_host(None, None, "https://example.com", Ok(()))]
#[case::deny_only_blocks_matched_cidr(
    None,
    Some(vec!["192.168.0.0/16"]),
    "http://192.168.1.10",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "192.168.1.10".to_string(),
    })
)]
#[case::deny_only_allows_unmatched(None, Some(vec!["192.168.0.0/16"]), "https://example.com", Ok(()))]
#[case::allow_only_allows_matched_pattern(
    Some(vec!["*.example.com"]),
    None,
    "https://api.example.com",
    Ok(())
)]
#[case::allow_only_blocks_unmatched(
    Some(vec!["*.example.com"]),
    None,
    "https://other.org",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "other.org".to_string(),
    })
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec!["*.example.com"]),
    Some(vec!["admin.example.com"]),
    "https://admin.example.com",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "admin.example.com".to_string(),
    })
)]
#[case::ip_only_allow_blocks_unlisted_domain(
    Some(vec!["93.184.216.0/24"]),
    None,
    "https://api.example.com",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "api.example.com".to_string(),
    })
)]
#[case::ip_only_allow_blocks_unmatched_ip_literal(
    Some(vec!["93.184.216.0/24"]),
    None,
    "http://192.168.1.10",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "192.168.1.10".to_string(),
    })
)]
#[case::deny_ipv4_cidr_blocks_ipv4_mapped_ipv6_literal(
    None,
    Some(vec!["127.0.0.0/8"]),
    "http://[::ffff:127.0.0.1]:8080/",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "[::ffff:7f00:1]".to_string(),
    })
)]
#[case::deny_hostname_blocks_multiple_trailing_dots(
    None,
    Some(vec!["denied.example.com"]),
    "http://denied.example.com../",
    Err(BeforeRequestInspectionErrors::HostNotAllowed {
        requested_host: "denied.example.com..".to_string(),
    })
)]
fn test_check_is_allowed_host_pattern(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] raw_url: &str,
    #[case] expected: Result<(), BeforeRequestInspectionErrors>,
) {
    let proxy = common::build_proxy_with_hosts(allow_hosts, deny_hosts);
    let url = Url::parse(raw_url).unwrap();

    assert_eq!(check_is_allowed_host_pattern(&proxy, &url), expected);
}

#[test]
fn test_check_is_allowed_host_pattern_unknown_host() {
    let proxy = Proxy::new();
    let url = Url::parse("data:text/plain,hello").unwrap();

    assert_eq!(
        check_is_allowed_host_pattern(&proxy, &url),
        Err(BeforeRequestInspectionErrors::HostUnknown { url })
    );
}

#[rstest]
#[case::both_none_allows_any_method(None, None, HttpMethods::DELETE, Ok(()))]
#[case::deny_only_blocks_matched(
    None,
    Some(vec![HttpMethods::TRACE]),
    HttpMethods::TRACE,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::TRACE,
    })
)]
#[case::deny_only_allows_unmatched(None, Some(vec![HttpMethods::TRACE]), HttpMethods::GET, Ok(()))]
#[case::allow_only_allows_matched(
    Some(vec![HttpMethods::GET, HttpMethods::POST]),
    None,
    HttpMethods::GET,
    Ok(())
)]
#[case::allow_only_blocks_unmatched(
    Some(vec![HttpMethods::GET, HttpMethods::POST]),
    None,
    HttpMethods::PUT,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::PUT,
    })
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec![HttpMethods::GET, HttpMethods::POST]),
    Some(vec![HttpMethods::POST]),
    HttpMethods::POST,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::POST,
    })
)]
fn test_check_is_allowed_http_methods(
    #[case] allow_methods: Option<Vec<HttpMethods>>,
    #[case] deny_methods: Option<Vec<HttpMethods>>,
    #[case] method: HttpMethods,
    #[case] expected: Result<(), BeforeRequestInspectionErrors>,
) {
    let mut proxy = Proxy::new();
    proxy.http_allow_methods = allow_methods;
    proxy.http_deny_methods = deny_methods;

    assert_eq!(check_is_allowed_http_methods(&proxy, &method), expected);
}

#[rstest]
#[case::unconfigured_allows_any_size(None, 1_000_000, Ok(()))]
#[case::at_exact_limit_passes(Some(100), 100, Ok(()))]
#[case::exceeding_limit_rejected(
    Some(100),
    101,
    Err(BeforeRequestInspectionErrors::RequestBodyTooLarge {
        max_size_bytes: 100,
        estimated_size_bytes: 101,
    })
)]
fn test_check_is_allowed_estimated_request_body_size(
    #[case] limit: Option<u64>,
    #[case] estimated_size: u64,
    #[case] expected: Result<(), BeforeRequestInspectionErrors>,
) {
    let proxy = Proxy {
        http_request_size_limit: limit.map(ByteSize::b),
        ..Proxy::new()
    };

    assert_eq!(
        check_is_allowed_estimated_request_body_size(&proxy, estimated_size),
        expected
    );
}

#[test]
fn test_inspect_url_before_request_collects_protocol_port_and_host_results() {
    let mut proxy = common::build_proxy_with_hosts(Some(vec!["*.example.com"]), None);
    proxy.allow_protocols = Some(vec![Protocol::Https]);
    proxy.allow_ports = Some(vec![443]);

    let allowed_url = Url::parse("https://api.example.com/v1").unwrap();
    assert_eq!(
        inspect_url_before_request(&proxy, &allowed_url),
        vec![Ok(()), Ok(()), Ok(())]
    );

    let rejected_url = Url::parse("http://other.org:8080/v1").unwrap();
    assert_eq!(
        inspect_url_before_request(&proxy, &rejected_url),
        vec![
            Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
                requested_protocol: Protocol::Http,
            }),
            Err(BeforeRequestInspectionErrors::PortNotAllowed {
                requested_port: 8080,
            }),
            Err(BeforeRequestInspectionErrors::HostNotAllowed {
                requested_host: "other.org".to_string(),
            }),
        ]
    );
}
