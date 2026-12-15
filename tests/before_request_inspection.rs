mod common;

use bytesize::ByteSize;
use panier::before_request_inspection::{
    BeforeRequestInspectionErrors, check_is_allowed_estimated_request_body_size,
    check_is_allowed_host_pattern, check_is_allowed_http_methods,
    check_is_allowed_port_before_request, check_is_allowed_protocol_before_request,
    inspect_before_request,
};
use panier::config_file::{HttpMethods, Protocol, Proxy};
use rstest::rstest;
use url::Url;

#[rstest]
#[case::both_none(None, None, "https://example.com", Protocol::Https, true)]
#[case::deny_blocks(None, Some(vec![Protocol::Http]), "http://example.com", Protocol::Http, false)]
#[case::deny_allows_unmatched(None, Some(vec![Protocol::Http]), "https://example.com", Protocol::Https, true)]
#[case::allow_allows(Some(vec![Protocol::Https]), None, "https://example.com", Protocol::Https, true)]
#[case::allow_blocks_unmatched(Some(vec![Protocol::Https]), None, "http://example.com", Protocol::Http, false)]
#[case::deny_overrides_allow(
    Some(vec![Protocol::Http, Protocol::Https]),
    Some(vec![Protocol::Http]),
    "http://example.com",
    Protocol::Http,
    false
)]
fn test_check_is_allowed_protocol_before_request(
    #[case] allow_protocols: Option<Vec<Protocol>>,
    #[case] deny_protocols: Option<Vec<Protocol>>,
    #[case] raw_url: &str,
    #[case] protocol: Protocol,
    #[case] allowed: bool,
) {
    let proxy = Proxy {
        allow_protocols,
        deny_protocols,
        ..Proxy::new()
    };
    let expected = if allowed {
        Ok(())
    } else {
        Err(BeforeRequestInspectionErrors::ProtocolNotAllowed {
            requested_protocol: protocol,
        })
    };
    assert_eq!(
        check_is_allowed_protocol_before_request(&proxy, &Url::parse(raw_url).unwrap()),
        expected
    );
}

#[test]
fn test_check_protocol_and_host_reject_unsupported_or_hostless_urls() {
    let ftp = Url::parse("ftp://example.com").unwrap();
    assert_eq!(
        check_is_allowed_protocol_before_request(&Proxy::new(), &ftp),
        Err(BeforeRequestInspectionErrors::ProtocolNotSupported {
            requested_protocol: "ftp".to_string(),
        })
    );

    let data = Url::parse("data:text/plain,hello").unwrap();
    assert_eq!(
        check_is_allowed_host_pattern(&Proxy::new(), &data),
        Err(BeforeRequestInspectionErrors::HostUnknown { url: data })
    );
}

#[rstest]
#[case::both_none(None, None, "http://example.com:8080", 8080, true)]
#[case::default_http_port_80(None, Some(vec![80]), "http://example.com", 80, false)]
#[case::default_https_port_443(Some(vec![443]), None, "https://example.com", 443, true)]
#[case::explicit_port_allowed(Some(vec![8080]), None, "http://example.com:8080", 8080, true)]
#[case::explicit_port_disallowed(Some(vec![8080]), None, "http://example.com:3000", 3000, false)]
#[case::deny_overrides_allow(Some(vec![80, 443]), Some(vec![80]), "http://example.com:80", 80, false)]
fn test_check_is_allowed_port_before_request(
    #[case] allow_ports: Option<Vec<u16>>,
    #[case] deny_ports: Option<Vec<u16>>,
    #[case] raw_url: &str,
    #[case] port: u16,
    #[case] allowed: bool,
) {
    let proxy = Proxy {
        allow_ports,
        deny_ports,
        ..Proxy::new()
    };
    let expected = if allowed {
        Ok(())
    } else {
        Err(BeforeRequestInspectionErrors::PortNotAllowed {
            requested_port: port,
        })
    };
    assert_eq!(
        check_is_allowed_port_before_request(&proxy, &Url::parse(raw_url).unwrap()),
        expected
    );
}

#[rstest]
#[case::both_none(None, None, "https://example.com", true)]
#[case::deny_blocks_cidr(None, Some(vec!["192.168.0.0/16"]), "http://192.168.1.10", false)]
#[case::deny_allows_unmatched(None, Some(vec!["192.168.0.0/16"]), "https://example.com", true)]
#[case::allow_allows_pattern(Some(vec!["*.example.com"]), None, "https://api.example.com", true)]
#[case::allow_blocks_unmatched(Some(vec!["*.example.com"]), None, "https://other.org", false)]
#[case::deny_overrides_allow(Some(vec!["*.example.com"]), Some(vec!["admin.example.com"]), "https://admin.example.com", false)]
#[case::deny_ipv4_cidr_blocks_ipv4_mapped_ipv6(None, Some(vec!["127.0.0.0/8"]), "http://[::ffff:127.0.0.1]:8080/", false)]
#[case::deny_hostname_blocks_multiple_trailing_dots(None, Some(vec!["denied.example.com"]), "http://denied.example.com../", false)]
fn test_check_is_allowed_host_pattern(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] raw_url: &str,
    #[case] allowed: bool,
) {
    let proxy = common::build_proxy_with_hosts(allow_hosts, deny_hosts);
    let url = Url::parse(raw_url).unwrap();
    let expected = if allowed {
        Ok(())
    } else {
        Err(BeforeRequestInspectionErrors::HostNotAllowed {
            requested_host: url.host_str().unwrap().to_string(),
        })
    };
    assert_eq!(check_is_allowed_host_pattern(&proxy, &url), expected);
}

#[rstest]
#[case::both_none(None, None, HttpMethods::DELETE, true)]
#[case::deny_blocks(None, Some(vec![HttpMethods::TRACE]), HttpMethods::TRACE, false)]
#[case::deny_allows_unmatched(None, Some(vec![HttpMethods::TRACE]), HttpMethods::GET, true)]
#[case::allow_allows(Some(vec![HttpMethods::GET]), None, HttpMethods::GET, true)]
#[case::allow_blocks_unmatched(Some(vec![HttpMethods::GET]), None, HttpMethods::PUT, false)]
#[case::deny_overrides_allow(
    Some(vec![HttpMethods::GET, HttpMethods::POST]),
    Some(vec![HttpMethods::POST]),
    HttpMethods::POST,
    false
)]
fn test_check_is_allowed_http_methods(
    #[case] http_allow_methods: Option<Vec<HttpMethods>>,
    #[case] http_deny_methods: Option<Vec<HttpMethods>>,
    #[case] method: HttpMethods,
    #[case] allowed: bool,
) {
    let proxy = Proxy {
        http_allow_methods,
        http_deny_methods,
        ..Proxy::new()
    };
    let expected = if allowed {
        Ok(())
    } else {
        Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
            requested_method: method.clone(),
        })
    };
    assert_eq!(check_is_allowed_http_methods(&proxy, &method), expected);
}

#[rstest]
#[case::unconfigured(None, 1_000_000, true)]
#[case::at_exact_limit(Some(100), 100, true)]
#[case::exceeding_limit(Some(100), 101, false)]
fn test_check_is_allowed_estimated_request_body_size(
    #[case] limit: Option<u64>,
    #[case] estimated_size: u64,
    #[case] allowed: bool,
) {
    let proxy = Proxy {
        http_request_size_limit: limit.map(ByteSize::b),
        ..Proxy::new()
    };
    let expected = if allowed {
        Ok(())
    } else {
        Err(BeforeRequestInspectionErrors::RequestBodyTooLarge {
            max_size_bytes: limit.unwrap(),
            estimated_size_bytes: estimated_size,
        })
    };
    assert_eq!(
        check_is_allowed_estimated_request_body_size(&proxy, estimated_size),
        expected
    );
}

#[test]
fn test_inspect_before_request_collects_all_results() {
    let mut proxy = common::build_proxy_with_hosts(Some(vec!["*.example.com"]), None);
    proxy.allow_protocols = Some(vec![Protocol::Https]);
    proxy.allow_ports = Some(vec![443]);
    proxy.http_allow_methods = Some(vec![HttpMethods::GET]);
    proxy.http_request_size_limit = Some(ByteSize::b(10));

    let ok_url = Url::parse("https://api.example.com/v1").unwrap();
    assert_eq!(
        inspect_before_request(&proxy, &ok_url, &HttpMethods::GET, 10),
        vec![Ok(()), Ok(()), Ok(()), Ok(()), Ok(())]
    );

    let bad_url = Url::parse("http://other.org:8080/v1").unwrap();
    let results = inspect_before_request(&proxy, &bad_url, &HttpMethods::POST, 20);
    assert_eq!(results.len(), 5);
    assert!(results.iter().all(Result::is_err));
}
