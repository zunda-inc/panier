mod common;

use common::{build_offline_resolver, build_proxy_with_hosts};
use panier::before_request_inspection::BeforeRequestInspectionErrors;
use panier::config_file::{HttpMethods, Proxy};
use panier::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_http_methods_during_redirect,
    check_is_allowed_ip_address_and_host, check_is_allowed_url_ip_literal,
};
use panier::resolved_host_policy::ResolvedHostPolicy;
use reqwest::StatusCode;
use rstest::rstest;
use std::net::IpAddr;
use std::str::FromStr;
use url::Url;

const DEFAULT_HOSTS_CONF: &str = "\
203.0.113.10 allowed.example.com
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
192.168.10.20 denied.example.com
2001:db8:bad::1 denied6.example.com
";

#[derive(Debug, PartialEq)]
enum ExpectedIpHostCheck {
    IpNotAllowed(&'static str),
    HostnameNotAllowed(&'static str),
}

#[rstest]
#[case::both_none_allows_any_ip(
    None,
    None,
    "target.example.com",
    vec!["93.184.216.34", "2001:db8::1"],
    Ok(())
)]
#[case::empty_deny_allows_any_ip(None, Some(vec![]), "target.example.com", vec!["10.0.0.1"], Ok(()))]
#[case::empty_allow_rejects_ip(
    Some(vec![]),
    None,
    "target.example.com",
    vec!["93.184.216.34"],
    Err(ExpectedIpHostCheck::IpNotAllowed("93.184.216.34"))
)]
#[case::empty_target_lookup_passes(
    Some(vec!["93.184.216.0/24"]),
    Some(vec!["10.0.0.0/8"]),
    "target.example.com",
    vec![],
    Ok(())
)]
#[case::deny_blocks_cidr_on_second_resolved_ip(
    None,
    Some(vec!["10.0.0.0/8"]),
    "target.example.com",
    vec!["93.184.216.34", "10.0.0.5"],
    Err(ExpectedIpHostCheck::IpNotAllowed("10.0.0.5"))
)]
#[case::deny_blocks_resolved_ipv4_and_ipv6_hostnames(
    None,
    Some(vec!["denied6.example.com", "multi.example.com"]),
    "target.example.com",
    vec!["2001:db8::1", "203.0.113.21"],
    Err(ExpectedIpHostCheck::IpNotAllowed("203.0.113.21"))
)]
#[case::deny_allows_when_neither_ip_nor_pattern_matches(
    None,
    Some(vec!["10.0.0.0/8", "denied.example.com", "*.blocked.example.com"]),
    "target.example.com",
    vec!["93.184.216.34", "2001:db8::1"],
    Ok(())
)]
#[case::deny_blocks_matching_hostname_pattern(
    None,
    Some(vec!["*.example.com"]),
    "target.example.com",
    vec!["93.184.216.34"],
    Err(ExpectedIpHostCheck::HostnameNotAllowed("target.example.com"))
)]
#[case::allow_permits_when_all_ips_match_cidr_and_hostname(
    Some(vec!["93.184.216.0/24", "multi.example.com"]),
    None,
    "target.example.com",
    vec!["93.184.216.34", "203.0.113.20", "2001:db8::20"],
    Ok(())
)]
#[case::allow_rejects_when_any_ip_outside_allow_list(
    Some(vec!["93.184.216.0/24"]),
    None,
    "target.example.com",
    vec!["93.184.216.34", "198.51.100.9"],
    Err(ExpectedIpHostCheck::IpNotAllowed("198.51.100.9"))
)]
#[case::allow_permits_matching_hostname_pattern_without_ip_match(
    Some(vec!["*.example.com"]),
    None,
    "target.example.com",
    vec!["93.184.216.34"],
    Ok(())
)]
#[case::allow_rejects_unmatched_hostname_pattern_when_ip_not_allowed(
    Some(vec!["*.trusted.example.com"]),
    None,
    "target.example.com",
    vec!["93.184.216.34"],
    Err(ExpectedIpHostCheck::IpNotAllowed("93.184.216.34"))
)]
#[case::allow_falls_back_to_ip_check_when_hostname_pattern_unmatched(
    Some(vec!["*.trusted.example.com", "93.184.216.0/24"]),
    None,
    "target.example.com",
    vec!["93.184.216.34"],
    Ok(())
)]
#[case::deny_ip_takes_precedence_over_matching_allow_hostname_pattern(
    Some(vec!["*.example.com"]),
    Some(vec!["10.0.0.0/8"]),
    "target.example.com",
    vec!["10.0.0.5"],
    Err(ExpectedIpHostCheck::IpNotAllowed("10.0.0.5"))
)]
#[case::deny_pattern_takes_precedence_over_matching_allow_pattern(
    Some(vec!["*.example.com"]),
    Some(vec!["secret.*.com"]),
    "secret.example.com",
    vec!["93.184.216.34"],
    Err(ExpectedIpHostCheck::HostnameNotAllowed("secret.example.com"))
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec!["192.168.0.0/16"]),
    Some(vec!["denied.example.com"]),
    "target.example.com",
    vec!["192.168.10.20"],
    Err(ExpectedIpHostCheck::IpNotAllowed("192.168.10.20"))
)]
#[case::deny_ipv4_cidr_blocks_ipv4_mapped_ipv6_resolved_ip(
    None,
    Some(vec!["10.0.0.0/8"]),
    "target.example.com",
    vec!["::ffff:10.0.0.5"],
    Err(ExpectedIpHostCheck::IpNotAllowed("::ffff:10.0.0.5"))
)]
#[case::deny_hostname_blocks_ipv4_mapped_ipv6_resolved_ip(
    None,
    Some(vec!["denied.example.com"]),
    "target.example.com",
    vec!["::ffff:192.168.10.20"],
    Err(ExpectedIpHostCheck::IpNotAllowed("::ffff:192.168.10.20"))
)]
#[case::dual_stack_target_allowed_when_ipv4_cidr_matches_all_v4(
    Some(vec!["93.184.216.0/24"]),
    None,
    "target.example.com",
    vec!["93.184.216.34", "2001:db8::1"],
    Ok(())
)]
#[case::dual_stack_target_allowed_when_ipv6_cidr_matches_all_v6(
    Some(vec!["2001:db8::/32"]),
    None,
    "target.example.com",
    vec!["93.184.216.34", "2001:db8::1"],
    Ok(())
)]
#[case::dual_stack_target_still_blocked_when_other_family_matches_deny(
    Some(vec!["93.184.216.0/24"]),
    Some(vec!["2001:db8:bad::/48"]),
    "target.example.com",
    vec!["93.184.216.34", "2001:db8:bad::1"],
    Err(ExpectedIpHostCheck::IpNotAllowed("2001:db8:bad::1"))
)]
#[case::ipv4_mapped_ipv6_not_ignored_under_ipv4_cidr_allow(
    Some(vec!["93.184.216.0/24"]),
    None,
    "target.example.com",
    vec!["93.184.216.34", "::ffff:198.51.100.9"],
    Err(ExpectedIpHostCheck::IpNotAllowed("::ffff:198.51.100.9"))
)]
#[tokio::test]
async fn test_check_is_allowed_ip_address_and_host(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] hostname: &str,
    #[case] target_ips: Vec<&str>,
    #[case] expected: Result<(), ExpectedIpHostCheck>,
) {
    let proxy = build_proxy_with_hosts(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let host_policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();
    let ips: Vec<IpAddr> = target_ips
        .into_iter()
        .map(|ip| IpAddr::from_str(ip).unwrap())
        .collect();

    let result = check_is_allowed_ip_address_and_host(&host_policy, hostname, &ips);

    match (result, expected) {
        (Ok(()), Ok(())) => {}
        (
            Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }),
            Err(ExpectedIpHostCheck::IpNotAllowed(expected_ip)),
        ) => assert_eq!(ip_address, IpAddr::from_str(expected_ip).unwrap()),
        (
            Err(DuringRequestInspectionErrors::HostnameNotAllowed { hostname }),
            Err(ExpectedIpHostCheck::HostnameNotAllowed(expected_host)),
        ) => assert_eq!(hostname, expected_host),
        (actual, expected) => panic!("unexpected result: actual={actual:?}, expected={expected:?}"),
    }
}

#[rstest]
#[case::domain_url_is_skipped(
    None,
    Some(vec!["denied.example.com"]),
    "http://denied.example.com/",
    Ok(())
)]
#[case::ipv4_literal_matching_denied_hostname_is_blocked(
    None,
    Some(vec!["denied.example.com"]),
    "http://192.168.10.20/",
    Err("192.168.10.20")
)]
#[case::ipv4_dword_normalized_matching_denied_hostname_is_blocked(
    None,
    Some(vec!["denied.example.com"]),
    "http://3232238100/",
    Err("192.168.10.20")
)]
#[case::ipv4_mapped_ipv6_matching_denied_hostname_is_blocked(
    None,
    Some(vec!["denied.example.com"]),
    "http://[::ffff:192.168.10.20]/",
    Err("::ffff:192.168.10.20")
)]
#[case::ipv6_literal_matching_denied_hostname_is_blocked(
    None,
    Some(vec!["denied6.example.com"]),
    "http://[2001:db8:bad::1]/",
    Err("2001:db8:bad::1")
)]
#[case::unmatched_ip_literal_allowed_under_deny_only(
    None,
    Some(vec!["denied.example.com"]),
    "http://93.184.216.34/",
    Ok(())
)]
#[case::broad_allow_cidr_still_blocks_denied_hostname_ip(
    Some(vec!["192.168.0.0/16"]),
    Some(vec!["denied.example.com"]),
    "http://192.168.10.20/",
    Err("192.168.10.20")
)]
#[case::broad_allow_cidr_permits_other_ip_in_range(
    Some(vec!["192.168.0.0/16"]),
    Some(vec!["denied.example.com"]),
    "http://192.168.10.99/",
    Ok(())
)]
#[tokio::test]
async fn test_check_is_allowed_url_ip_literal(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] raw_url: &str,
    #[case] expected: Result<(), &str>,
) {
    let proxy = build_proxy_with_hosts(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let host_policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();
    let url = Url::parse(raw_url).unwrap();

    match (
        check_is_allowed_url_ip_literal(&host_policy, &url),
        expected,
    ) {
        (Ok(()), Ok(())) => {}
        (
            Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }),
            Err(expected_ip),
        ) => assert_eq!(ip_address, IpAddr::from_str(expected_ip).unwrap()),
        (actual, expected) => panic!("unexpected result: actual={actual:?}, expected={expected:?}"),
    }
}

#[test]
fn test_during_request_inspection_errors_display() {
    let not_allowed = DuringRequestInspectionErrors::IPAddressNotAllowed {
        ip_address: IpAddr::from_str("10.0.0.1").unwrap(),
    };
    assert_eq!(
        not_allowed.to_string(),
        "IP address 10.0.0.1 is not allowed"
    );

    let host_not_allowed = DuringRequestInspectionErrors::HostnameNotAllowed {
        hostname: "blocked.example.com".to_string(),
    };
    assert_eq!(
        host_not_allowed.to_string(),
        "Hostname blocked.example.com is not allowed"
    );
}

#[rstest]
#[case::post_301_rewrites_to_get_and_blocks_when_get_disallowed(
    Some(vec![HttpMethods::POST]),
    None,
    HttpMethods::POST,
    StatusCode::MOVED_PERMANENTLY,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::post_302_rewrites_to_get_and_blocks_when_get_denied(
    None,
    Some(vec![HttpMethods::GET]),
    HttpMethods::POST,
    StatusCode::FOUND,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::post_302_rewrites_to_get_and_allows_when_get_allowed(
    Some(vec![HttpMethods::POST, HttpMethods::GET]),
    None,
    HttpMethods::POST,
    StatusCode::FOUND,
    Ok(HttpMethods::GET)
)]
#[case::put_301_keeps_put(
    Some(vec![HttpMethods::PUT]),
    None,
    HttpMethods::PUT,
    StatusCode::MOVED_PERMANENTLY,
    Ok(HttpMethods::PUT)
)]
#[case::put_302_keeps_put(
    Some(vec![HttpMethods::PUT]),
    None,
    HttpMethods::PUT,
    StatusCode::FOUND,
    Ok(HttpMethods::PUT)
)]
#[case::post_303_rewrites_to_get(
    Some(vec![HttpMethods::POST]),
    None,
    HttpMethods::POST,
    StatusCode::SEE_OTHER,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::put_303_rewrites_to_get(
    Some(vec![HttpMethods::PUT]),
    None,
    HttpMethods::PUT,
    StatusCode::SEE_OTHER,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::delete_303_rewrites_to_get(
    Some(vec![HttpMethods::DELETE]),
    None,
    HttpMethods::DELETE,
    StatusCode::SEE_OTHER,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::patch_303_rewrites_to_get(
    Some(vec![HttpMethods::PATCH]),
    None,
    HttpMethods::PATCH,
    StatusCode::SEE_OTHER,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::options_303_rewrites_to_get(
    Some(vec![HttpMethods::OPTIONS]),
    None,
    HttpMethods::OPTIONS,
    StatusCode::SEE_OTHER,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::trace_303_rewrites_to_get(
    Some(vec![HttpMethods::TRACE]),
    None,
    HttpMethods::TRACE,
    StatusCode::SEE_OTHER,
    Err(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    })
)]
#[case::head_303_keeps_head(
    Some(vec![HttpMethods::HEAD]),
    None,
    HttpMethods::HEAD,
    StatusCode::SEE_OTHER,
    Ok(HttpMethods::HEAD)
)]
#[case::post_307_keeps_post(
    Some(vec![HttpMethods::POST]),
    None,
    HttpMethods::POST,
    StatusCode::TEMPORARY_REDIRECT,
    Ok(HttpMethods::POST)
)]
#[case::post_308_keeps_post(
    Some(vec![HttpMethods::POST]),
    None,
    HttpMethods::POST,
    StatusCode::PERMANENT_REDIRECT,
    Ok(HttpMethods::POST)
)]
fn test_check_is_allowed_http_methods_during_redirect(
    #[case] allow_methods: Option<Vec<HttpMethods>>,
    #[case] deny_methods: Option<Vec<HttpMethods>>,
    #[case] current_method: HttpMethods,
    #[case] status_code: StatusCode,
    #[case] expected: Result<HttpMethods, BeforeRequestInspectionErrors>,
) {
    let proxy = Proxy {
        http_allow_methods: allow_methods,
        http_deny_methods: deny_methods,
        ..Proxy::new()
    };

    assert_eq!(
        check_is_allowed_http_methods_during_redirect(&proxy, &current_method, &status_code),
        expected
    );
}
