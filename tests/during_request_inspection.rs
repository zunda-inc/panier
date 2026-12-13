mod common;

use common::{build_lookup_ip, build_offline_resolver, build_proxy_with_hosts};
use hickory_resolver::net::NetError;
use panier::before_request_inspection::BeforeRequestInspectionErrors;
use panier::config_file::{HttpMethods, Proxy};
use panier::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_http_methods_during_redirect,
    check_is_allowed_ip_address_and_host,
};
use reqwest::StatusCode;
use rstest::rstest;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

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
    let target_lookup = build_lookup_ip(&format!("{hostname}."), &target_ips);
    let mut resolved_hosts = HashMap::new();

    let result = check_is_allowed_ip_address_and_host(
        &proxy,
        hostname,
        &target_lookup,
        &resolver,
        &mut resolved_hosts,
    )
    .await;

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

#[tokio::test]
async fn test_check_is_allowed_ip_address_populates_resolved_hosts_for_allow_and_deny() {
    let proxy = build_proxy_with_hosts(
        Some(vec!["allowed.example.com", "*.ignored.example.com"]),
        Some(vec!["denied.example.com", "10.0.0.0/8"]),
    );
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &["203.0.113.10"]);
    let mut resolved_hosts = HashMap::new();

    check_is_allowed_ip_address_and_host(
        &proxy,
        "target.example.com",
        &target_lookup,
        &resolver,
        &mut resolved_hosts,
    )
    .await
    .unwrap();

    assert_eq!(resolved_hosts.len(), 2);
    assert_eq!(
        resolved_hosts["allowed.example.com"].iter().collect::<Vec<_>>(),
        vec![IpAddr::from_str("203.0.113.10").unwrap()]
    );
    assert_eq!(
        resolved_hosts["denied.example.com"].iter().collect::<Vec<_>>(),
        vec![IpAddr::from_str("192.168.10.20").unwrap()]
    );
}

#[tokio::test]
async fn test_check_is_allowed_ip_address_reuses_cached_resolved_hosts_without_re_resolving() {
    let proxy = build_proxy_with_hosts(Some(vec!["Cached.EXAMPLE.com"]), None);
    let empty_resolver = build_offline_resolver("");
    let mut resolved_hosts = HashMap::from([(
        "cached.example.com".to_string(),
        build_lookup_ip("cached.example.com.", &["203.0.113.50"]),
    )]);

    let allowed_target = build_lookup_ip("target.example.com.", &["203.0.113.50"]);
    check_is_allowed_ip_address_and_host(
        &proxy,
        "target.example.com",
        &allowed_target,
        &empty_resolver,
        &mut resolved_hosts,
    )
    .await
    .unwrap();

    // Even if resolver later returns a different IP, cached entry wins (TOCTOU prevention).
    let updated_resolver = build_offline_resolver("198.51.100.99 cached.example.com\n");
    let new_ip_target = build_lookup_ip("target.example.com.", &["198.51.100.99"]);
    let err = check_is_allowed_ip_address_and_host(
        &proxy,
        "target.example.com",
        &new_ip_target,
        &updated_resolver,
        &mut resolved_hosts,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }
            if ip_address == IpAddr::from_str("198.51.100.99").unwrap()
    ));
}

#[rstest]
#[case::unresolvable_in_allow_hosts(Some(vec!["missing-allow.example.com"]), None, "missing-allow.example.com")]
#[case::unresolvable_in_deny_hosts(None, Some(vec!["missing-deny.example.com"]), "missing-deny.example.com")]
#[tokio::test]
async fn test_check_is_allowed_ip_address_returns_failed_to_lookup_host(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] expected_host: &str,
) {
    let proxy = build_proxy_with_hosts(allow_hosts, deny_hosts);
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let target_lookup = build_lookup_ip("target.example.com.", &["93.184.216.34"]);
    let mut resolved_hosts = HashMap::new();

    let err = check_is_allowed_ip_address_and_host(
        &proxy,
        "target.example.com",
        &target_lookup,
        &resolver,
        &mut resolved_hosts,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        DuringRequestInspectionErrors::FailedToLookupHost {
            host,
            inner_error: NetError::NoConnections,
        } if host == expected_host
    ));
}

#[test]
fn test_during_request_inspection_errors_display() {
    let not_allowed = DuringRequestInspectionErrors::IPAddressNotAllowed {
        ip_address: IpAddr::from_str("10.0.0.1").unwrap(),
    };
    assert_eq!(not_allowed.to_string(), "IP address 10.0.0.1 is not allowed");

    let host_not_allowed = DuringRequestInspectionErrors::HostnameNotAllowed {
        hostname: "blocked.example.com".to_string(),
    };
    assert_eq!(
        host_not_allowed.to_string(),
        "Hostname blocked.example.com is not allowed"
    );

    let lookup_failed = DuringRequestInspectionErrors::FailedToLookupHost {
        host: "unreachable.example.com".to_string(),
        inner_error: NetError::NoConnections,
    };
    assert!(
        lookup_failed
            .to_string()
            .starts_with("Failed to lookup host unreachable.example.com. Inner error: ")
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
