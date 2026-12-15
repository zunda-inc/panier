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
203.0.113.20 multi.example.com
203.0.113.21 multi.example.com
2001:db8::20 multi.example.com
192.168.10.20 denied.example.com
2001:db8:bad::1 denied6.example.com
";

#[derive(Debug, PartialEq)]
enum Outcome {
    Ok,
    Ip(&'static str),
    Host(&'static str),
}

#[rstest]
#[case::both_none(None, None, "target.example.com", vec!["93.184.216.34", "2001:db8::1"], Outcome::Ok)]
#[case::deny_cidr_on_second_ip(None, Some(vec!["10.0.0.0/8"]), "target.example.com", vec!["93.184.216.34", "10.0.0.5"], Outcome::Ip("10.0.0.5"))]
#[case::deny_resolved_hostnames(None, Some(vec!["denied6.example.com", "multi.example.com"]), "target.example.com", vec!["2001:db8::1", "203.0.113.21"], Outcome::Ip("203.0.113.21"))]
#[case::deny_unmatched(None, Some(vec!["10.0.0.0/8", "denied.example.com", "*.blocked.example.com"]), "target.example.com", vec!["93.184.216.34"], Outcome::Ok)]
#[case::deny_hostname_pattern(None, Some(vec!["*.example.com"]), "target.example.com", vec!["93.184.216.34"], Outcome::Host("target.example.com"))]
#[case::allow_all_ips_match(Some(vec!["93.184.216.0/24", "multi.example.com"]), None, "target.example.com", vec!["93.184.216.34", "203.0.113.20", "2001:db8::20"], Outcome::Ok)]
#[case::allow_rejects_partial_outside_ip(Some(vec!["93.184.216.0/24"]), None, "target.example.com", vec!["93.184.216.34", "198.51.100.9"], Outcome::Ip("198.51.100.9"))]
#[case::allow_wildcard_skips_ip_check(Some(vec!["*.example.com"]), None, "target.example.com", vec!["93.184.216.34"], Outcome::Ok)]
#[case::allow_unmatched_wildcard_falls_back_to_ip(Some(vec!["*.trusted.example.com", "93.184.216.0/24"]), None, "target.example.com", vec!["93.184.216.34"], Outcome::Ok)]
#[case::deny_ip_overrides_allow_wildcard(Some(vec!["*.example.com"]), Some(vec!["10.0.0.0/8"]), "target.example.com", vec!["10.0.0.5"], Outcome::Ip("10.0.0.5"))]
#[case::deny_pattern_overrides_allow_pattern(Some(vec!["*.example.com"]), Some(vec!["secret.*.com"]), "secret.example.com", vec!["93.184.216.34"], Outcome::Host("secret.example.com"))]
#[case::deny_hostname_blocks_ipv4_mapped_ipv6(None, Some(vec!["denied.example.com"]), "target.example.com", vec!["::ffff:192.168.10.20"], Outcome::Ip("::ffff:192.168.10.20"))]
#[tokio::test]
async fn test_check_is_allowed_ip_address_and_host(
    #[case] allow_hosts: Option<Vec<&str>>,
    #[case] deny_hosts: Option<Vec<&str>>,
    #[case] hostname: &str,
    #[case] target_ips: Vec<&str>,
    #[case] expected: Outcome,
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

    match (
        check_is_allowed_ip_address_and_host(&host_policy, hostname, &ips),
        expected,
    ) {
        (Ok(()), Outcome::Ok) => {}
        (
            Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }),
            Outcome::Ip(ip),
        ) => {
            assert_eq!(ip_address, IpAddr::from_str(ip).unwrap());
        }
        (Err(DuringRequestInspectionErrors::HostnameNotAllowed { hostname }), Outcome::Host(h)) => {
            assert_eq!(hostname, h);
        }
        (actual, expected) => panic!("unexpected result: actual={actual:?}, expected={expected:?}"),
    }
}

#[rstest]
#[case::domain_url_skipped("http://denied.example.com/", None)]
#[case::ipv4_literal_blocked("http://192.168.10.20/", Some("192.168.10.20"))]
#[case::ipv4_mapped_ipv6_blocked("http://[::ffff:192.168.10.20]/", Some("::ffff:192.168.10.20"))]
#[case::unmatched_ip_literal_allowed("http://93.184.216.34/", None)]
#[tokio::test]
async fn test_check_is_allowed_url_ip_literal(
    #[case] raw_url: &str,
    #[case] blocked_ip: Option<&str>,
) {
    let proxy = build_proxy_with_hosts(None, Some(vec!["denied.example.com"]));
    let resolver = build_offline_resolver(DEFAULT_HOSTS_CONF);
    let host_policy = ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &resolver,
    )
    .await
    .unwrap();

    match (
        check_is_allowed_url_ip_literal(&host_policy, &Url::parse(raw_url).unwrap()),
        blocked_ip,
    ) {
        (Ok(()), None) => {}
        (Err(DuringRequestInspectionErrors::IPAddressNotAllowed { ip_address }), Some(ip)) => {
            assert_eq!(ip_address, IpAddr::from_str(ip).unwrap());
        }
        (actual, expected) => panic!("unexpected result: actual={actual:?}, expected={expected:?}"),
    }
}

#[rstest]
#[case::post_301_rewrites_to_get_blocked(Some(vec![HttpMethods::POST]), None, HttpMethods::POST, StatusCode::MOVED_PERMANENTLY, None)]
#[case::post_302_rewrites_to_get_denied(None, Some(vec![HttpMethods::GET]), HttpMethods::POST, StatusCode::FOUND, None)]
#[case::post_302_rewrites_to_get_allowed(Some(vec![HttpMethods::POST, HttpMethods::GET]), None, HttpMethods::POST, StatusCode::FOUND, Some(HttpMethods::GET))]
#[case::put_301_keeps_put(Some(vec![HttpMethods::PUT]), None, HttpMethods::PUT, StatusCode::MOVED_PERMANENTLY, Some(HttpMethods::PUT))]
#[case::post_303_rewrites_to_get(Some(vec![HttpMethods::POST]), None, HttpMethods::POST, StatusCode::SEE_OTHER, None)]
#[case::put_303_rewrites_to_get(Some(vec![HttpMethods::PUT]), None, HttpMethods::PUT, StatusCode::SEE_OTHER, None)]
#[case::head_303_keeps_head(Some(vec![HttpMethods::HEAD]), None, HttpMethods::HEAD, StatusCode::SEE_OTHER, Some(HttpMethods::HEAD))]
#[case::post_307_keeps_post(Some(vec![HttpMethods::POST]), None, HttpMethods::POST, StatusCode::TEMPORARY_REDIRECT, Some(HttpMethods::POST))]
#[case::post_308_keeps_post(Some(vec![HttpMethods::POST]), None, HttpMethods::POST, StatusCode::PERMANENT_REDIRECT, Some(HttpMethods::POST))]
fn test_check_is_allowed_http_methods_during_redirect(
    #[case] http_allow_methods: Option<Vec<HttpMethods>>,
    #[case] http_deny_methods: Option<Vec<HttpMethods>>,
    #[case] current_method: HttpMethods,
    #[case] status_code: StatusCode,
    #[case] allowed_method: Option<HttpMethods>,
) {
    let proxy = Proxy {
        http_allow_methods,
        http_deny_methods,
        ..Proxy::new()
    };
    let expected = allowed_method.ok_or(BeforeRequestInspectionErrors::HttpMethodNotAllowed {
        requested_method: HttpMethods::GET,
    });
    assert_eq!(
        check_is_allowed_http_methods_during_redirect(&proxy, &current_method, &status_code),
        expected
    );
}
