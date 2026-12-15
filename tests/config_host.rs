use panier::config_host::{
    ConfigHost, ConfigHostError, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress,
};
use rstest::rstest;
use std::net::IpAddr;
use std::str::FromStr;

#[rstest]
#[case::ipv4_single("127.0.0.1", "ip:127.0.0.1/32")]
#[case::ipv4_cidr("192.168.1.0/24", "ip:192.168.1.0/24")]
#[case::ipv6_single("2001:db8::1", "ip:2001:db8::1/128")]
#[case::hostname_single_label("localhost", "host:localhost")]
#[case::hostname_hyphen_underscore(
    "under_score.my-api.example.co.jp",
    "host:under_score.my-api.example.co.jp"
)]
#[case::hostname_trailing_dot("example.com.", "host:example.com")]
#[case::pattern_wildcards("*-v?.example.com", "pattern")]
#[case::pattern_star_only("*", "pattern")]
#[case::pattern_trimmed_and_dot("  *.example.com.\n", "pattern")]
fn test_new_valid_hosts(#[case] input: &str, #[case] expected_kind: &str) {
    let actual = match ConfigHost::new(input).unwrap() {
        ConfigHost::IpAddress(ip) => format!("ip:{}", ip.ip_net()),
        ConfigHost::HostName(h) => format!("host:{}", h.as_str()),
        ConfigHost::HostNamePattern(_) => "pattern".to_string(),
    };
    assert_eq!(actual, expected_kind);
}

#[rstest]
#[case::empty("   ", "")]
#[case::with_scheme("https://example.com", "https://example.com")]
#[case::leading_dot(".example.com", ".example.com")]
#[case::consecutive_dots("example..com", "example..com")]
#[case::leading_hyphen("-example.com", "-example.com")]
#[case::underscore_in_tld("example.c_m", "example.c_m")]
fn test_new_invalid_hosts(#[case] input: &str, #[case] expected_host_name: &str) {
    assert_eq!(
        ConfigHost::new(input),
        Err(ConfigHostError::InvalidHost {
            host_name: expected_host_name.to_string(),
        })
    );
}

#[test]
fn test_specific_constructors_reject_other_variants() {
    assert!(ConfigIpAddress::new("example.com").is_err());
    assert!(ConfigHostName::new("127.0.0.1").is_err());
    assert!(ConfigHostName::new("*.example.com").is_err());
    assert!(ConfigHostNamePattern::new("127.0.0.1").is_err());
    assert!(ConfigHostNamePattern::new("example.com").is_err());
}

#[rstest]
#[case::ipv4_cidr_in_range("192.168.1.0/24", "192.168.1.42", true)]
#[case::ipv4_cidr_outside("192.168.1.0/24", "192.168.2.1", false)]
#[case::ipv4_mapped_in_ipv4_cidr("127.0.0.0/8", "::ffff:127.0.0.1", true)]
#[case::ipv4_mapped_hex_in_ipv4_cidr("127.0.0.0/8", "::ffff:7f00:1", true)]
#[case::ipv4_mapped_outside_ipv4_cidr("127.0.0.0/8", "::ffff:10.0.0.1", false)]
fn test_is_ip_address_in_range(
    #[case] configured: &str,
    #[case] target_ip: &str,
    #[case] expected: bool,
) {
    let ip = ConfigIpAddress::new(configured).unwrap();
    assert_eq!(
        ip.is_ip_address_in_range(IpAddr::from_str(target_ip).unwrap()),
        expected
    );
}

#[rstest]
#[case::exact_match("example.com", "example.com", true)]
#[case::subdomain_mismatch("example.com", "sub.example.com", false)]
#[case::case_insensitive_and_trailing_dots("Example.COM", "example.com..", true)]
fn test_is_host_matches(#[case] configured: &str, #[case] target: &str, #[case] expected: bool) {
    let host = ConfigHostName::new(configured).unwrap();
    assert_eq!(host.is_host_matches(target), expected);
}

#[rstest]
#[case::wildcard_match("*.example.com", "a.b.example.com", true)]
#[case::root_mismatch("*.example.com", "example.com", false)]
#[case::case_insensitive_and_trailing_dots("*.example.com", "sub.EXAMPLE.com...", true)]
fn test_is_host_name_pattern_matches(
    #[case] configured: &str,
    #[case] target: &str,
    #[case] expected: bool,
) {
    let pattern = ConfigHostNamePattern::new(configured).unwrap();
    assert_eq!(pattern.is_host_name_pattern_matches(target), expected);
}

#[rstest]
#[case::ipv6_strips_url_brackets("2001:db8::/32", "[2001:db8::1]", true)]
#[case::ipv4_cidr_matches_ipv4_mapped_url_host("127.0.0.0/8", "[::ffff:7f00:1]", true)]
#[case::ipv4_rejects_hostname("192.168.1.0/24", "example.com", false)]
#[case::hostname_multiple_trailing_dots("example.com", "example.com..", true)]
#[case::pattern_matches_subdomain("*.example.com", "api.example.com", true)]
fn test_is_match_from_url_host_str(
    #[case] configured: &str,
    #[case] url_host: &str,
    #[case] expected: bool,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(config_host.is_match_from_url_host_str(url_host), expected);
}
