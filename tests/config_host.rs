use panier::config_host::{
    ConfigHost, ConfigHostError, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress,
};
use rstest::rstest;
use std::net::IpAddr;
use std::str::FromStr;

#[rstest]
#[case::ipv4_single("127.0.0.1", ConfigHost::IpAddress(ConfigIpAddress::new("127.0.0.1/32").unwrap()))]
#[case::ipv4_cidr("192.168.1.0/24", ConfigHost::IpAddress(ConfigIpAddress::new("192.168.1.0/24").unwrap()))]
#[case::ipv6_single("2001:db8::1", ConfigHost::IpAddress(ConfigIpAddress::new("2001:db8::1/128").unwrap()))]
#[case::ipv6_cidr("2001:db8::/32", ConfigHost::IpAddress(ConfigIpAddress::new("2001:db8::/32").unwrap()))]
#[case::hostname_single_label("localhost", ConfigHost::HostName(ConfigHostName::new("localhost").unwrap()))]
#[case::hostname_with_hyphen_and_underscore(
    "under_score.my-api.example.co.jp",
    ConfigHost::HostName(ConfigHostName::new("under_score.my-api.example.co.jp").unwrap())
)]
#[case::pattern_wildcards(
    "*-v?.example.com",
    ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*-v?.example.com").unwrap())
)]
#[case::pattern_star_only("*", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*").unwrap()))]
#[case::trimmed_whitespace(
    "  *.example.com\n",
    ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*.example.com").unwrap())
)]
#[case::hostname_trailing_dot(
    "example.com.",
    ConfigHost::HostName(ConfigHostName::new("example.com").unwrap())
)]
#[case::hostname_leading_underscore(
    "_mta-sts.example.com",
    ConfigHost::HostName(ConfigHostName::new("_mta-sts.example.com").unwrap())
)]
#[case::hostname_srv_underscores(
    "_http._tcp.internal.example.com",
    ConfigHost::HostName(ConfigHostName::new("_http._tcp.internal.example.com").unwrap())
)]
#[case::hostname_single_label_underscore(
    "_internal_service",
    ConfigHost::HostName(ConfigHostName::new("_internal_service").unwrap())
)]
#[case::pattern_leading_underscore(
    "_*.example.com",
    ConfigHost::HostNamePattern(ConfigHostNamePattern::new("_*.example.com").unwrap())
)]
#[case::pattern_trailing_dot(
    "*.example.com.",
    ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*.example.com").unwrap())
)]
fn test_new_valid_hosts(#[case] input: &str, #[case] expected: ConfigHost) {
    assert_eq!(ConfigHost::new(input), Ok(expected.clone()));
    assert_eq!(ConfigHost::try_from(input.to_string()), Ok(expected));
}

#[rstest]
#[case::empty("", "")]
#[case::whitespace_only("   \t\n  ", "")]
#[case::with_scheme("https://example.com", "https://example.com")]
#[case::with_port("example.com:8080", "example.com:8080")]
#[case::with_path("example.com/api", "example.com/api")]
#[case::leading_dot(".example.com", ".example.com")]
#[case::consecutive_dots("example..com", "example..com")]
#[case::leading_hyphen("-example.com", "-example.com")]
#[case::trailing_hyphen("example.com-", "example.com-")]
#[case::underscore_in_tld("example.c_m", "example.c_m")]
#[case::invalid_cidr_prefix("192.168.1.0/33", "192.168.1.0/33")]
#[case::invalid_symbol("user@example.com", "user@example.com")]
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
    assert!(ConfigIpAddress::new("*.example.com").is_err());

    assert!(ConfigHostName::new("127.0.0.1").is_err());
    assert!(ConfigHostName::new("*.example.com").is_err());

    assert!(ConfigHostNamePattern::new("127.0.0.1").is_err());
    assert!(ConfigHostNamePattern::new("example.com").is_err());
}

#[test]
fn test_dns_label_and_total_length_limits() {
    let max_label = "a".repeat(63);
    let valid_max_label_host = format!("{max_label}.example.com");
    assert!(ConfigHost::new(&valid_max_label_host).is_ok());

    let over_label = "a".repeat(64);
    let invalid_over_label_host = format!("{over_label}.example.com");
    assert!(ConfigHost::new(&invalid_over_label_host).is_err());
    assert!(ConfigHost::new(format!("*.{over_label}.example.com")).is_err());

    // 253 chars total: three 63-char labels + one 57-char label + four dots + "com" = 63*3 + 57 + 4 + 3 = 253
    let valid_253 = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(57)
    );
    assert_eq!(valid_253.len(), 253);
    assert!(ConfigHost::new(&valid_253).is_ok());
    assert!(ConfigHost::new(format!("{valid_253}.")).is_ok());

    let invalid_254 = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(58)
    );
    assert_eq!(invalid_254.len(), 254);
    assert!(ConfigHost::new(&invalid_254).is_err());
    assert!(ConfigHost::new(format!("*.{}", &invalid_254[1..])).is_err());
}

#[rstest]
#[case::ipv4_single_match("192.168.1.10", "192.168.1.10", true)]
#[case::ipv4_single_mismatch("192.168.1.10", "192.168.1.11", false)]
#[case::ipv4_cidr_in_range("192.168.1.0/24", "192.168.1.42", true)]
#[case::ipv4_cidr_outside("192.168.1.0/24", "192.168.2.1", false)]
#[case::ipv4_against_ipv6("192.168.1.0/24", "2001:db8::1", false)]
#[case::ipv6_cidr_in_range("2001:db8::/32", "2001:db8:abcd::1", true)]
#[case::ipv6_cidr_outside("2001:db8::/32", "2001:db9::1", false)]
fn test_is_ip_address_in_range(
    #[case] configured: &str,
    #[case] target_ip: &str,
    #[case] expected: bool,
) {
    let ip = ConfigIpAddress::new(configured).unwrap();
    let ip_addr = IpAddr::from_str(target_ip).unwrap();
    assert_eq!(ip.is_ip_address_in_range(ip_addr), expected);
    assert_eq!(ip.ip_net().contains(&ip_addr), expected);
}

#[rstest]
#[case::exact_match("example.com", "example.com", true)]
#[case::subdomain_mismatch("example.com", "sub.example.com", false)]
#[case::case_insensitive_match("example.com", "EXAMPLE.COM", true)]
#[case::trailing_dot_match("example.com", "example.com.", true)]
#[case::multiple_trailing_dots_match("example.com", "example.com..", true)]
#[case::mixed_case_config_and_target("Example.COM", "example.com", true)]
fn test_is_host_matches(#[case] configured: &str, #[case] target: &str, #[case] expected: bool) {
    let host = ConfigHostName::new(configured).unwrap();
    assert_eq!(host.as_str(), configured);
    assert_eq!(host.as_string(), configured);
    assert_eq!(host.is_host_matches(target), expected);
}

#[rstest]
#[case::leading_star_match("*.example.com", "a.b.example.com", true)]
#[case::leading_star_root_mismatch("*.example.com", "example.com", false)]
#[case::question_single_char("api-?.example.com", "api-1.example.com", true)]
#[case::question_two_chars_mismatch("api-?.example.com", "api-12.example.com", false)]
#[case::case_insensitive_match("*.example.com", "sub.EXAMPLE.com", true)]
#[case::trailing_dot_match("*.example.com", "sub.example.com.", true)]
#[case::multiple_trailing_dots_match("*.example.com", "sub.example.com...", true)]
fn test_is_host_name_pattern_matches(
    #[case] configured: &str,
    #[case] target: &str,
    #[case] expected: bool,
) {
    let pattern = ConfigHostNamePattern::new(configured).unwrap();
    assert_eq!(pattern.is_host_name_pattern_matches(target), expected);
}

#[rstest]
#[case::ipv4_mapped_in_ipv4_cidr("127.0.0.0/8", "::ffff:127.0.0.1", true)]
#[case::ipv4_mapped_hex_in_ipv4_cidr("127.0.0.0/8", "::ffff:7f00:1", true)]
#[case::ipv4_mapped_outside_ipv4_cidr("127.0.0.0/8", "::ffff:10.0.0.1", false)]
#[case::ipv4_mapped_single_ipv4_match("192.168.1.10", "::ffff:192.168.1.10", true)]
#[case::ipv6_mapped_cidr_still_matches("::ffff:0:0/96", "::ffff:127.0.0.1", true)]
fn test_is_ip_address_in_range_ipv4_mapped_ipv6(
    #[case] configured: &str,
    #[case] target_ip: &str,
    #[case] expected: bool,
) {
    let ip = ConfigIpAddress::new(configured).unwrap();
    let ip_addr = IpAddr::from_str(target_ip).unwrap();
    assert_eq!(ip.is_ip_address_in_range(ip_addr), expected);
}

#[rstest]
#[case::ipv4_cidr_matches_url_host("192.168.1.0/24", "192.168.1.42", true)]
#[case::ipv4_cidr_matches_ipv4_mapped_url_host("127.0.0.0/8", "[::ffff:7f00:1]", true)]
#[case::ipv4_rejects_hostname("192.168.1.0/24", "example.com", false)]
#[case::ipv6_strips_url_brackets("2001:db8::/32", "[2001:db8::1]", true)]
#[case::ipv6_outside_cidr("2001:db8::/32", "[2001:db9::1]", false)]
#[case::hostname_exact("example.com", "example.com", true)]
#[case::hostname_multiple_trailing_dots("example.com", "example.com..", true)]
#[case::hostname_against_ip("example.com", "192.168.1.1", false)]
#[case::pattern_matches_subdomain("*.example.com", "api.example.com", true)]
#[case::star_matches_bracketed_ipv6("*", "[::1]", true)]
fn test_is_match_from_url_host_str(
    #[case] configured: &str,
    #[case] url_host: &str,
    #[case] expected: bool,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(config_host.is_match_from_url_host_str(url_host), expected);
}
