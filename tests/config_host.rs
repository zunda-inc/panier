use panier::config_host::{
    ConfigHost, ConfigHostError, ConfigHostName, ConfigHostNamePattern, ConfigIpAddress,
};
use rstest::rstest;
use std::net::IpAddr;
use std::str::FromStr;

#[rstest]
// IPv4 (single & CIDR)
#[case::ipv4_single("127.0.0.1", ConfigHost::IpAddress(ConfigIpAddress::new("127.0.0.1/32").unwrap()))]
#[case::ipv4_cidr_24("192.168.1.0/24", ConfigHost::IpAddress(ConfigIpAddress::new("192.168.1.0/24").unwrap()))]
#[case::ipv4_cidr_32("10.0.0.1/32", ConfigHost::IpAddress(ConfigIpAddress::new("10.0.0.1/32").unwrap()))]
#[case::ipv4_cidr_0("0.0.0.0/0", ConfigHost::IpAddress(ConfigIpAddress::new("0.0.0.0/0").unwrap()))]
#[case::ipv4_trimmed("  192.168.0.1  ", ConfigHost::IpAddress(ConfigIpAddress::new("192.168.0.1/32").unwrap()))]
// IPv6 (single & CIDR)
#[case::ipv6_loopback("::1", ConfigHost::IpAddress(ConfigIpAddress::new("::1/128").unwrap()))]
#[case::ipv6_single("2001:db8::1", ConfigHost::IpAddress(ConfigIpAddress::new("2001:db8::1/128").unwrap()))]
#[case::ipv6_cidr_32("2001:db8::/32", ConfigHost::IpAddress(ConfigIpAddress::new("2001:db8::/32").unwrap()))]
#[case::ipv6_cidr_128("fe80::1/128", ConfigHost::IpAddress(ConfigIpAddress::new("fe80::1/128").unwrap()))]
#[case::ipv6_cidr_0("::/0", ConfigHost::IpAddress(ConfigIpAddress::new("::/0").unwrap()))]
#[case::ipv6_trimmed("  2001:db8::/48\n", ConfigHost::IpAddress(ConfigIpAddress::new("2001:db8::/48").unwrap()))]
// HostName
#[case::hostname_single_label("localhost", ConfigHost::HostName(ConfigHostName::new("localhost").unwrap()))]
#[case::hostname_domain("example.com", ConfigHost::HostName(ConfigHostName::new("example.com").unwrap()))]
#[case::hostname_subdomain("sub.domain.example.co.jp", ConfigHost::HostName(ConfigHostName::new("sub.domain.example.co.jp").unwrap()))]
#[case::hostname_with_hyphen("my-api-01.example-site.com", ConfigHost::HostName(ConfigHostName::new("my-api-01.example-site.com").unwrap()))]
#[case::hostname_with_underscore_in_subdomain("under_score.example.com", ConfigHost::HostName(ConfigHostName::new("under_score.example.com").unwrap()))]
#[case::hostname_single_char_labels("a.b.c", ConfigHost::HostName(ConfigHostName::new("a.b.c").unwrap()))]
#[case::hostname_trimmed("  example.com\t", ConfigHost::HostName(ConfigHostName::new("example.com").unwrap()))]
// HostNamePattern
#[case::pattern_star_only("*", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*").unwrap()))]
#[case::pattern_question_only("?", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("?").unwrap()))]
#[case::pattern_leading_wildcard("*.example.com", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*.example.com").unwrap()))]
#[case::pattern_middle_wildcard("sub.*.example.com", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("sub.*.example.com").unwrap()))]
#[case::pattern_trailing_wildcard("example.*", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("example.*").unwrap()))]
#[case::pattern_inline_wildcard("*example*.com", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*example*.com").unwrap()))]
#[case::pattern_single_char_wildcard("api-?.example.com", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("api-?.example.com").unwrap()))]
#[case::pattern_combined_wildcards("*-v?.example.com", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*-v?.example.com").unwrap()))]
#[case::pattern_trimmed("  *.example.com  ", ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*.example.com").unwrap()))]
fn test_new_valid_hosts(#[case] input: &str, #[case] expected: ConfigHost) {
    let config_host = ConfigHost::new(input).expect("should parse as valid ConfigHost");
    assert_eq!(config_host, expected);
    assert_eq!(ConfigHost::try_from(input.to_string()), Ok(expected));
}

#[rstest]
#[case::empty("", "")]
#[case::whitespace_only("   \t\n  ", "")]
#[case::with_scheme("https://example.com", "https://example.com")]
#[case::with_port("example.com:8080", "example.com:8080")]
#[case::with_path("example.com/api", "example.com/api")]
#[case::leading_dot(".example.com", ".example.com")]
#[case::trailing_dot("example.com.", "example.com.")]
#[case::consecutive_dots("example..com", "example..com")]
#[case::leading_hyphen("-example.com", "-example.com")]
#[case::trailing_hyphen("example-.com", "example-.com")]
#[case::tld_leading_hyphen("example.-com", "example.-com")]
#[case::tld_trailing_hyphen("example.com-", "example.com-")]
#[case::leading_underscore("_example.com", "_example.com")]
#[case::trailing_underscore("example_.com", "example_.com")]
#[case::underscore_in_tld("example.c_m", "example.c_m")]
#[case::ipv4_invalid_prefix("192.168.1.0/33", "192.168.1.0/33")]
#[case::ipv4_invalid_octet_cidr("999.999.999.999/24", "999.999.999.999/24")]
#[case::ipv6_invalid_prefix("2001:db8::/129", "2001:db8::/129")]
#[case::ipv6_malformed("2001:db8:::1", "2001:db8:::1")]
#[case::internal_space("exa mple.com", "exa mple.com")]
#[case::invalid_symbol_bang("example!.com", "example!.com")]
#[case::invalid_symbol_at("user@example.com", "user@example.com")]
fn test_new_invalid_hosts(#[case] input: &str, #[case] expected_host_name: &str) {
    let err = ConfigHost::new(input).expect_err("should fail as InvalidHost");
    assert_eq!(
        err,
        ConfigHostError::InvalidHost {
            host_name: expected_host_name.to_string(),
        }
    );
}

#[rstest]
#[case::hostname("example.com")]
#[case::pattern("*.example.com")]
#[case::empty("")]
fn test_config_ip_address_rejects_non_ip(#[case] input: &str) {
    assert_eq!(
        ConfigIpAddress::new(input),
        Err(ConfigHostError::InvalidHost {
            host_name: input.to_string(),
        })
    );
}

#[rstest]
#[case::ipv4("127.0.0.1")]
#[case::ipv4_cidr("192.168.1.0/24")]
#[case::ipv6("::1")]
#[case::pattern("*.example.com")]
#[case::empty("")]
fn test_config_host_name_rejects_non_hostname(#[case] input: &str) {
    assert_eq!(
        ConfigHostName::new(input),
        Err(ConfigHostError::InvalidHost {
            host_name: input.to_string(),
        })
    );
}

#[rstest]
#[case::hostname("example.com")]
#[case::ipv4("127.0.0.1")]
#[case::ipv6_cidr("2001:db8::/32")]
#[case::empty("")]
fn test_config_host_name_pattern_rejects_non_pattern(#[case] input: &str) {
    assert_eq!(
        ConfigHostNamePattern::new(input),
        Err(ConfigHostError::InvalidHost {
            host_name: input.to_string(),
        })
    );
}

#[rstest]
#[case::exact_domain("example.com", "example.com", true)]
#[case::exact_localhost("localhost", "localhost", true)]
#[case::exact_subdomain("api.example.com", "api.example.com", true)]
#[case::different_domain("example.com", "example.org", false)]
#[case::subdomain_does_not_match_root("example.com", "sub.example.com", false)]
#[case::root_does_not_match_subdomain("sub.example.com", "example.com", false)]
#[case::case_sensitive_mismatch("example.com", "EXAMPLE.COM", false)]
fn test_is_host_matches(#[case] configured: &str, #[case] target: &str, #[case] expected: bool) {
    let ConfigHost::HostName(host) = ConfigHost::new(configured).unwrap() else {
        panic!("expected ConfigHost::HostName");
    };
    assert_eq!(host.as_str(), configured);
    assert_eq!(host.is_host_matches(target), expected);
    assert_eq!(host.is_host_matches(target.to_string()), expected);
}

#[rstest]
// Single IPv4 (converted to /32 internally)
#[case::ipv4_single_exact("192.168.1.10", "192.168.1.10", true)]
#[case::ipv4_single_different("192.168.1.10", "192.168.1.11", false)]
#[case::ipv4_single_against_ipv6("192.168.1.10", "::1", false)]
// IPv4 CIDR range
#[case::ipv4_cidr_network_addr("192.168.1.0/24", "192.168.1.0", true)]
#[case::ipv4_cidr_host_in_range("192.168.1.0/24", "192.168.1.42", true)]
#[case::ipv4_cidr_broadcast_addr("192.168.1.0/24", "192.168.1.255", true)]
#[case::ipv4_cidr_outside_range("192.168.1.0/24", "192.168.2.1", false)]
#[case::ipv4_cidr_8_in_range("10.0.0.0/8", "10.25.30.40", true)]
#[case::ipv4_cidr_8_outside_range("10.0.0.0/8", "11.0.0.1", false)]
#[case::ipv4_cidr_against_ipv6("192.168.1.0/24", "2001:db8::1", false)]
#[case::ipv4_all_matches_v4("0.0.0.0/0", "8.8.8.8", true)]
#[case::ipv4_all_rejects_v6("0.0.0.0/0", "::1", false)]
// Single IPv6 (converted to /128 internally)
#[case::ipv6_single_exact("::1", "::1", true)]
#[case::ipv6_single_different("::1", "::2", false)]
#[case::ipv6_single_against_ipv4("::1", "127.0.0.1", false)]
// IPv6 CIDR range
#[case::ipv6_cidr_host_in_range("2001:db8::/32", "2001:db8::1", true)]
#[case::ipv6_cidr_subnet_host_in_range("2001:db8::/32", "2001:db8:abcd::1", true)]
#[case::ipv6_cidr_outside_range("2001:db8::/32", "2001:db9::1", false)]
#[case::ipv6_cidr_8_in_range("fd00::/8", "fd12:3456::1", true)]
#[case::ipv6_cidr_8_outside_range("fd00::/8", "fe80::1", false)]
#[case::ipv6_cidr_against_ipv4("2001:db8::/32", "192.168.1.1", false)]
#[case::ipv6_all_matches_v6("::/0", "2001:db8::1", true)]
#[case::ipv6_all_rejects_v4("::/0", "10.0.0.1", false)]
fn test_is_ip_address_in_range(
    #[case] configured: &str,
    #[case] target_ip: &str,
    #[case] expected: bool,
) {
    let ConfigHost::IpAddress(ip) = ConfigHost::new(configured).unwrap() else {
        panic!("expected ConfigHost::IpAddress");
    };
    let ip_addr = IpAddr::from_str(target_ip).unwrap();
    assert_eq!(ip.is_ip_address_in_range(ip_addr), expected);
    assert_eq!(ip.ip_net().contains(&ip_addr), expected);
}

#[rstest]
// `*` multi-character wildcard
#[case::leading_star_single_sub("*.example.com", "sub.example.com", true)]
#[case::leading_star_nested_sub("*.example.com", "a.b.c.example.com", true)]
#[case::leading_star_empty_sub("*.example.com", ".example.com", true)]
#[case::leading_star_root_mismatch("*.example.com", "example.com", false)]
#[case::leading_star_wrong_tld("*.example.com", "sub.example.org", false)]
#[case::middle_star("sub.*.example.com", "sub.prod.example.com", true)]
#[case::trailing_star("example.*", "example.co.jp", true)]
#[case::surrounding_stars("*example*.com", "example.com", true)]
#[case::surrounding_stars_affixes("*example*.com", "my-example-app.com", true)]
#[case::star_matches_all("*", "any.host.example.com", true)]
// `?` single-character wildcard
#[case::question_digit("api-?.example.com", "api-1.example.com", true)]
#[case::question_letter("api-?.example.com", "api-a.example.com", true)]
#[case::question_zero_chars("api-?.example.com", "api-.example.com", false)]
#[case::question_two_chars("api-?.example.com", "api-12.example.com", false)]
// Combined `*` and `?` + case sensitivity
#[case::combined_match("*-v?.example.com", "service-v2.example.com", true)]
#[case::combined_mismatch("*-v?.example.com", "service-v10.example.com", false)]
#[case::case_sensitive_mismatch("*.example.com", "sub.EXAMPLE.com", false)]
fn test_is_host_name_pattern_matches(
    #[case] configured: &str,
    #[case] target: &str,
    #[case] expected: bool,
) {
    let ConfigHost::HostNamePattern(pattern) = ConfigHost::new(configured).unwrap() else {
        panic!("expected ConfigHost::HostNamePattern");
    };
    assert_eq!(pattern.is_host_name_pattern_matches(target), expected);
    assert_eq!(
        pattern.is_host_name_pattern_matches(target.to_string()),
        expected
    );
}

#[rstest]
// IpAddress: single IPv4
#[case::ipv4_single_exact("192.168.1.10", "192.168.1.10", true)]
#[case::ipv4_single_different("192.168.1.10", "192.168.1.11", false)]
#[case::ipv4_single_against_ipv6("192.168.1.10", "[::1]", false)]
#[case::ipv4_single_against_hostname("192.168.1.10", "example.com", false)]
// IpAddress: IPv4 CIDR
#[case::ipv4_cidr_network_addr("192.168.1.0/24", "192.168.1.0", true)]
#[case::ipv4_cidr_in_range("192.168.1.0/24", "192.168.1.42", true)]
#[case::ipv4_cidr_broadcast_addr("192.168.1.0/24", "192.168.1.255", true)]
#[case::ipv4_cidr_outside_range("192.168.1.0/24", "192.168.2.1", false)]
#[case::ipv4_cidr_against_ipv6("192.168.1.0/24", "[2001:db8::1]", false)]
#[case::ipv4_cidr_against_hostname("192.168.1.0/24", "example.com", false)]
#[case::ipv4_all_matches_v4("0.0.0.0/0", "8.8.8.8", true)]
#[case::ipv4_all_rejects_v6("0.0.0.0/0", "[::1]", false)]
// IpAddress: single IPv6 & IPv6 CIDR (bracketed as in URL host)
#[case::ipv6_single_exact("::1", "[::1]", true)]
#[case::ipv6_single_different("::1", "[::2]", false)]
#[case::ipv6_single_against_ipv4("::1", "127.0.0.1", false)]
#[case::ipv6_single_against_hostname("::1", "localhost", false)]
#[case::ipv6_cidr_in_range("2001:db8::/32", "[2001:db8::1]", true)]
#[case::ipv6_cidr_subnet_in_range("2001:db8::/32", "[2001:db8:abcd::1]", true)]
#[case::ipv6_cidr_outside_range("2001:db8::/32", "[2001:db9::1]", false)]
#[case::ipv6_cidr_against_ipv4("2001:db8::/32", "192.168.1.1", false)]
#[case::ipv6_cidr_against_hostname("2001:db8::/32", "example.com", false)]
#[case::ipv6_all_matches_v6("::/0", "[2001:db8::1]", true)]
#[case::ipv6_all_rejects_v4("::/0", "10.0.0.1", false)]
// HostName
#[case::hostname_exact("example.com", "example.com", true)]
#[case::hostname_localhost("localhost", "localhost", true)]
#[case::hostname_different_domain("example.com", "example.org", false)]
#[case::hostname_subdomain_mismatch("example.com", "sub.example.com", false)]
#[case::hostname_root_mismatch("sub.example.com", "example.com", false)]
#[case::hostname_against_ipv4("example.com", "192.168.1.1", false)]
#[case::hostname_against_ipv6("example.com", "[::1]", false)]
// HostNamePattern
#[case::pattern_leading_star_match("*.example.com", "sub.example.com", true)]
#[case::pattern_nested_sub_match("*.example.com", "a.b.example.com", true)]
#[case::pattern_root_mismatch("*.example.com", "example.com", false)]
#[case::pattern_wrong_tld("*.example.com", "sub.example.org", false)]
#[case::pattern_against_ipv4("*.example.com", "192.168.1.1", false)]
#[case::pattern_against_ipv6("*.example.com", "[::1]", false)]
#[case::pattern_question_match("api-?.example.com", "api-1.example.com", true)]
#[case::pattern_question_mismatch("api-?.example.com", "api-12.example.com", false)]
#[case::pattern_star_matches_hostname("*", "example.com", true)]
#[case::pattern_star_matches_ipv4("*", "192.168.1.1", true)]
#[case::pattern_star_matches_ipv6("*", "[::1]", true)]
fn test_is_match_from_url_host_str(
    #[case] configured: &str,
    #[case] url_host: &str,
    #[case] expected: bool,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(config_host.is_match_from_url_host_str(url_host), expected);
    assert_eq!(
        config_host.is_match_from_url_host_str(url_host.to_string()),
        expected
    );
}

#[rstest]
#[case::url_ipv4_in_cidr("192.168.1.0/24", "http://192.168.1.42:8080/api", true)]
#[case::url_ipv4_outside_cidr("192.168.1.0/24", "http://10.0.0.1:8080/api", false)]
#[case::url_ipv6_loopback("::1", "http://[::1]:3000/health", true)]
#[case::url_ipv6_in_cidr("2001:db8::/32", "https://[2001:db8::42]:8443/v1", true)]
#[case::url_ipv6_outside_cidr("2001:db8::/32", "https://[2001:db9::1]/v1", false)]
#[case::url_hostname_exact("example.com", "https://example.com:443/path?q=1", true)]
#[case::url_hostname_mismatch("example.com", "https://api.example.com/path", false)]
#[case::url_pattern_match("*.example.com", "https://api.example.com/path", true)]
#[case::url_pattern_mismatch("*.example.com", "https://example.com/path", false)]
fn test_is_match_from_url_host_str_with_parsed_url(
    #[case] configured: &str,
    #[case] raw_url: &str,
    #[case] expected: bool,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    let parsed = url::Url::parse(raw_url).unwrap();
    let host_str = parsed.host_str().unwrap();
    assert_eq!(config_host.is_match_from_url_host_str(host_str), expected);
}

#[test]
fn test_deserialize_panier_config_hosts() {
    use panier::config_file::PanierConfig;

    let yaml = r#"
proxies:
  default:
    deny_hosts:
      - "192.168.0.0/16"
      - "127.0.0.1"
    allow_hosts:
      - "example.com"
      - "*.example.org"
"#;

    let config: PanierConfig = yaml_serde::from_str(yaml).expect("should deserialize YAML");
    let proxy = config.proxies.get("default").unwrap();

    let deny_hosts = proxy.deny_hosts.as_ref().unwrap();
    assert_eq!(deny_hosts.len(), 2);
    assert_eq!(
        deny_hosts[0],
        ConfigHost::IpAddress(ConfigIpAddress::new("192.168.0.0/16").unwrap())
    );
    assert_eq!(
        deny_hosts[1],
        ConfigHost::IpAddress(ConfigIpAddress::new("127.0.0.1").unwrap())
    );

    let allow_hosts = proxy.allow_hosts.as_ref().unwrap();
    assert_eq!(allow_hosts.len(), 2);
    assert_eq!(
        allow_hosts[0],
        ConfigHost::HostName(ConfigHostName::new("example.com").unwrap())
    );
    assert_eq!(
        allow_hosts[1],
        ConfigHost::HostNamePattern(ConfigHostNamePattern::new("*.example.org").unwrap())
    );
}

#[rstest]
#[case::invalid_url("https://example.com")]
#[case::empty("")]
#[case::invalid_cidr("192.168.1.0/33")]
fn test_deserialize_invalid_config_host_fails(#[case] invalid_entry: &str) {
    let yaml = format!("- \"{invalid_entry}\"\n");
    let result = yaml_serde::from_str::<Vec<ConfigHost>>(&yaml);
    assert!(result.is_err());
}
