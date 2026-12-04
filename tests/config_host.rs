use ipnet::IpNet;
use panier::config_host::{ConfigHost, ConfigHostError, ConfigHostType};
use rstest::rstest;
use std::net::IpAddr;
use std::str::FromStr;

#[rstest]
// IPv4 (single & CIDR)
#[case::ipv4_single("127.0.0.1", "127.0.0.1", ConfigHostType::IpAddress)]
#[case::ipv4_cidr_24("192.168.1.0/24", "192.168.1.0/24", ConfigHostType::IpAddress)]
#[case::ipv4_cidr_32("10.0.0.1/32", "10.0.0.1/32", ConfigHostType::IpAddress)]
#[case::ipv4_cidr_0("0.0.0.0/0", "0.0.0.0/0", ConfigHostType::IpAddress)]
#[case::ipv4_trimmed("  192.168.0.1  ", "192.168.0.1", ConfigHostType::IpAddress)]
// IPv6 (single & CIDR)
#[case::ipv6_loopback("::1", "::1", ConfigHostType::IpAddress)]
#[case::ipv6_single("2001:db8::1", "2001:db8::1", ConfigHostType::IpAddress)]
#[case::ipv6_cidr_32("2001:db8::/32", "2001:db8::/32", ConfigHostType::IpAddress)]
#[case::ipv6_cidr_128("fe80::1/128", "fe80::1/128", ConfigHostType::IpAddress)]
#[case::ipv6_cidr_0("::/0", "::/0", ConfigHostType::IpAddress)]
#[case::ipv6_trimmed("  2001:db8::/48\n", "2001:db8::/48", ConfigHostType::IpAddress)]
// HostName
#[case::hostname_single_label("localhost", "localhost", ConfigHostType::HostName)]
#[case::hostname_domain("example.com", "example.com", ConfigHostType::HostName)]
#[case::hostname_subdomain("sub.domain.example.co.jp", "sub.domain.example.co.jp", ConfigHostType::HostName)]
#[case::hostname_with_hyphen("my-api-01.example-site.com", "my-api-01.example-site.com", ConfigHostType::HostName)]
#[case::hostname_with_underscore_in_subdomain("under_score.example.com", "under_score.example.com", ConfigHostType::HostName)]
#[case::hostname_single_char_labels("a.b.c", "a.b.c", ConfigHostType::HostName)]
#[case::hostname_trimmed("  example.com\t", "example.com", ConfigHostType::HostName)]
// HostNamePattern
#[case::pattern_star_only("*", "*", ConfigHostType::HostNamePattern)]
#[case::pattern_question_only("?", "?", ConfigHostType::HostNamePattern)]
#[case::pattern_leading_wildcard("*.example.com", "*.example.com", ConfigHostType::HostNamePattern)]
#[case::pattern_middle_wildcard("sub.*.example.com", "sub.*.example.com", ConfigHostType::HostNamePattern)]
#[case::pattern_trailing_wildcard("example.*", "example.*", ConfigHostType::HostNamePattern)]
#[case::pattern_inline_wildcard("*example*.com", "*example*.com", ConfigHostType::HostNamePattern)]
#[case::pattern_single_char_wildcard("api-?.example.com", "api-?.example.com", ConfigHostType::HostNamePattern)]
#[case::pattern_combined_wildcards("*-v?.example.com", "*-v?.example.com", ConfigHostType::HostNamePattern)]
#[case::pattern_trimmed("  *.example.com  ", "*.example.com", ConfigHostType::HostNamePattern)]
fn test_new_valid_hosts(
    #[case] input: &str,
    #[case] expected_host: &str,
    #[case] expected_type: ConfigHostType,
) {
    let config_host = ConfigHost::new(input).expect("should parse as valid ConfigHost");
    assert_eq!(config_host.host, expected_host);
    assert_eq!(config_host.config_host_type, expected_type);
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
#[case::exact_domain("example.com", "example.com", true)]
#[case::exact_localhost("localhost", "localhost", true)]
#[case::exact_subdomain("api.example.com", "api.example.com", true)]
#[case::different_domain("example.com", "example.org", false)]
#[case::subdomain_does_not_match_root("example.com", "sub.example.com", false)]
#[case::root_does_not_match_subdomain("sub.example.com", "example.com", false)]
#[case::case_sensitive_mismatch("example.com", "EXAMPLE.COM", false)]
fn test_is_host_matches(#[case] configured: &str, #[case] target: &str, #[case] expected: bool) {
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(config_host.is_host_matches(target), Ok(expected));
    assert_eq!(
        config_host.is_host_matches(target.to_string()),
        Ok(expected)
    );
}

#[rstest]
#[case::ip_v4("192.168.1.0/24", "example.com", ConfigHostType::IpAddress)]
#[case::ip_v4_single("127.0.0.1", "127.0.0.1", ConfigHostType::IpAddress)]
#[case::ip_v6("::1", "::1", ConfigHostType::IpAddress)]
#[case::pattern("*.example.com", "sub.example.com", ConfigHostType::HostNamePattern)]
fn test_is_host_matches_wrong_type(
    #[case] configured: &str,
    #[case] target: &str,
    #[case] actual_type: ConfigHostType,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(
        config_host.is_host_matches(target),
        Err(ConfigHostError::WrongMatchUsagePattern {
            host_name: target.to_string(),
            config_host_type: actual_type,
            expected_config_host_type: ConfigHostType::HostName,
        })
    );
}

#[rstest]
// Single IPv4 (converted to /32 internally)
#[case::ipv4_single_exact("192.168.1.10", "192.168.1.10/32", true)]
#[case::ipv4_single_different("192.168.1.10", "192.168.1.11/32", false)]
#[case::ipv4_single_broader_subnet("192.168.1.10", "192.168.1.0/24", false)]
#[case::ipv4_single_against_ipv6("192.168.1.10", "::1/128", false)]
// IPv4 CIDR range
#[case::ipv4_cidr_network_addr("192.168.1.0/24", "192.168.1.0/32", true)]
#[case::ipv4_cidr_host_in_range("192.168.1.0/24", "192.168.1.42/32", true)]
#[case::ipv4_cidr_broadcast_addr("192.168.1.0/24", "192.168.1.255/32", true)]
#[case::ipv4_cidr_smaller_subnet("192.168.1.0/24", "192.168.1.128/25", true)]
#[case::ipv4_cidr_identical_subnet("192.168.1.0/24", "192.168.1.0/24", true)]
#[case::ipv4_cidr_larger_supernet("192.168.1.0/24", "192.168.0.0/16", false)]
#[case::ipv4_cidr_outside_range("192.168.1.0/24", "192.168.2.1/32", false)]
#[case::ipv4_cidr_against_ipv6("192.168.1.0/24", "2001:db8::1/128", false)]
#[case::ipv4_all_matches_v4("0.0.0.0/0", "8.8.8.8/32", true)]
#[case::ipv4_all_rejects_v6("0.0.0.0/0", "::1/128", false)]
// Single IPv6 (converted to /128 internally)
#[case::ipv6_single_exact("::1", "::1/128", true)]
#[case::ipv6_single_different("::1", "::2/128", false)]
#[case::ipv6_single_broader_subnet("2001:db8::1", "2001:db8::/32", false)]
#[case::ipv6_single_against_ipv4("::1", "127.0.0.1/32", false)]
// IPv6 CIDR range
#[case::ipv6_cidr_host_in_range("2001:db8::/32", "2001:db8::1/128", true)]
#[case::ipv6_cidr_smaller_subnet("2001:db8::/32", "2001:db8:abcd::/48", true)]
#[case::ipv6_cidr_identical_subnet("2001:db8::/32", "2001:db8::/32", true)]
#[case::ipv6_cidr_larger_supernet("2001:db8::/32", "2001:db8::/16", false)]
#[case::ipv6_cidr_outside_range("2001:db8::/32", "2001:db9::1/128", false)]
#[case::ipv6_cidr_against_ipv4("2001:db8::/32", "192.168.1.1/32", false)]
#[case::ipv6_all_matches_v6("::/0", "2001:db8::1/128", true)]
#[case::ipv6_all_rejects_v4("::/0", "10.0.0.1/32", false)]
fn test_is_ip_address_in_range(
    #[case] configured: &str,
    #[case] target_net: &str,
    #[case] expected: bool,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    let ip_net = IpNet::from_str(target_net).unwrap();
    assert_eq!(config_host.is_ip_address_in_range(ip_net), Ok(expected));
}

#[rstest]
#[case::ipv4_from_ipaddr("10.0.0.0/8", "10.25.30.40", true)]
#[case::ipv4_from_ipaddr_outside("10.0.0.0/8", "11.0.0.1", false)]
#[case::ipv6_from_ipaddr("fd00::/8", "fd12:3456::1", true)]
#[case::ipv6_from_ipaddr_outside("fd00::/8", "fe80::1", false)]
fn test_is_ip_address_in_range_from_ip_addr(
    #[case] configured: &str,
    #[case] target_ip: &str,
    #[case] expected: bool,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    let ip_net = IpNet::from(IpAddr::from_str(target_ip).unwrap());
    assert_eq!(config_host.is_ip_address_in_range(ip_net), Ok(expected));
}

#[rstest]
#[case::hostname("example.com", "192.168.1.1/32", ConfigHostType::HostName)]
#[case::pattern("*.example.com", "192.168.1.1/32", ConfigHostType::HostNamePattern)]
fn test_is_ip_address_in_range_wrong_type(
    #[case] configured: &str,
    #[case] target_net: &str,
    #[case] actual_type: ConfigHostType,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    let ip_net = IpNet::from_str(target_net).unwrap();
    assert_eq!(
        config_host.is_ip_address_in_range(ip_net),
        Err(ConfigHostError::WrongMatchUsagePattern {
            host_name: target_net.to_string(),
            config_host_type: actual_type,
            expected_config_host_type: ConfigHostType::IpAddress,
        })
    );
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
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(config_host.is_host_name_pattern_matches(target), Ok(expected));
    assert_eq!(
        config_host.is_host_name_pattern_matches(target.to_string()),
        Ok(expected)
    );
}

#[rstest]
#[case::hostname("example.com", "example.com", ConfigHostType::HostName)]
#[case::ip_v4("10.0.0.0/8", "10.0.0.1", ConfigHostType::IpAddress)]
#[case::ip_v6("2001:db8::/32", "2001:db8::1", ConfigHostType::IpAddress)]
fn test_is_host_name_pattern_matches_wrong_type(
    #[case] configured: &str,
    #[case] target: &str,
    #[case] actual_type: ConfigHostType,
) {
    let config_host = ConfigHost::new(configured).unwrap();
    assert_eq!(
        config_host.is_host_name_pattern_matches(target),
        Err(ConfigHostError::WrongMatchUsagePattern {
            host_name: target.to_string(),
            config_host_type: actual_type,
            expected_config_host_type: ConfigHostType::HostNamePattern,
        })
    );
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
    assert_eq!(deny_hosts[0].config_host_type, ConfigHostType::IpAddress);
    assert_eq!(deny_hosts[1].config_host_type, ConfigHostType::IpAddress);

    let allow_hosts = proxy.allow_hosts.as_ref().unwrap();
    assert_eq!(allow_hosts.len(), 2);
    assert_eq!(allow_hosts[0].config_host_type, ConfigHostType::HostName);
    assert_eq!(
        allow_hosts[1].config_host_type,
        ConfigHostType::HostNamePattern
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

