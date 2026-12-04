use panier::listen_address::{ListenAddress, ListenAddressError};
use rstest::rstest;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[rstest]
// IPv4
#[case::ipv4_loopback("127.0.0.1:8080", IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080, "127.0.0.1:8080")]
#[case::ipv4_unspecified("0.0.0.0:8080", IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080, "0.0.0.0:8080")]
#[case::ipv4_private("192.168.1.10:3000", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 3000, "192.168.1.10:3000")]
#[case::ipv4_broadcast("255.255.255.255:9000", IpAddr::V4(Ipv4Addr::BROADCAST), 9000, "255.255.255.255:9000")]
#[case::ipv4_port_zero("127.0.0.1:0", IpAddr::V4(Ipv4Addr::LOCALHOST), 0, "127.0.0.1:0")]
#[case::ipv4_port_max("127.0.0.1:65535", IpAddr::V4(Ipv4Addr::LOCALHOST), 65535, "127.0.0.1:65535")]
// IPv6
#[case::ipv6_loopback("[::1]:8080", IpAddr::V6(Ipv6Addr::LOCALHOST), 8080, "[::1]:8080")]
#[case::ipv6_unspecified("[::]:8080", IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8080, "[::]:8080")]
#[case::ipv6_compressed("[2001:db8::1]:443", IpAddr::from_str("2001:db8::1").unwrap(), 443, "[2001:db8::1]:443")]
#[case::ipv6_full(
    "[2001:0db8:0000:0000:0000:0000:0000:0001]:8443",
    IpAddr::from_str("2001:db8::1").unwrap(),
    8443,
    "[2001:db8::1]:8443"
)]
#[case::ipv6_ipv4_mapped(
    "[::ffff:192.0.2.128]:8080",
    IpAddr::from_str("::ffff:192.0.2.128").unwrap(),
    8080,
    "[::ffff:192.0.2.128]:8080"
)]
#[case::ipv6_port_zero("[::1]:0", IpAddr::V6(Ipv6Addr::LOCALHOST), 0, "[::1]:0")]
#[case::ipv6_port_max("[::1]:65535", IpAddr::V6(Ipv6Addr::LOCALHOST), 65535, "[::1]:65535")]
fn test_new_valid_listen_addresses(
    #[case] input: &str,
    #[case] expected_address: IpAddr,
    #[case] expected_port: u16,
    #[case] expected_str: &str,
) {
    let parsed = ListenAddress::new(input).expect("should parse as valid ListenAddress");
    assert_eq!(parsed.address, expected_address);
    assert_eq!(parsed.port, expected_port);
    assert_eq!(parsed.to_str(), expected_str);

    // Owned String via `impl Into<String>` and `TryFrom<String>`
    let from_owned = ListenAddress::new(input.to_string()).unwrap();
    assert_eq!(from_owned, parsed);

    let from_try = ListenAddress::try_from(input.to_string()).unwrap();
    assert_eq!(from_try, parsed);

    // Round-trip `to_str()` -> `new()`
    let round_trip = ListenAddress::new(parsed.to_str()).unwrap();
    assert_eq!(round_trip, parsed);
}

#[rstest]
// Empty / missing parts
#[case::empty("")]
#[case::whitespace_only("   ")]
#[case::colon_only(":")]
#[case::missing_port_ipv4("127.0.0.1")]
#[case::missing_port_trailing_colon_ipv4("127.0.0.1:")]
#[case::missing_port_ipv6_bracketed("[::1]")]
#[case::missing_port_trailing_colon_ipv6("[::1]:")]
#[case::missing_address(":8080")]
#[case::empty_brackets("[]:8080")]
// Invalid IPv4 addresses
#[case::ipv4_octet_overflow("999.999.999.999:8080")]
#[case::ipv4_too_few_octets("127.0.1:8080")]
#[case::ipv4_too_many_octets("127.0.0.1.1:8080")]
#[case::ipv4_in_brackets("[127.0.0.1]:8080")]
#[case::ipv4_with_cidr("127.0.0.1/24:8080")]
// Invalid IPv6 addresses / missing brackets
#[case::ipv6_unbracketed_loopback_with_port("::1:8080")]
#[case::ipv6_unbracketed_without_port("::1")]
#[case::ipv6_unbracketed_ambiguous("2001:db8::1:8080")]
#[case::ipv6_missing_open_bracket("::1]:8080")]
#[case::ipv6_missing_close_bracket("[::1:8080")]
#[case::ipv6_double_brackets("[[::1]]:8080")]
#[case::ipv6_malformed("[2001:db8:::1]:8080")]
#[case::ipv6_with_zone_id("[fe80::1%eth0]:8080")]
#[case::ipv6_with_cidr("[2001:db8::/32]:8080")]
// Invalid ports
#[case::port_overflow("127.0.0.1:65536")]
#[case::port_large_overflow("127.0.0.1:999999")]
#[case::port_negative("127.0.0.1:-1")]
#[case::port_plus_sign("127.0.0.1:+8080")]
#[case::port_non_numeric("127.0.0.1:http")]
#[case::port_extra_colon("127.0.0.1:8080:9090")]
// Hostnames, URLs, and whitespace
#[case::hostname_localhost("localhost:8080")]
#[case::hostname_domain("example.com:8080")]
#[case::with_scheme("http://127.0.0.1:8080")]
#[case::with_path("127.0.0.1:8080/proxy")]
#[case::leading_whitespace(" 127.0.0.1:8080")]
#[case::trailing_whitespace("127.0.0.1:8080 ")]
#[case::whitespace_before_port("127.0.0.1: 8080")]
fn test_new_invalid_listen_addresses(#[case] input: &str) {
    let expected_err = ListenAddressError::InvalidFormat {
        listen_address: input.to_string(),
    };

    let err = ListenAddress::new(input).expect_err("should fail as InvalidFormat");
    assert_eq!(err, expected_err);

    let try_from_err =
        ListenAddress::try_from(input.to_string()).expect_err("TryFrom should fail as InvalidFormat");
    assert_eq!(try_from_err, expected_err);
}

#[test]
fn test_error_display_message() {
    let err = ListenAddress::new("invalid-addr").unwrap_err();
    assert_eq!(
        err.to_string(),
        "`invalid-addr` is not a valid listen address format. Write in IPv4 format (e.g. `127.0.0.1:8080`) or IPv6 format (e.g. `[::1]:8080`)"
    );
}
