use panier::listen_address::{ListenAddress, ListenAddressError};
use rstest::rstest;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[rstest]
#[case::ipv4_loopback("127.0.0.1:8080", IpAddr::V4(Ipv4Addr::LOCALHOST), 8080, "127.0.0.1:8080")]
#[case::ipv4_unspecified("0.0.0.0:0", IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, "0.0.0.0:0")]
#[case::ipv4_port_max("192.168.1.10:65535", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 65535, "192.168.1.10:65535")]
#[case::ipv6_loopback("[::1]:8080", IpAddr::V6(Ipv6Addr::LOCALHOST), 8080, "[::1]:8080")]
#[case::ipv6_full_normalized(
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
fn test_new_valid_listen_addresses(
    #[case] input: &str,
    #[case] expected_address: IpAddr,
    #[case] expected_port: u16,
    #[case] expected_str: &str,
) {
    let parsed = ListenAddress::new(input).unwrap();
    assert_eq!(parsed.address, expected_address);
    assert_eq!(parsed.port, expected_port);
    assert_eq!(parsed.to_str(), expected_str);
    assert_eq!(ListenAddress::try_from(input.to_string()), Ok(parsed));
    assert_eq!(ListenAddress::new(parsed.to_str()), Ok(parsed));
}

#[rstest]
#[case::empty("")]
#[case::missing_port_ipv4("127.0.0.1")]
#[case::missing_port_trailing_colon("127.0.0.1:")]
#[case::missing_port_ipv6("[::1]")]
#[case::missing_address(":8080")]
#[case::empty_brackets("[]:8080")]
#[case::ipv4_in_brackets("[127.0.0.1]:8080")]
#[case::ipv6_unbracketed("::1:8080")]
#[case::ipv6_missing_open_bracket("::1]:8080")]
#[case::ipv6_missing_close_bracket("[::1:8080")]
#[case::port_overflow("127.0.0.1:65536")]
#[case::port_plus_sign("127.0.0.1:+8080")]
#[case::port_non_numeric("127.0.0.1:http")]
#[case::hostname("localhost:8080")]
#[case::whitespace(" 127.0.0.1:8080")]
fn test_new_invalid_listen_addresses(#[case] input: &str) {
    let expected = Err(ListenAddressError::InvalidFormat {
        listen_address: input.to_string(),
    });
    assert_eq!(ListenAddress::new(input), expected);
    assert_eq!(ListenAddress::try_from(input.to_string()), expected);
}

#[test]
fn test_error_display_message() {
    let err = ListenAddress::new("invalid-addr").unwrap_err();
    assert_eq!(
        err.to_string(),
        "`invalid-addr` is not a valid listen address format. Write in IPv4 format (e.g. `127.0.0.1:8080`) or IPv6 format (e.g. `[::1]:8080`)"
    );
}
