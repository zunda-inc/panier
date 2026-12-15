use panier::listen_address::{ListenAddress, ListenAddressError};
use rstest::rstest;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[rstest]
#[case::ipv4("127.0.0.1:8080", IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)]
#[case::ipv6("[::1]:8080", IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)]
fn test_new_valid_listen_addresses(
    #[case] input: &str,
    #[case] expected_address: IpAddr,
    #[case] expected_port: u16,
) {
    let parsed = ListenAddress::new(input).unwrap();
    assert_eq!(parsed.address, expected_address);
    assert_eq!(parsed.port, expected_port);
    assert_eq!(parsed.to_str(), input);
}

#[rstest]
#[case::missing_port("127.0.0.1")]
#[case::ipv4_in_brackets("[127.0.0.1]:8080")]
#[case::ipv6_unbracketed("::1:8080")]
#[case::ipv6_unclosed_bracket("[::1:8080")]
#[case::port_plus_sign("127.0.0.1:+8080")]
#[case::hostname("localhost:8080")]
fn test_new_invalid_listen_addresses(#[case] input: &str) {
    assert_eq!(
        ListenAddress::new(input),
        Err(ListenAddressError::InvalidFormat {
            listen_address: input.to_string(),
        })
    );
}
