use panier::after_request_inspection::{
    AfterRequestInspectionErrors, check_is_allowed_response_code,
};
use panier::config_file::Proxy;
use rstest::rstest;

fn empty_proxy() -> Proxy {
    yaml_serde::from_str("{}").unwrap()
}

#[rstest]
#[case::both_none_allows_any_code(None, None, 500, Ok(()))]
#[case::deny_only_blocks_matched(
    None,
    Some(vec![500, 502]),
    500,
    Err(AfterRequestInspectionErrors::NotAllowedResponseCode { code: 500 })
)]
#[case::deny_only_allows_unmatched(None, Some(vec![500, 502]), 200, Ok(()))]
#[case::allow_only_allows_matched(Some(vec![200, 201]), None, 200, Ok(()))]
#[case::allow_only_blocks_unmatched(
    Some(vec![200, 201]),
    None,
    404,
    Err(AfterRequestInspectionErrors::NotAllowedResponseCode { code: 404 })
)]
#[case::deny_takes_precedence_over_allow(
    Some(vec![200, 204]),
    Some(vec![204]),
    204,
    Err(AfterRequestInspectionErrors::NotAllowedResponseCode { code: 204 })
)]
fn test_check_is_allowed_response_code(
    #[case] allow_codes: Option<Vec<u16>>,
    #[case] deny_codes: Option<Vec<u16>>,
    #[case] response_code: u16,
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let mut proxy = empty_proxy();
    proxy.http_response_allow_status_codes = allow_codes;
    proxy.http_response_deny_status_codes = deny_codes;

    assert_eq!(
        check_is_allowed_response_code(&proxy, response_code),
        expected
    );
}
