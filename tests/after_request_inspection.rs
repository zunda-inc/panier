use panier::after_request_inspection::{
    AfterRequestInspectionErrors, check_is_allowed_response_code, validate_response_content,
};
use panier::config_file::{HttpResponseValidateContent, HttpResponseValidateContentType, Proxy};
use rstest::rstest;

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
    let mut proxy = Proxy::new();
    proxy.http_response_allow_status_codes = allow_codes;
    proxy.http_response_deny_status_codes = deny_codes;

    assert_eq!(
        check_is_allowed_response_code(&proxy, response_code),
        expected
    );
}

#[test]
fn test_validate_response_content_none_skips_validation() {
    let proxy = Proxy::new();
    assert_eq!(validate_response_content(&proxy, "not json or xml"), Ok(()));
}

#[rstest]
#[case::valid_without_depth_limit(None, r#"{"a": [1, {"b": true}]}"#, Ok(()))]
#[case::flat_object_allowed_at_depth_one(Some(1), r#"{"a": 1}"#, Ok(()))]
#[case::nested_exceeds_depth_one(
    Some(1),
    r#"{"a": [1, 2]}"#,
    Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 1 })
)]
#[case::nested_at_exact_limit(Some(2), r#"{"a": [1, 2]}"#, Ok(()))]
#[case::nested_exceeding_limit(
    Some(2),
    r#"{"a": [{"b": 1}]}"#,
    Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 2 })
)]
#[case::invalid_empty(
    None,
    "",
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
#[case::invalid_malformed_json(
    None,
    r#"{"a": invalid}"#,
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
#[case::invalid_trailing_tokens(
    None,
    r#"{"a": 1} extra"#,
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
#[case::invalid_xml_input(
    None,
    "<root/>",
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
fn test_validate_response_content_json(
    #[case] max_nest_depth: Option<u32>,
    #[case] body: &str,
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let mut proxy = Proxy::new();
    proxy.http_response_validate_content = Some(HttpResponseValidateContent {
        content_type: HttpResponseValidateContentType::Json,
        max_nest_depth,
        max_nodes: None,
    });

    assert_eq!(validate_response_content(&proxy, body), expected);
}

#[test]
fn test_validate_response_content_json_default_depth_limit() {
    let mut proxy = Proxy::new();
    proxy.http_response_validate_content = Some(HttpResponseValidateContent {
        content_type: HttpResponseValidateContentType::Json,
        max_nest_depth: None,
        max_nodes: None,
    });

    let deeply_nested = format!("{}0{}", "[".repeat(201), "]".repeat(201));
    assert_eq!(
        validate_response_content(&proxy, deeply_nested),
        Err(AfterRequestInspectionErrors::MaxNestDepthExceeded {
            max_nest_depth: 200,
        })
    );
}

#[rstest]
#[case::valid_without_nodes_limit(
    None,
    r#"<?xml version="1.0" encoding="UTF-8"?><root><item id="1">a &amp; b</item><empty/></root>"#,
    Ok(())
)]
#[case::nodes_within_limit(Some(4), "<root><a/><b/></root>", Ok(()))]
#[case::nodes_exceeding_limit(
    Some(3),
    "<root><a/><b/></root>",
    Err(AfterRequestInspectionErrors::MaxNodesExceeded { max_nodes: 3 })
)]
#[case::invalid_empty(
    None,
    "",
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
#[case::invalid_plain_text_or_json(
    None,
    r#"{"a": 1}"#,
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
#[case::invalid_mismatched_tags(
    None,
    "<a></b>",
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
#[case::invalid_unclosed_tag(
    None,
    "<root><child>",
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
#[case::invalid_multiple_roots(
    None,
    "<a/><b/>",
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
fn test_validate_response_content_xml(
    #[case] max_nodes: Option<u32>,
    #[case] body: &str,
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let mut proxy = Proxy::new();
    proxy.http_response_validate_content = Some(HttpResponseValidateContent {
        content_type: HttpResponseValidateContentType::Xml,
        max_nest_depth: None,
        max_nodes,
    });

    assert_eq!(validate_response_content(&proxy, body), expected);
}
