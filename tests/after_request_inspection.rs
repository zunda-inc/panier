use bytesize::ByteSize;
use panier::after_request_inspection::{
    AfterRequestInspectionErrors, check_is_allowed_estimated_response_body_size,
    check_is_allowed_response_code, check_is_not_unfollowed_redirect, inspect_after_request,
    validate_response_content,
};
use panier::config_file::{HttpResponseValidateContent, HttpResponseValidateContentType, Proxy};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderValue, LOCATION};
use rstest::rstest;

fn response_headers(has_location: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if has_location {
        headers.insert(LOCATION, HeaderValue::from_static("http://10.0.0.5/"));
    }
    headers
}

#[rstest]
#[case::multiple_choices(StatusCode::MULTIPLE_CHOICES, true, false)]
#[case::moved_permanently(StatusCode::MOVED_PERMANENTLY, true, false)]
#[case::found(StatusCode::FOUND, true, false)]
#[case::see_other(StatusCode::SEE_OTHER, true, false)]
#[case::temporary_redirect(StatusCode::TEMPORARY_REDIRECT, true, false)]
#[case::permanent_redirect(StatusCode::PERMANENT_REDIRECT, true, false)]
#[case::status_code_not_understood(StatusCode::from_u16(399).unwrap(), true, false)]
#[case::found_without_location(StatusCode::FOUND, false, true)]
#[case::not_modified(StatusCode::NOT_MODIFIED, false, true)]
#[case::created_with_location(StatusCode::CREATED, true, true)]
#[case::bad_request_with_location(StatusCode::BAD_REQUEST, true, true)]
fn test_check_is_not_unfollowed_redirect(
    #[case] status_code: StatusCode,
    #[case] has_location: bool,
    #[case] allowed: bool,
) {
    let expected = if allowed {
        Ok(())
    } else {
        Err(AfterRequestInspectionErrors::UnfollowedRedirect {
            code: status_code.as_u16(),
        })
    };
    assert_eq!(
        check_is_not_unfollowed_redirect(status_code, &response_headers(has_location)),
        expected
    );
}

#[rstest]
#[case::both_none(None, None, 500, true)]
#[case::deny_blocks(None, Some(vec![500, 502]), 500, false)]
#[case::deny_allows_unmatched(None, Some(vec![500, 502]), 200, true)]
#[case::allow_allows(Some(vec![200, 201]), None, 200, true)]
#[case::allow_blocks_unmatched(Some(vec![200, 201]), None, 404, false)]
#[case::deny_overrides_allow(Some(vec![200, 204]), Some(vec![204]), 204, false)]
fn test_check_is_allowed_response_code(
    #[case] allow_codes: Option<Vec<u16>>,
    #[case] deny_codes: Option<Vec<u16>>,
    #[case] code: u16,
    #[case] allowed: bool,
) {
    let proxy = Proxy {
        http_response_allow_status_codes: allow_codes,
        http_response_deny_status_codes: deny_codes,
        ..Proxy::new()
    };
    let expected = if allowed {
        Ok(())
    } else {
        Err(AfterRequestInspectionErrors::NotAllowedResponseCode { code })
    };
    assert_eq!(check_is_allowed_response_code(&proxy, code), expected);
}

#[test]
fn test_validate_response_content_none_skips_validation() {
    assert_eq!(
        validate_response_content(&Proxy::new(), "not json or xml"),
        Ok(())
    );
}

#[rstest]
#[case::valid_without_limit(None, r#"{"a": [1, {"b": true}]}"#, Ok(()))]
#[case::depth_zero_allows_scalar(Some(0), r#""scalar""#, Ok(()))]
#[case::depth_zero_rejects_array(Some(0), "[1]", Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 0 }))]
#[case::depth_zero_rejects_object(Some(0), r#"{"a": 1}"#, Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 0 }))]
#[case::nested_at_exact_limit(Some(2), r#"{"a": [1, 2]}"#, Ok(()))]
#[case::nested_exceeding_limit(Some(1), r#"{"a": [1, 2]}"#, Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 1 }))]
#[case::integer_beyond_i64(None, "18446744073709551615", Ok(()))]
#[case::integer_beyond_i128(None, "340282366920938463463374607431768211455", Ok(()))]
#[case::integer_beyond_u128(None, "340282366920938463463374607431768211456", Ok(()))]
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
fn test_validate_response_content_json(
    #[case] max_nest_depth: Option<u32>,
    #[case] body: &str,
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let proxy = Proxy {
        http_response_validate_content: Some(HttpResponseValidateContent::Json { max_nest_depth }),
        ..Proxy::new()
    };
    assert_eq!(validate_response_content(&proxy, body), expected);
}

#[test]
fn test_validate_response_content_json_default_and_large_depth_limits() {
    for (configured, limit) in [(None, 200usize), (Some(300), 300usize)] {
        let proxy = Proxy {
            http_response_validate_content: Some(HttpResponseValidateContent::Json {
                max_nest_depth: configured,
            }),
            ..Proxy::new()
        };
        let nested = |d: usize| format!("{}0{}", "[".repeat(d), "]".repeat(d));

        assert_eq!(validate_response_content(&proxy, nested(limit)), Ok(()));
        assert_eq!(
            validate_response_content(&proxy, nested(limit + 1)),
            Err(AfterRequestInspectionErrors::MaxNestDepthExceeded {
                max_nest_depth: limit,
            })
        );
    }
}

#[rstest]
#[case::valid_without_limit(None, b"<root><item id=\"1\">a &amp; b</item></root>".as_slice(), Ok(()))]
#[case::nodes_within_limit(Some(4), b"<root><a/><b/></root>".as_slice(), Ok(()))]
#[case::nodes_exceeding_limit(Some(3), b"<root><a/><b/></root>".as_slice(), Err(AfterRequestInspectionErrors::MaxNodesExceeded { max_nodes: 3 }))]
#[case::invalid_malformed_xml(
    None,
    b"<a></b>".as_slice(),
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
#[case::invalid_non_utf8_bytes(
    None,
    b"\xff\xfe".as_slice(),
    Err(AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
fn test_validate_response_content_xml(
    #[case] max_nodes: Option<u32>,
    #[case] body: &[u8],
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let proxy = Proxy {
        http_response_validate_content: Some(HttpResponseValidateContent::Xml { max_nodes }),
        ..Proxy::new()
    };
    assert_eq!(validate_response_content(&proxy, body), expected);
}

#[rstest]
#[case::unconfigured(None, 1_000_000, true)]
#[case::at_exact_limit(Some(256), 256, true)]
#[case::exceeding_limit(Some(256), 257, false)]
fn test_check_is_allowed_estimated_response_body_size(
    #[case] limit: Option<u64>,
    #[case] estimated_size: u64,
    #[case] allowed: bool,
) {
    let proxy = Proxy {
        http_response_size_limit: limit.map(ByteSize::b),
        ..Proxy::new()
    };
    let expected = if allowed {
        Ok(())
    } else {
        Err(AfterRequestInspectionErrors::ResponseBodyTooLarge {
            max_size_bytes: limit.unwrap(),
            estimated_size_bytes: estimated_size,
        })
    };
    assert_eq!(
        check_is_allowed_estimated_response_body_size(&proxy, estimated_size),
        expected
    );
}

#[test]
fn test_inspect_after_request_collects_redirect_status_and_size_results() {
    let proxy = Proxy {
        http_response_allow_status_codes: Some(vec![200]),
        http_response_size_limit: Some(ByteSize::b(50)),
        ..Proxy::new()
    };
    assert_eq!(
        inspect_after_request(&proxy, StatusCode::OK, &response_headers(false), 50),
        vec![Ok(()), Ok(()), Ok(())]
    );
    assert!(
        inspect_after_request(
            &proxy,
            StatusCode::TEMPORARY_REDIRECT,
            &response_headers(true),
            60
        )
        .iter()
        .all(Result::is_err)
    );
}
