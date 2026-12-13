use axum::http::{HeaderMap, HeaderValue, header};
use bytesize::ByteSize;
use panier::after_request_inspection::{
    AfterRequestInspectionErrors, check_is_allowed_estimated_response_body_size,
    check_is_allowed_response_code, inspect_after_request, validate_response_content,
    validate_response_content_type,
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
    let proxy = Proxy {
        http_response_allow_status_codes: allow_codes,
        http_response_deny_status_codes: deny_codes,
        ..Proxy::new()
    };
    assert_eq!(
        check_is_allowed_response_code(&proxy, response_code),
        expected
    );
}

#[test]
fn test_validate_response_content_none_skips_validation() {
    assert_eq!(
        validate_response_content(&Proxy::new(), "not json or xml"),
        Ok(())
    );
}

#[rstest]
#[case::valid_without_depth_limit(None, r#"{"a": [1, {"b": true}]}"#, Ok(()))]
#[case::depth_zero_allows_scalar_string(Some(0), r#""scalar""#, Ok(()))]
#[case::depth_zero_allows_scalar_number(Some(0), "42", Ok(()))]
#[case::depth_zero_allows_integer_exceeding_u128(
    Some(0),
    "340282366920938463463374607431768211456",
    Ok(())
)]
#[case::object_with_large_positive_and_negative_integers(
    None,
    r#"{"pos": 12345678901234567890123456789012345678901234567890, "neg": -999999999999999999999999999999999999999999999}"#,
    Ok(())
)]
#[case::depth_zero_rejects_array(
    Some(0),
    "[1]",
    Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 0 })
)]
#[case::depth_zero_rejects_object(
    Some(0),
    r#"{"a": 1}"#,
    Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 0 })
)]
#[case::nested_at_exact_limit(Some(2), r#"{"a": [1, 2]}"#, Ok(()))]
#[case::nested_exceeding_limit(
    Some(1),
    r#"{"a": [1, 2]}"#,
    Err(AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth: 1 })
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
    let default_proxy = Proxy {
        http_response_validate_content: Some(HttpResponseValidateContent::Json {
            max_nest_depth: None,
        }),
        ..Proxy::new()
    };
    let depth_200 = format!("{}0{}", "[".repeat(200), "]".repeat(200));
    let depth_201 = format!("{}0{}", "[".repeat(201), "]".repeat(201));
    assert_eq!(validate_response_content(&default_proxy, depth_200), Ok(()));
    assert_eq!(
        validate_response_content(&default_proxy, depth_201),
        Err(AfterRequestInspectionErrors::MaxNestDepthExceeded {
            max_nest_depth: 200,
        })
    );

    let deep_proxy = Proxy {
        http_response_validate_content: Some(HttpResponseValidateContent::Json {
            max_nest_depth: Some(300),
        }),
        ..Proxy::new()
    };
    let depth_300 = format!("{}0{}", "[".repeat(300), "]".repeat(300));
    let depth_301 = format!("{}0{}", "[".repeat(301), "]".repeat(301));
    assert_eq!(validate_response_content(&deep_proxy, depth_300), Ok(()));
    assert_eq!(
        validate_response_content(&deep_proxy, depth_301),
        Err(AfterRequestInspectionErrors::MaxNestDepthExceeded {
            max_nest_depth: 300,
        })
    );

    let huge_int = format!("{{\"huge\": 1{}}}", "0".repeat(400));
    assert_eq!(validate_response_content(&default_proxy, huge_int), Ok(()));
}

#[rstest]
#[case::valid_without_nodes_limit(None, b"<root><item id=\"1\">a &amp; b</item></root>".as_slice(), Ok(()))]
#[case::single_node_at_limit_one(Some(1), b"<a/>".as_slice(), Ok(()))]
#[case::single_node_exceeds_zero(
    Some(0),
    b"<a/>".as_slice(),
    Err(AfterRequestInspectionErrors::MaxNodesExceeded { max_nodes: 0 })
)]
#[case::nodes_within_limit(Some(3), b"<root><a/><b/></root>".as_slice(), Ok(()))]
#[case::nodes_exceeding_limit(
    Some(2),
    b"<root><a/><b/></root>".as_slice(),
    Err(AfterRequestInspectionErrors::MaxNodesExceeded { max_nodes: 2 })
)]
#[case::dtd_doctype_allowed(
    None,
    b"<?xml version=\"1.0\"?><!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\"><svg/>".as_slice(),
    Ok(())
)]
#[case::dtd_internal_entity_allowed(
    None,
    b"<!DOCTYPE doc [ <!ENTITY msg \"hello\"> ]><doc>&msg;</doc>".as_slice(),
    Ok(())
)]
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

#[test]
fn test_validate_response_content_xml_utf16_bom_and_declared_encodings() {
    let proxy = Proxy {
        http_response_validate_content: Some(HttpResponseValidateContent::Xml {
            max_nodes: Some(2),
        }),
        ..Proxy::new()
    };
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><root><child/></root>";

    let mut utf16le_bom = vec![0xFF, 0xFE];
    let mut utf16le_nobom = Vec::new();
    let mut utf16be_bom = vec![0xFE, 0xFF];
    let mut utf16be_nobom = Vec::new();
    for unit in xml.encode_utf16() {
        utf16le_bom.extend_from_slice(&unit.to_le_bytes());
        utf16le_nobom.extend_from_slice(&unit.to_le_bytes());
        utf16be_bom.extend_from_slice(&unit.to_be_bytes());
        utf16be_nobom.extend_from_slice(&unit.to_be_bytes());
    }

    for payload in [&utf16le_bom, &utf16le_nobom, &utf16be_bom, &utf16be_nobom] {
        assert_eq!(validate_response_content(&proxy, payload), Ok(()));
    }

    // ISO-8859-1 declared encoding with non-UTF-8 byte 0xE9 ('é')
    let latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root>caf\xe9</root>";
    assert_eq!(validate_response_content(&proxy, latin1.as_slice()), Ok(()));
}

#[rstest]
#[case::json_standard(
    HttpResponseValidateContent::Json { max_nest_depth: None },
    vec!["application/json; charset=utf-8"],
    Ok(())
)]
#[case::json_problem_suffix(
    HttpResponseValidateContent::Json { max_nest_depth: None },
    vec!["application/problem+json"],
    Ok(())
)]
#[case::json_rejects_text_html(
    HttpResponseValidateContent::Json { max_nest_depth: None },
    vec!["text/html"],
    Err(AfterRequestInspectionErrors::InvalidResponseContentType {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
#[case::json_rejects_missing_content_type(
    HttpResponseValidateContent::Json { max_nest_depth: None },
    vec![],
    Err(AfterRequestInspectionErrors::InvalidResponseContentType {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
#[case::json_rejects_duplicate_content_types(
    HttpResponseValidateContent::Json { max_nest_depth: None },
    vec!["application/json", "text/html"],
    Err(AfterRequestInspectionErrors::InvalidResponseContentType {
        expected_content_type: HttpResponseValidateContentType::Json,
    })
)]
#[case::xml_standard_and_rss_suffix(
    HttpResponseValidateContent::Xml { max_nodes: None },
    vec!["application/rss+xml; charset=utf-8"],
    Ok(())
)]
#[case::xml_text_xml(
    HttpResponseValidateContent::Xml { max_nodes: None },
    vec!["text/xml"],
    Ok(())
)]
#[case::xml_rejects_text_html(
    HttpResponseValidateContent::Xml { max_nodes: None },
    vec!["text/html"],
    Err(AfterRequestInspectionErrors::InvalidResponseContentType {
        expected_content_type: HttpResponseValidateContentType::Xml,
    })
)]
fn test_validate_response_content_type(
    #[case] config: HttpResponseValidateContent,
    #[case] content_types: Vec<&str>,
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let proxy = Proxy {
        http_response_validate_content: Some(config),
        ..Proxy::new()
    };
    let mut headers = HeaderMap::new();
    for ct in content_types {
        headers.append(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
    }
    assert_eq!(validate_response_content_type(&proxy, &headers), expected);
}

#[rstest]
#[case::unconfigured_allows_any_size(None, 1_000_000, Ok(()))]
#[case::at_exact_limit_passes(Some(256), 256, Ok(()))]
#[case::exceeding_limit_rejected(
    Some(256),
    257,
    Err(AfterRequestInspectionErrors::ResponseBodyTooLarge {
        max_size_bytes: 256,
        estimated_size_bytes: 257,
    })
)]
fn test_check_is_allowed_estimated_response_body_size(
    #[case] limit: Option<u64>,
    #[case] estimated_size: u64,
    #[case] expected: Result<(), AfterRequestInspectionErrors>,
) {
    let proxy = Proxy {
        http_response_size_limit: limit.map(ByteSize::b),
        ..Proxy::new()
    };

    assert_eq!(
        check_is_allowed_estimated_response_body_size(&proxy, estimated_size),
        expected
    );
}

#[test]
fn test_inspect_after_request_collects_status_and_size_results() {
    let proxy = Proxy {
        http_response_allow_status_codes: Some(vec![200]),
        http_response_size_limit: Some(ByteSize::b(50)),
        ..Proxy::new()
    };

    assert_eq!(inspect_after_request(&proxy, 200, 50), vec![Ok(()), Ok(())]);
    assert_eq!(
        inspect_after_request(&proxy, 500, 60),
        vec![
            Err(AfterRequestInspectionErrors::NotAllowedResponseCode { code: 500 }),
            Err(AfterRequestInspectionErrors::ResponseBodyTooLarge {
                max_size_bytes: 50,
                estimated_size_bytes: 60,
            }),
        ]
    );
}
