use crate::config_file::{HttpResponseValidateContent, HttpResponseValidateContentType, Proxy};
use crate::json_depth_visitor::JsonDepthVisitor;
use axum::http::{HeaderMap, header};
use jiter::JsonErrorType;
use jiter::serde::JiterDeserializer;
use roxmltree::ParsingOptions;
use serde::de::DeserializeSeed;
use std::borrow::Cow;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum AfterRequestInspectionErrors {
    #[error("Response code {code} is not allowed")]
    NotAllowedResponseCode { code: u16 },
    #[error("Response body size {estimated_size_bytes} exceeds limit {max_size_bytes}")]
    ResponseBodyTooLarge {
        max_size_bytes: u64,
        estimated_size_bytes: u64,
    },
    #[error("Response body size exceeds limit {max_size_bytes}")]
    ResponseBodyLimitExceeded { max_size_bytes: u64 },
    #[error("Response Content-Type is not valid for {expected_content_type}")]
    InvalidResponseContentType {
        expected_content_type: HttpResponseValidateContentType,
    },
    #[error("Response content is not valid {expected_content_type}")]
    InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType,
    },
    #[error("Response content nest depth exceeds maximum allowed depth {max_nest_depth}")]
    MaxNestDepthExceeded { max_nest_depth: usize },
    #[error("Response content node count exceeds maximum allowed nodes {max_nodes}")]
    MaxNodesExceeded { max_nodes: u32 },
}

pub fn check_is_allowed_response_code(
    proxy: &Proxy,
    response_code: u16,
) -> Result<(), AfterRequestInspectionErrors> {
    let allow_response_codes = &proxy.http_response_allow_status_codes;
    let deny_response_codes = &proxy.http_response_deny_status_codes;

    if let Some(deny_response_codes) = deny_response_codes {
        if deny_response_codes.contains(&response_code) {
            return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
                code: response_code,
            });
        }
    }

    if let Some(allow_response_codes) = allow_response_codes {
        if !allow_response_codes.contains(&response_code) {
            return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
                code: response_code,
            });
        }
    }

    Ok(())
}

pub fn check_is_allowed_estimated_response_body_size(
    proxy: &Proxy,
    estimated_body_size_bytes: u64,
) -> Result<(), AfterRequestInspectionErrors> {
    if let Some(limit) = proxy.http_response_size_limit {
        let max_size_bytes = limit.as_u64();
        if estimated_body_size_bytes > max_size_bytes {
            return Err(AfterRequestInspectionErrors::ResponseBodyTooLarge {
                max_size_bytes,
                estimated_size_bytes: estimated_body_size_bytes,
            });
        }
    }

    Ok(())
}

pub fn inspect_after_request(
    proxy: &Proxy,
    response_code: u16,
    estimated_body_size_bytes: u64,
) -> Vec<Result<(), AfterRequestInspectionErrors>> {
    vec![
        check_is_allowed_response_code(proxy, response_code),
        check_is_allowed_estimated_response_body_size(proxy, estimated_body_size_bytes),
    ]
}

pub fn validate_response_content_type(
    proxy: &Proxy,
    headers: &HeaderMap,
) -> Result<(), AfterRequestInspectionErrors> {
    let validate_config = match &proxy.http_response_validate_content {
        Some(config) => config,
        None => return Ok(()),
    };

    let expected_content_type = match validate_config {
        HttpResponseValidateContent::Json { .. } => HttpResponseValidateContentType::Json,
        HttpResponseValidateContent::Xml { .. } => HttpResponseValidateContentType::Xml,
    };
    let invalid_ct = || AfterRequestInspectionErrors::InvalidResponseContentType {
        expected_content_type: expected_content_type.clone(),
    };

    let mut ct_values = headers.get_all(header::CONTENT_TYPE).iter();
    let raw_ct = ct_values
        .next()
        .filter(|_| ct_values.next().is_none())
        .and_then(|v| v.to_str().ok())
        .ok_or_else(invalid_ct)?;
    let parsed: mime::Mime = raw_ct.parse().map_err(|_| invalid_ct())?;

    let is_valid = match validate_config {
        HttpResponseValidateContent::Json { .. } => {
            ((parsed.type_() == mime::APPLICATION || parsed.type_() == mime::TEXT)
                && parsed.subtype() == mime::JSON)
                || parsed.suffix() == Some(mime::JSON)
        }
        HttpResponseValidateContent::Xml { .. } => {
            ((parsed.type_() == mime::APPLICATION || parsed.type_() == mime::TEXT)
                && parsed.subtype() == mime::XML)
                || parsed.suffix() == Some(mime::XML)
        }
    };

    if is_valid { Ok(()) } else { Err(invalid_ct()) }
}

pub fn validate_response_content(
    proxy: &Proxy,
    response_body: impl AsRef<[u8]>,
) -> Result<(), AfterRequestInspectionErrors> {
    let validate_config = match &proxy.http_response_validate_content {
        Some(config) => config,
        None => return Ok(()),
    };

    let body = response_body.as_ref();
    match validate_config {
        HttpResponseValidateContent::Json { max_nest_depth } => {
            validate_json(body, *max_nest_depth)
        }
        HttpResponseValidateContent::Xml { max_nodes } => validate_xml(body, *max_nodes),
    }
}

const DEFAULT_RECURSION_LIMIT: usize = 200;

fn validate_json(
    body: &[u8],
    max_nest_depth: Option<u32>,
) -> Result<(), AfterRequestInspectionErrors> {
    let max_nest_depth = match max_nest_depth {
        Some(max_nest_depth) => usize::try_from(max_nest_depth).unwrap(),
        None => DEFAULT_RECURSION_LIMIT,
    };
    let mut de = JiterDeserializer::new(body).with_recursion_limit(max_nest_depth);

    let map_err = |err: jiter::serde::Error| match err {
        jiter::serde::Error::Syntax(json_err)
            if json_err.error_type == JsonErrorType::RecursionLimitExceeded =>
        {
            AfterRequestInspectionErrors::MaxNestDepthExceeded { max_nest_depth }
        }
        _ => AfterRequestInspectionErrors::InvalidResponseContent {
            expected_content_type: HttpResponseValidateContentType::Json,
        },
    };

    JsonDepthVisitor
        .deserialize(serde_stacker::Deserializer::new(&mut de))
        .map_err(map_err)?;
    de.finish().map_err(map_err)?;

    Ok(())
}

const DEFAULT_MAX_NODES: u32 = u32::MAX;

fn validate_xml(body: &[u8], max_nodes: Option<u32>) -> Result<(), AfterRequestInspectionErrors> {
    let invalid_xml = || AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    };

    let xml_str = decode_xml_bytes(body).ok_or_else(invalid_xml)?;
    // `roxmltree` counts its implicit `Document` root container in `nodes_limit`, so offset by 1.
    let nodes_limit = max_nodes.map_or(DEFAULT_MAX_NODES, |n| n.saturating_add(1));
    let options = ParsingOptions {
        allow_dtd: true,
        nodes_limit,
        ..ParsingOptions::default()
    };

    roxmltree::Document::parse_with_options(&xml_str, options).map_err(|err| match err {
        roxmltree::Error::NodesLimitReached => AfterRequestInspectionErrors::MaxNodesExceeded {
            max_nodes: max_nodes.unwrap_or(DEFAULT_MAX_NODES),
        },
        _ => invalid_xml(),
    })?;

    Ok(())
}

fn decode_xml_bytes(body: &[u8]) -> Option<Cow<'_, str>> {
    if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(body) {
        return encoding.decode_without_bom_handling_and_without_replacement(&body[bom_len..]);
    }

    if matches!(body, [0x00, b'<' | b' ' | b'\t' | b'\r' | b'\n', ..]) {
        return encoding_rs::UTF_16BE.decode_without_bom_handling_and_without_replacement(body);
    }
    if matches!(body, [b'<' | b' ' | b'\t' | b'\r' | b'\n', 0x00, ..]) {
        return encoding_rs::UTF_16LE.decode_without_bom_handling_and_without_replacement(body);
    }

    if let Some(encoding_res) = extract_xml_decl_encoding(body) {
        let encoding = encoding_res.ok()?;
        if !encoding.is_ascii_compatible() {
            return None;
        }
        return encoding.decode_without_bom_handling_and_without_replacement(body);
    }

    std::str::from_utf8(body).ok().map(Cow::Borrowed)
}

fn extract_xml_decl_encoding(body: &[u8]) -> Option<Result<&'static encoding_rs::Encoding, ()>> {
    let trimmed = body.trim_ascii_start();
    let rest = trimmed.strip_prefix(b"<?xml")?;
    if !rest
        .first()
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return None;
    }
    let end = rest.windows(2).position(|w| w == b"?>")?;
    let decl = std::str::from_utf8(&rest[..end]).ok()?;

    let mut tail = decl;
    while let Some(idx) = tail.find("encoding") {
        let before_ok = idx == 0
            || tail.as_bytes()[idx - 1].is_ascii_whitespace()
            || matches!(tail.as_bytes()[idx - 1], b'"' | b'\'');
        tail = &tail[idx + "encoding".len()..];
        if !before_ok {
            continue;
        }
        let after_eq = tail
            .trim_ascii_start()
            .strip_prefix('=')?
            .trim_ascii_start();
        let quote = after_eq.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            return Some(Err(()));
        }
        let value_rest = &after_eq[1..];
        let close = value_rest.find(quote as char)?;
        let label = &value_rest[..close];
        return Some(encoding_rs::Encoding::for_label(label.as_bytes()).ok_or(()));
    }

    None
}
