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
    let Some(validate_config) = &proxy.http_response_validate_content else {
        return Ok(());
    };
    let (expected_content_type, subtype) = match validate_config {
        HttpResponseValidateContent::Json { .. } => {
            (HttpResponseValidateContentType::Json, mime::JSON)
        }
        HttpResponseValidateContent::Xml { .. } => {
            (HttpResponseValidateContentType::Xml, mime::XML)
        }
    };

    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let is_valid = values
        .next()
        .filter(|_| values.next().is_none())
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<mime::Mime>().ok())
        .is_some_and(|m| {
            (matches!(m.type_(), mime::APPLICATION | mime::TEXT) && m.subtype() == subtype)
                || m.suffix() == Some(subtype)
        });

    is_valid
        .then_some(())
        .ok_or(AfterRequestInspectionErrors::InvalidResponseContent {
            expected_content_type,
        })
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

    // Trade-off: Only UTF-8 and BOM-prefixed UTF-16 (mandated by XML 1.0 §4.3.3) are decoded;
    // legacy 8-bit encodings and DTDs (`allow_dtd: false`, blocking XXE / Billion Laughs) are rejected.
    let xml_str = match encoding_rs::Encoding::for_bom(body) {
        Some((enc, bom_len)) => {
            enc.decode_without_bom_handling_and_without_replacement(&body[bom_len..])
        }
        None => std::str::from_utf8(body).ok().map(Cow::Borrowed),
    }
    .ok_or_else(invalid_xml)?;

    // `roxmltree` counts its implicit `Document` container in `nodes_limit`, so offset by 1.
    let options = ParsingOptions {
        nodes_limit: max_nodes.map_or(DEFAULT_MAX_NODES, |n| n.saturating_add(1)),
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
