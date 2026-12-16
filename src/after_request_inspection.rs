use crate::config_file::{HttpResponseValidateContent, HttpResponseValidateContentType, Proxy};
use crate::json_depth_visitor::JsonDepthVisitor;
use jiter::JsonErrorType;
use jiter::serde::JiterDeserializer;
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, LOCATION};
use roxmltree::ParsingOptions;
use serde::de::DeserializeSeed;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum AfterRequestInspectionErrors {
    #[error("Redirect response {code} cannot be followed")]
    UnfollowedRedirect { code: u16 },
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

/// RFC 9110 §15.4 lets a user agent redirect automatically to `Location` on any `3xx` response,
/// even when it does not understand the specific status code. A `3xx` that `reqwest` hands back
/// with `Location` still set is one it did not follow, and relaying it would let the caller follow
/// `Location` outside panier.
pub fn check_is_not_unfollowed_redirect(
    status_code: StatusCode,
    headers: &HeaderMap,
) -> Result<(), AfterRequestInspectionErrors> {
    if status_code.is_redirection() && headers.contains_key(LOCATION) {
        return Err(AfterRequestInspectionErrors::UnfollowedRedirect {
            code: status_code.as_u16(),
        });
    }

    Ok(())
}

pub fn check_is_allowed_response_code(
    proxy: &Proxy,
    response_code: u16,
) -> Result<(), AfterRequestInspectionErrors> {
    let allow_response_codes = &proxy.http_response_allow_status_codes;
    let deny_response_codes = &proxy.http_response_deny_status_codes;

    if let Some(deny_response_codes) = deny_response_codes
        && deny_response_codes.contains(&response_code)
    {
        return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
            code: response_code,
        });
    }

    if let Some(allow_response_codes) = allow_response_codes
        && !allow_response_codes.contains(&response_code)
    {
        return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
            code: response_code,
        });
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
    status_code: StatusCode,
    headers: &HeaderMap,
    estimated_body_size_bytes: u64,
) -> Vec<Result<(), AfterRequestInspectionErrors>> {
    vec![
        check_is_not_unfollowed_redirect(status_code, headers),
        check_is_allowed_response_code(proxy, status_code.as_u16()),
        check_is_allowed_estimated_response_body_size(proxy, estimated_body_size_bytes),
    ]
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

    let xml_str = std::str::from_utf8(body).map_err(|_| invalid_xml())?;
    let max_nodes = max_nodes.unwrap_or(DEFAULT_MAX_NODES);
    let options = ParsingOptions {
        nodes_limit: max_nodes,
        ..ParsingOptions::default()
    };

    roxmltree::Document::parse_with_options(xml_str, options).map_err(|err| match err {
        roxmltree::Error::NodesLimitReached => {
            AfterRequestInspectionErrors::MaxNodesExceeded { max_nodes }
        }
        _ => invalid_xml(),
    })?;

    Ok(())
}
