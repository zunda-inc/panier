use crate::config_file::{HttpResponseValidateContentType, Proxy};
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum AfterRequestInspectionErrors {
    #[error("Response code {code} is not allowed")]
    NotAllowedResponseCode { code: u16 },
    #[error("Response content is not valid {expected_content_type}")]
    InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType,
    },
    #[error(
        "Response content nest depth {actual_nest_depth} exceeds maximum allowed depth {max_nest_depth}"
    )]
    MaxNestDepthExceeded {
        max_nest_depth: u32,
        actual_nest_depth: u32,
    },
}

pub fn check_is_allowed_response_code(
    proxy: &Proxy,
    response_code: u16,
) -> Result<(), AfterRequestInspectionErrors> {
    let allow_response_codes = &proxy.http_response_allow_status_codes;
    let deny_response_codes = &proxy.http_response_deny_status_codes;

    match deny_response_codes {
        Some(deny_response_codes) => {
            if deny_response_codes.contains(&response_code) {
                return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
                    code: response_code,
                });
            }
        }
        None => {}
    }

    match allow_response_codes {
        Some(allow_response_codes) => {
            if !allow_response_codes.contains(&response_code) {
                return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
                    code: response_code,
                });
            }
        }
        None => {}
    }

    Ok(())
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
    let actual_depth = match validate_config.content_type {
        HttpResponseValidateContentType::Json => parse_and_measure_json_depth(body)?,
        HttpResponseValidateContentType::Xml => parse_and_measure_xml_depth(body)?,
    };

    if let Some(max_nest_depth) = validate_config.max_nest_depth
        && actual_depth > max_nest_depth
    {
        return Err(AfterRequestInspectionErrors::MaxNestDepthExceeded {
            max_nest_depth,
            actual_nest_depth: actual_depth,
        });
    }

    Ok(())
}

fn parse_and_measure_json_depth(body: &[u8]) -> Result<u32, AfterRequestInspectionErrors> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| {
        AfterRequestInspectionErrors::InvalidResponseContent {
            expected_content_type: HttpResponseValidateContentType::Json,
        }
    })?;

    Ok(json_depth(&value))
}

fn json_depth(value: &serde_json::Value) -> u32 {
    match value {
        serde_json::Value::Array(arr) => 1 + arr.iter().map(json_depth).max().unwrap_or(0),
        serde_json::Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn parse_and_measure_xml_depth(body: &[u8]) -> Result<u32, AfterRequestInspectionErrors> {
    let invalid_xml = || AfterRequestInspectionErrors::InvalidResponseContent {
        expected_content_type: HttpResponseValidateContentType::Xml,
    };

    let xml_str = std::str::from_utf8(body).map_err(|_| invalid_xml())?;
    let doc = roxmltree::Document::parse(xml_str).map_err(|_| invalid_xml())?;

    Ok(xml_node_depth(doc.root_element()))
}

fn xml_node_depth(node: roxmltree::Node) -> u32 {
    1 + node
        .children()
        .filter(|n| n.is_element())
        .map(xml_node_depth)
        .max()
        .unwrap_or(0)
}
