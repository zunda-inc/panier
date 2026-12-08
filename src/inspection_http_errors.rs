use crate::after_request_inspection::AfterRequestInspectionErrors;
use crate::before_request_inspection::BeforeRequestInspectionErrors;
use crate::config_file::Proxy;
use crate::during_request_inspection::DuringRequestInspectionErrors;
use crate::http_errors::PanierHttpJsonError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use http_body_util::LengthLimitError;
use std::error::Error as StdError;

pub fn json_error_response(status_code: StatusCode, message: impl Into<String>) -> Response {
    (
        status_code,
        Json(PanierHttpJsonError::new(Some(message.into()))),
    )
        .into_response()
}

pub fn map_before_request_inspection_error(err: &BeforeRequestInspectionErrors) -> Response {
    let status_code = match err {
        BeforeRequestInspectionErrors::ProtocolNotAllowed { .. }
        | BeforeRequestInspectionErrors::PortNotAllowed { .. }
        | BeforeRequestInspectionErrors::HostNotAllowed { .. }
        | BeforeRequestInspectionErrors::HttpMethodNotAllowed { .. } => StatusCode::FORBIDDEN,
        BeforeRequestInspectionErrors::ProtocolNotSupported { .. }
        | BeforeRequestInspectionErrors::HostUnknown { .. } => StatusCode::BAD_REQUEST,
        BeforeRequestInspectionErrors::RequestBodyTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
    };

    json_error_response(status_code, err.to_string())
}

pub fn map_before_request_inspection_results_when_error(
    results: &[Result<(), BeforeRequestInspectionErrors>],
) -> Result<(), Response> {
    for result in results {
        if let Err(err) = result {
            return Err(map_before_request_inspection_error(err));
        }
    }

    Ok(())
}

pub fn map_during_request_inspection_error(err: &DuringRequestInspectionErrors) -> Response {
    let status_code = match err {
        DuringRequestInspectionErrors::IPAddressNotAllowed { .. } => StatusCode::FORBIDDEN,
        DuringRequestInspectionErrors::RequestBodyLimitExceeded { .. } => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        DuringRequestInspectionErrors::FailedToLookupHost { .. }
        | DuringRequestInspectionErrors::MaxRedirectsExceeded { .. } => StatusCode::BAD_GATEWAY,
    };

    json_error_response(status_code, err.to_string())
}

pub fn map_after_request_inspection_error(err: &AfterRequestInspectionErrors) -> Response {
    let status_code = match err {
        AfterRequestInspectionErrors::NotAllowedResponseCode { .. }
        | AfterRequestInspectionErrors::ResponseBodyTooLarge { .. }
        | AfterRequestInspectionErrors::ResponseBodyLimitExceeded { .. }
        | AfterRequestInspectionErrors::InvalidResponseContent { .. }
        | AfterRequestInspectionErrors::MaxNestDepthExceeded { .. }
        | AfterRequestInspectionErrors::MaxNodesExceeded { .. } => StatusCode::BAD_GATEWAY,
    };

    json_error_response(status_code, err.to_string())
}

pub fn map_after_request_inspection_results_when_error(
    results: &[Result<(), AfterRequestInspectionErrors>],
) -> Result<(), Response> {
    for result in results {
        if let Err(err) = result {
            return Err(map_after_request_inspection_error(err));
        }
    }

    Ok(())
}

pub fn find_error_in_chain<'a, E>(err: &'a (dyn StdError + 'static)) -> Option<&'a E>
where
    E: StdError + 'static,
{
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(found) = e.downcast_ref::<E>() {
            return Some(found);
        }
        current = e.source();
    }
    None
}

pub fn is_length_limit_error(err: &(dyn StdError + 'static)) -> bool {
    find_error_in_chain::<LengthLimitError>(err).is_some()
}

pub fn map_upstream_reqwest_error(proxy: &Proxy, err: &reqwest::Error) -> Response {
    if is_length_limit_error(err) {
        let max_size_bytes = proxy
            .http_request_size_limit
            .map(|s| s.as_u64())
            .unwrap_or(0);
        return map_during_request_inspection_error(
            &DuringRequestInspectionErrors::RequestBodyLimitExceeded { max_size_bytes },
        );
    }

    if let Some(before_err) = find_error_in_chain::<BeforeRequestInspectionErrors>(err) {
        return map_before_request_inspection_error(before_err);
    }

    if let Some(during_err) = find_error_in_chain::<DuringRequestInspectionErrors>(err) {
        return map_during_request_inspection_error(during_err);
    }

    let status_code = if err.is_timeout() {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    };

    json_error_response(status_code, err.to_string())
}
