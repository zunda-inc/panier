use crate::after_request_inspection::AfterRequestInspectionErrors;
use crate::before_request_inspection::BeforeRequestInspectionErrors;
use crate::config_file::Proxy;
use crate::during_request_inspection::DuringRequestInspectionErrors;
use crate::http_errors::PanierHttpJsonError;
use anyhow::Chain;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use http_body_util::LengthLimitError;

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

    (
        status_code,
        Json(PanierHttpJsonError::new(Some(err.to_string()))),
    )
        .into_response()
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

pub fn map_after_request_inspection_error(err: &AfterRequestInspectionErrors) -> Response {
    let status_code = match err {
        AfterRequestInspectionErrors::NotAllowedResponseCode { .. }
        | AfterRequestInspectionErrors::ResponseBodyTooLarge { .. }
        | AfterRequestInspectionErrors::ResponseBodyLimitExceeded { .. }
        | AfterRequestInspectionErrors::InvalidResponseContent { .. }
        | AfterRequestInspectionErrors::MaxNestDepthExceeded { .. }
        | AfterRequestInspectionErrors::MaxNodesExceeded { .. } => StatusCode::BAD_GATEWAY,
    };

    (
        status_code,
        Json(PanierHttpJsonError::new(Some(err.to_string()))),
    )
        .into_response()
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

pub fn map_upstream_reqwest_error(proxy: &Proxy, err: &reqwest::Error) -> Response {
    for cause in Chain::new(err) {
        if cause.is::<LengthLimitError>() {
            let max_size_bytes = proxy
                .http_request_size_limit
                .map(|s| s.as_u64())
                .unwrap_or(0);
            let limit_err =
                DuringRequestInspectionErrors::RequestBodyLimitExceeded { max_size_bytes };
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(PanierHttpJsonError::new(Some(limit_err.to_string()))),
            )
                .into_response();
        }

        if let Some(before_err) = cause.downcast_ref::<BeforeRequestInspectionErrors>() {
            return map_before_request_inspection_error(before_err);
        }

        if let Some(during_err) = cause.downcast_ref::<DuringRequestInspectionErrors>() {
            let status_code = match during_err {
                DuringRequestInspectionErrors::IPAddressNotAllowed { .. } => StatusCode::FORBIDDEN,
                DuringRequestInspectionErrors::RequestBodyLimitExceeded { .. } => {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
                DuringRequestInspectionErrors::FailedToLookupHost { .. }
                | DuringRequestInspectionErrors::MaxRedirectsExceeded { .. } => {
                    StatusCode::BAD_GATEWAY
                }
            };
            return (
                status_code,
                Json(PanierHttpJsonError::new(Some(during_err.to_string()))),
            )
                .into_response();
        }
    }

    let status_code = if err.is_timeout() {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    };

    (
        status_code,
        Json(PanierHttpJsonError::new(Some(err.to_string()))),
    )
        .into_response()
}
