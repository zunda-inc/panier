use crate::after_request_inspection::AfterRequestInspectionErrors;
use crate::before_request_inspection::BeforeRequestInspectionErrors;
use crate::during_request_inspection::DuringRequestInspectionErrors;
use crate::http_errors::{PanierHttpJsonError, create_panier_error_header};
use crate::resolved_host_policy::ResolvedHostPolicyError;
use anyhow::Chain;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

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
        create_panier_error_header(),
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
        AfterRequestInspectionErrors::UnfollowedRedirect { .. }
        | AfterRequestInspectionErrors::NotAllowedResponseCode { .. }
        | AfterRequestInspectionErrors::ResponseBodyTooLarge { .. }
        | AfterRequestInspectionErrors::ResponseBodyLimitExceeded { .. }
        | AfterRequestInspectionErrors::InvalidResponseContent { .. }
        | AfterRequestInspectionErrors::MaxNestDepthExceeded { .. }
        | AfterRequestInspectionErrors::MaxNodesExceeded { .. } => StatusCode::BAD_GATEWAY,
    };

    (
        status_code,
        create_panier_error_header(),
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

pub fn map_resolved_host_policy_error(err: &ResolvedHostPolicyError) -> Response {
    let status_code = match err {
        ResolvedHostPolicyError::FailedToLookupHost { .. } => StatusCode::BAD_GATEWAY,
    };

    (
        status_code,
        create_panier_error_header(),
        Json(PanierHttpJsonError::new(Some(
            "Failed to resolve host policy".to_string(),
        ))),
    )
        .into_response()
}

pub fn map_during_request_inspection_error(err: &DuringRequestInspectionErrors) -> Response {
    let status_code = match err {
        DuringRequestInspectionErrors::IPAddressNotAllowed { .. }
        | DuringRequestInspectionErrors::HostnameNotAllowed { .. } => StatusCode::FORBIDDEN,
        DuringRequestInspectionErrors::RequestBodyLimitExceeded { .. } => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        DuringRequestInspectionErrors::MaxRedirectsExceeded { .. } => StatusCode::BAD_GATEWAY,
    };
    let message = match err {
        DuringRequestInspectionErrors::IPAddressNotAllowed { .. } => {
            "IP address is not allowed".to_string()
        }
        _ => err.to_string(),
    };

    (
        status_code,
        create_panier_error_header(),
        Json(PanierHttpJsonError::new(Some(message))),
    )
        .into_response()
}

pub fn map_upstream_reqwest_error(err: &reqwest::Error) -> Response {
    for cause in Chain::new(err) {
        if let Some(before_err) = cause.downcast_ref::<BeforeRequestInspectionErrors>() {
            return map_before_request_inspection_error(before_err);
        }

        if let Some(during_err) = cause.downcast_ref::<DuringRequestInspectionErrors>() {
            return map_during_request_inspection_error(during_err);
        }
    }

    let (status_code, message) = if err.is_timeout() {
        (StatusCode::GATEWAY_TIMEOUT, "Upstream request timed out")
    } else {
        (StatusCode::BAD_GATEWAY, "Upstream request failed")
    };

    (
        status_code,
        create_panier_error_header(),
        Json(PanierHttpJsonError::new(Some(message.to_string()))),
    )
        .into_response()
}
