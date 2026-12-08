use crate::before_request_inspection::BeforeRequestInspectionErrors;
use crate::http_errors::PanierHttpJsonError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

pub fn map_before_request_inspection_results_when_error(
    results: &Vec<Result<(), BeforeRequestInspectionErrors>>,
) -> Result<(), Response> {
    for result in results {
        let err = match result {
            Ok(_) => continue,
            Err(e) => e,
        };

        let status_code = match err {
            BeforeRequestInspectionErrors::ProtocolNotAllowed { .. }
            | BeforeRequestInspectionErrors::PortNotAllowed { .. }
            | BeforeRequestInspectionErrors::HostNotAllowed { .. }
            | BeforeRequestInspectionErrors::HttpMethodNotAllowed { .. } => StatusCode::FORBIDDEN,
            BeforeRequestInspectionErrors::ProtocolNotSupported { .. }
            | BeforeRequestInspectionErrors::HostUnknown { .. } => StatusCode::BAD_REQUEST,
            BeforeRequestInspectionErrors::RequestBodyTooLarge { .. } => {
                StatusCode::PAYLOAD_TOO_LARGE
            }
        };

        return Err((
            status_code,
            Json(PanierHttpJsonError::new(Some(err.to_string()))),
        )
            .into_response());
    }

    Ok(())
}
