use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_valid::{Validated, ValidationRejection, ValidifyRejection};
use serde::Serialize;
use validify::ValidationErrors;

#[derive(Serialize)]
pub struct PanierHttpJsonError {
    pub error: bool,
    pub message: Option<String>,
    pub validation_errors: Option<ValidationErrors>,
}

impl PanierHttpJsonError {
    pub fn new(message: Option<String>) -> Self {
        Self {
            error: true,
            message,
            validation_errors: None,
        }
    }

    pub fn new_validation_error(validation_errors: Option<ValidationErrors>) -> Self {
        Self {
            error: true,
            message: Some("Parameter validation error".to_string()),
            validation_errors,
        }
    }
}

pub fn extract_validated<V>(
    param: Result<Validated<V>, ValidifyRejection<QueryRejection>>,
) -> Result<Validated<V>, Response> {
    match param {
        Ok(v) => Ok(v),
        Err(ValidationRejection::Valid(e)) => Err((
            StatusCode::BAD_REQUEST,
            Json(PanierHttpJsonError::new_validation_error(Some(e))),
        )
            .into_response()),
        Err(ValidationRejection::Inner(e)) => Err((
            e.status(),
            Json(PanierHttpJsonError::new(Some(e.body_text()))),
        )
            .into_response()),
    }
}
