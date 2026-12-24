use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_valid::{ValidationRejection, ValidifyRejection};
use serde::Serialize;
use std::fmt::Display;
use validify::ValidationErrors;

pub static PANIER_ERROR_HEADER_NAME: &str = "panier-error";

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

impl IntoResponse for PanierHttpJsonError {
    fn into_response(self) -> Response {
        ([(PANIER_ERROR_HEADER_NAME, "true")], Json(self)).into_response()
    }
}

pub fn extract_validated<T, R: IntoResponse + Display>(
    param: Result<T, ValidifyRejection<R>>,
) -> Result<T, Response> {
    match param {
        Ok(v) => Ok(v),
        Err(ValidationRejection::Valid(e)) => Err((
            StatusCode::BAD_REQUEST,
            PanierHttpJsonError::new_validation_error(Some(e)),
        )
            .into_response()),
        Err(ValidationRejection::Inner(e)) => {
            let message = e.to_string();
            let status = e.into_response().status();
            Err((status, PanierHttpJsonError::new(Some(message))).into_response())
        }
    }
}
