use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum_valid::{ValidationRejection, ValidifyRejection};
use serde::Serialize;
use std::fmt::Display;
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

pub fn extract_validated<T, R: IntoResponse + Display>(
    param: Result<T, ValidifyRejection<R>>,
) -> Result<T, Response> {
    match param {
        Ok(v) => Ok(v),
        Err(ValidationRejection::Valid(e)) => Err((
            StatusCode::BAD_REQUEST,
            create_panier_error_header(),
            Json(PanierHttpJsonError::new_validation_error(Some(e))),
        )
            .into_response()),
        Err(ValidationRejection::Inner(e)) => {
            let message = e.to_string();
            let status = e.into_response().status();
            Err((
                status,
                create_panier_error_header(),
                Json(PanierHttpJsonError::new(Some(message))),
            )
                .into_response())
        }
    }
}

pub static PANIER_ERROR_HEADER_NAME: &str = "panier-error";

pub fn create_panier_error_header() -> HeaderMap {
    let mut header = HeaderMap::new();

    header.append(
        PANIER_ERROR_HEADER_NAME,
        HeaderValue::from_static("true"),
    );

    header
}
