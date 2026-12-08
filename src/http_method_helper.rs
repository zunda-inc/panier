use crate::config_file::HttpMethods;
use axum::http::Method;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum HttpMethodHelperError {
    #[error("HTTP method {requested_method} is not supported")]
    MethodNotSupported { requested_method: String },
}

impl TryFrom<&Method> for HttpMethods {
    type Error = HttpMethodHelperError;

    fn try_from(value: &Method) -> Result<Self, Self::Error> {
        match *value {
            Method::GET => Ok(HttpMethods::GET),
            Method::HEAD => Ok(HttpMethods::HEAD),
            Method::POST => Ok(HttpMethods::POST),
            Method::PUT => Ok(HttpMethods::PUT),
            Method::DELETE => Ok(HttpMethods::DELETE),
            Method::CONNECT => Ok(HttpMethods::CONNECT),
            Method::OPTIONS => Ok(HttpMethods::OPTIONS),
            Method::TRACE => Ok(HttpMethods::TRACE),
            Method::PATCH => Ok(HttpMethods::PATCH),
            _ => Err(HttpMethodHelperError::MethodNotSupported {
                requested_method: value.as_str().to_string(),
            }),
        }
    }
}

impl TryFrom<Method> for HttpMethods {
    type Error = HttpMethodHelperError;

    fn try_from(value: Method) -> Result<Self, Self::Error> {
        Self::try_from(&value)
    }
}
