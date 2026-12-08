use crate::before_request_inspection::{
    check_is_allowed_host_pattern, check_is_allowed_http_methods,
    check_is_allowed_port_before_request, check_is_allowed_protocol_before_request,
};
use crate::config_file::HttpMethods;
use crate::http_errors::{PanierHttpJsonError, extract_validated};
use crate::inspection_http_errors::map_before_request_inspection_results_when_error;
use crate::server::AppState;
use axum::body::Body;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, debug_handler};
use axum_valid::{Validated, ValidifyRejection};
use serde::Deserialize;
use url::Url;
use validify::Validate;

#[derive(Debug, Validate, Deserialize)]
pub struct ProxyRequestQuery {
    /// Request URL comes here.
    #[validate(url)]
    pub req: Url,
}

#[debug_handler]
pub async fn on_proxy_request(
    State(state): State<AppState>,
    method: Method,
    Path(proxy_name): Path<String>,
    query_params: Result<Validated<Query<ProxyRequestQuery>>, ValidifyRejection<QueryRejection>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Validated(Query(query_params)) = match extract_validated(query_params) {
        Ok(o) => o,
        Err(e) => return e,
    };

    // prepare proxy
    let config = state.config;
    let proxy = match config.proxies.get(&proxy_name) {
        Some(s) => s,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(PanierHttpJsonError::new(Some(
                    "Proxy not found".to_string(),
                ))),
            )
                .into_response();
        }
    };

    // before request inspection
    let http_method = match HttpMethods::try_from(method) {
        Ok(o) => o,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(PanierHttpJsonError::new(Some(e.to_string()))),
            )
                .into_response();
        }
    };

    let before_request_inspection_results = vec![
        check_is_allowed_protocol_before_request(proxy, &query_params.req),
        check_is_allowed_port_before_request(proxy, &query_params.req),
        check_is_allowed_host_pattern(proxy, &query_params.req),
        check_is_allowed_http_methods(proxy, &http_method),
    ];

    if let Err(e) =
        map_before_request_inspection_results_when_error(&before_request_inspection_results)
    {
        return e;
    }

    let response_status = StatusCode::OK;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    let response_body = Body::from("OK");

    (response_status, response_headers, response_body).into_response()
}
