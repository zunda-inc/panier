use crate::before_request_inspection::inspect_before_request;
use crate::config_file::HttpMethods;
use crate::during_request_filter::prepare_upstream_request_headers;
use crate::http_errors::extract_validated;
use crate::inspection_http_errors::{
    json_error_response, map_before_request_inspection_results_when_error,
    map_upstream_reqwest_error,
};
use crate::server::AppState;
use crate::upstream_proxy::{
    build_client_response, build_upstream_client, build_upstream_request_body,
};
use axum::body::{Body, HttpBody};
use axum::debug_handler;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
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
    let Some(proxy) = state.config.proxies.get(&proxy_name) else {
        return json_error_response(StatusCode::NOT_FOUND, "Proxy not found");
    };

    // before request inspection
    let http_method = match HttpMethods::try_from(&method) {
        Ok(o) => o,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let before_request_inspection_results = inspect_before_request(
        proxy,
        &query_params.req,
        &http_method,
        body.size_hint().lower(),
    );

    if let Err(e) =
        map_before_request_inspection_results_when_error(&before_request_inspection_results)
    {
        return e;
    }

    // prepare headers and upstream client
    let filtered_headers = prepare_upstream_request_headers(proxy, &headers);
    let client = match build_upstream_client(proxy, state.resolver) {
        Ok(client) => client,
        Err(err) => return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let upstream_req_body = build_upstream_request_body(proxy, body);

    // send upstream request
    let upstream_resp = match client
        .request(method, query_params.req.as_str())
        .headers(filtered_headers)
        .body(upstream_req_body)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) => return map_upstream_reqwest_error(proxy, &err),
    };

    // after request inspection and response construction
    match build_client_response(proxy, upstream_resp).await {
        Ok(resp) => resp,
        Err(err_resp) => err_resp,
    }
}
