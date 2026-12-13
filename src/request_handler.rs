use crate::after_request_inspection::{
    AfterRequestInspectionErrors, inspect_after_request, validate_response_content,
    validate_response_content_type,
};
use crate::before_request_inspection::inspect_before_request;
use crate::config_file::HttpMethods;
use crate::during_request_filter::{
    filter_request_headers, filter_request_url, filter_response_headers,
};
use crate::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_url_ip_literal,
};
use crate::http_errors::{PanierHttpJsonError, extract_validated};
use crate::inspection_http_errors::{
    map_after_request_inspection_error, map_after_request_inspection_results_when_error,
    map_before_request_inspection_results_when_error, map_during_request_inspection_error,
    map_resolved_host_policy_error, map_upstream_reqwest_error,
};
use crate::reqwest_dns_resolver::with_active_request_context;
use crate::resolved_host_policy::ResolvedHostPolicy;
use crate::server::{AppState, ProxyClients, build_proxy_client};
use axum::body::{Body, HttpBody};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, debug_handler};
use axum_valid::{Validated, ValidifyRejection};
use http_body_util::{BodyDataStream, BodyExt, LengthLimitError, Limited};
use log::{debug, info, warn};
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;
use url::Url;
use validify::Validate;

/// Default maximum buffered decompressed response size (10 MiB) when `http_response_validate_content`
/// is enabled without an explicit `http_response_size_limit`, preventing decompression bomb OOMs.
const DEFAULT_VALIDATE_CONTENT_MAX_SIZE_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Validate, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRequestQuery {
    /// Request URL comes here.
    #[validate(url)]
    pub req: Url,
}

#[debug_handler]
pub async fn on_proxy_request(
    State(state): State<AppState>,
    clients: Option<Extension<ProxyClients>>,
    method: Method,
    Path(proxy_name): Path<String>,
    query_params: Result<Validated<Query<ProxyRequestQuery>>, ValidifyRejection<QueryRejection>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let started_at = Instant::now();

    let Validated(Query(query_params)) = match extract_validated(query_params) {
        Ok(o) => o,
        Err(e) => return e,
    };

    // prepare proxy
    let config = state.config;
    let proxy = match config.proxies.get(&proxy_name) {
        Some(s) => s,
        None => {
            debug!("Requested unknown proxy profile `{}`", proxy_name);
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
    let http_method = match HttpMethods::try_from(&method) {
        Ok(o) => o,
        Err(e) => {
            debug!("Unsupported HTTP method `{}`: {}", method, e);
            return (
                StatusCode::BAD_REQUEST,
                Json(PanierHttpJsonError::new(Some(e.to_string()))),
            )
                .into_response();
        }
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

    // Resolve configured hostnames once up front so IP checks work synchronously across initial IP literals,
    // DNS resolution, and redirects without TOCTOU.
    let host_policy = match ResolvedHostPolicy::from_config_hosts(
        proxy.allow_hosts.as_deref(),
        proxy.deny_hosts.as_deref(),
        &state.resolver,
    )
    .await
    {
        Ok(resolved) => Arc::new(resolved),
        Err(err) => return map_resolved_host_policy_error(&err),
    };

    if let Err(err) = check_is_allowed_url_ip_literal(&host_policy, &query_params.req) {
        return map_during_request_inspection_error(&err);
    }

    // prepare url and headers
    let filtered_url = filter_request_url(proxy, &query_params.req);
    let mut filtered_headers = filter_request_headers(proxy, &headers);
    // Preserve exact fixed-length framing from the parsed request body regardless of `http_request_pass_headers`.
    filtered_headers.remove(header::CONTENT_LENGTH);
    if !body.is_end_stream()
        && let Some(exact_len) = body.size_hint().exact()
    {
        filtered_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(exact_len));
    }

    // start request
    let fallback_client;
    let client = match clients
        .as_ref()
        .and_then(|Extension(map)| map.get(&proxy_name))
    {
        Some(shared_client) => shared_client,
        None => {
            fallback_client = build_proxy_client(proxy, state.resolver.clone());
            &fallback_client
        }
    };

    let upstream_req_body = if body.is_end_stream() {
        reqwest::Body::default()
    } else {
        match proxy.http_request_size_limit {
            Some(limit) => {
                let max_size_bytes = limit.as_u64();
                let max_bytes = usize::try_from(max_size_bytes).unwrap_or(usize::MAX);
                let limited = Limited::new(body, max_bytes).map_err(move |err| {
                    if err.is::<LengthLimitError>() {
                        DuringRequestInspectionErrors::RequestBodyLimitExceeded { max_size_bytes }
                            .into()
                    } else {
                        err
                    }
                });
                reqwest::Body::wrap_stream(BodyDataStream::new(limited))
            }
            None => reqwest::Body::wrap_stream(body.into_data_stream()),
        }
    };

    let upstream_resp = match with_active_request_context(
        host_policy,
        http_method.clone(),
        client
            .request(method, filtered_url)
            .headers(filtered_headers)
            .body(upstream_req_body)
            .send(),
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => return map_upstream_reqwest_error(&err),
    };

    // after request inspection
    let after_request_inspection_results = inspect_after_request(
        proxy,
        upstream_resp.status().as_u16(),
        upstream_resp.content_length().unwrap_or(0),
    );

    if let Err(e) =
        map_after_request_inspection_results_when_error(&after_request_inspection_results)
    {
        return e;
    }

    // build response
    let http_resp: axum::http::Response<reqwest::Body> = upstream_resp.into();
    let (parts, upstream_body) = http_resp.into_parts();
    let mut response_headers = filter_response_headers(proxy, &parts.headers);

    // RFC 9110 §6.4.1 / §15.3.6: HEAD, 1xx, 204, 205, and 304 responses carry no payload body.
    let has_no_message_body = http_method == HttpMethods::HEAD
        || parts.status.is_informational()
        || matches!(
            parts.status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        );

    let should_validate_content = proxy.http_response_validate_content.is_some()
        && parts.status.is_success()
        && !has_no_message_body;

    let response_body = if has_no_message_body {
        if matches!(
            parts.status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT
        ) {
            response_headers.remove(header::CONTENT_LENGTH);
        }
        Body::empty()
    } else if should_validate_content {
        if let Err(err) = validate_response_content_type(proxy, &parts.headers) {
            return map_after_request_inspection_error(&err);
        }

        let max_size_bytes = proxy
            .http_response_size_limit
            .map_or(DEFAULT_VALIDATE_CONTENT_MAX_SIZE_BYTES, |limit| {
                limit.as_u64()
            });
        let max_bytes = usize::try_from(max_size_bytes).unwrap_or(usize::MAX);
        let collected_bytes = match Limited::new(upstream_body, max_bytes).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(err) => {
                if err.is::<LengthLimitError>() {
                    return map_after_request_inspection_error(
                        &AfterRequestInspectionErrors::ResponseBodyLimitExceeded { max_size_bytes },
                    );
                }
                warn!("Failed to read upstream response body: {}", err);
                let (status_code, message) = if err
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(|req_err| req_err.is_timeout())
                {
                    (StatusCode::GATEWAY_TIMEOUT, "Upstream response timed out")
                } else {
                    (
                        StatusCode::BAD_GATEWAY,
                        "Failed to read upstream response body",
                    )
                };
                return (
                    status_code,
                    Json(PanierHttpJsonError::new(Some(message.to_string()))),
                )
                    .into_response();
            }
        };

        if let Err(err) = validate_response_content(proxy, &collected_bytes) {
            return map_after_request_inspection_error(&err);
        }

        response_headers.remove(header::TRANSFER_ENCODING);
        response_headers.remove(header::CONTENT_LENGTH);
        Body::from(collected_bytes)
    } else {
        match proxy.http_response_size_limit {
            Some(limit) => {
                let max_bytes = usize::try_from(limit.as_u64()).unwrap_or(usize::MAX);
                Body::new(Limited::new(upstream_body, max_bytes))
            }
            None => Body::new(upstream_body),
        }
    };

    info!(
        "proxy={} method={} target={} status={} duration_ms={}",
        proxy_name,
        http_method,
        sanitize_url_for_log(&query_params.req),
        parts.status.as_u16(),
        started_at.elapsed().as_millis()
    );

    (parts.status, response_headers, response_body).into_response()
}

fn sanitize_url_for_log(url: &Url) -> Cow<'_, str> {
    if url.username().is_empty() && url.password().is_none() {
        Cow::Borrowed(url.as_str())
    } else {
        let mut sanitized = url.clone();
        let _ = sanitized.set_username("");
        let _ = sanitized.set_password(None);
        Cow::Owned(sanitized.into())
    }
}
