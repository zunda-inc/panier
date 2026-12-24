use crate::after_request_inspection::{
    AfterRequestInspectionErrors, inspect_after_request, validate_response_content,
};
use crate::appstate::AppState;
use crate::before_request_inspection::inspect_before_request;
use crate::config_file::HttpMethods;
use crate::during_request_filter::{
    filter_request_headers, filter_request_url, filter_response_headers,
};
use crate::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_url_ip_literal,
};
use crate::http_errors::{create_panier_error_header, extract_validated, PanierHttpJsonError};
use crate::inspection_http_errors::{
    map_after_request_inspection_error, map_after_request_inspection_results_when_error,
    map_before_request_inspection_results_when_error, map_during_request_inspection_error,
    map_resolved_host_policy_error, map_upstream_reqwest_error,
};
use crate::reqwest_dns_resolver::PanierReqwestDnsResolver;
use crate::reqwest_redirect_policy::build_reqwest_redirect_policy;
use crate::resolved_host_policy::ResolvedHostPolicy;
use anyhow::Chain;
use axum::body::{Body, HttpBody};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, debug_handler};
use axum_client_addr::ClientIp;
use axum_valid::{Validated, ValidifyRejection};
use http_body_util::{BodyDataStream, BodyExt, LengthLimitError, Limited};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tracing::Instrument;
use url::Url;
use uuid::Uuid;
use validify::Validate;

/// Default cap (10 MiB) on decompressed responses when no `http_response_size_limit` is set.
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
    client_ip: ClientIp,
    method: Method,
    Path(proxy_name): Path<String>,
    query_params: Result<Validated<Query<ProxyRequestQuery>>, ValidifyRejection<QueryRejection>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let request_id = Uuid::now_v7();
    let proxy_url = match &query_params {
        Ok(Validated(Query(q))) => q.req.as_str(),
        Err(_) => "-",
    };
    // An `ERROR` span stays enabled at every `log_level`, so all logs keep these attributes.
    let span = tracing::error_span!(
        "proxy_request",
        req_id = %request_id,
        %client_ip,
        %method,
        proxy = %proxy_name,
        proxy_url,
    );

    handle_proxy_request(state, method, proxy_name, query_params, headers, body)
        .instrument(span)
        .await
}

async fn handle_proxy_request(
    state: AppState,
    method: Method,
    proxy_name: String,
    query_params: Result<Validated<Query<ProxyRequestQuery>>, ValidifyRejection<QueryRejection>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    tracing::info!("Request started");

    let Validated(Query(query_params)) = match extract_validated(query_params) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!("Invalid request query parameters");
            return e;
        }
    };

    // prepare proxy
    let config = state.config;
    let proxy = match config.proxies.get(&proxy_name) {
        Some(s) => s,
        None => {
            tracing::warn!("Proxy not found");
            return (
                StatusCode::NOT_FOUND,
                create_panier_error_header(),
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
            tracing::warn!(error = %e, "Request rejected");
            return (
                StatusCode::BAD_REQUEST,
                create_panier_error_header(),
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

    for result in &before_request_inspection_results {
        if let Err(err) = result {
            tracing::warn!(error = %err, "Request rejected");
            break;
        }
    }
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
        Err(err) => {
            tracing::warn!(error = %err, "Failed to resolve host policy");
            return map_resolved_host_policy_error(&err);
        }
    };

    if let Err(err) = check_is_allowed_url_ip_literal(&host_policy, &query_params.req) {
        tracing::warn!(error = %err, "Request rejected");
        return map_during_request_inspection_error(&err);
    }

    // prepare url and headers
    let filtered_url = filter_request_url(proxy, &query_params.req);
    let mut filtered_headers = filter_request_headers(proxy, &headers);
    if !body.is_end_stream()
        && let Some(exact_len) = body.size_hint().exact()
    {
        filtered_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(exact_len));
    }

    // start request
    let should_decompress = proxy.http_response_validate_content.is_some();
    let client = reqwest::Client::builder()
        // A system proxy would resolve hostnames itself and bypass the IP checks.
        .no_proxy()
        .dns_resolver(PanierReqwestDnsResolver::new(
            host_policy.clone(),
            state.resolver,
        ))
        .redirect(build_reqwest_redirect_policy(
            proxy,
            host_policy,
            &http_method,
        ))
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(60))
        .gzip(should_decompress)
        .brotli(should_decompress)
        .zstd(should_decompress)
        .deflate(should_decompress)
        .build()
        .unwrap();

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

    let upstream_resp = match client
        .request(method, filtered_url)
        .headers(filtered_headers)
        .body(upstream_req_body)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let cause = Chain::new(&err).last().unwrap_or(&err);
            tracing::warn!(error = %cause, "Upstream request error");
            return map_upstream_reqwest_error(&err);
        }
    };

    // after request inspection
    let after_request_inspection_results = inspect_after_request(
        proxy,
        upstream_resp.status(),
        upstream_resp.headers(),
        upstream_resp.content_length().unwrap_or(0),
    );

    for result in &after_request_inspection_results {
        if let Err(err) = result {
            tracing::warn!(error = %err, "Response rejected");
            break;
        }
    }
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

    let response_body = if proxy.http_response_validate_content.is_some()
        && parts.status.is_success()
        && !has_no_message_body
    {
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
                    let limit_err =
                        AfterRequestInspectionErrors::ResponseBodyLimitExceeded { max_size_bytes };
                    tracing::warn!(error = %limit_err, "Response rejected");
                    return map_after_request_inspection_error(&limit_err);
                }
                if let Some(req_err) = err.downcast_ref::<reqwest::Error>() {
                    let cause = Chain::new(req_err).last().unwrap_or(req_err);
                    tracing::warn!(error = %cause, "Upstream response body error");
                    return map_upstream_reqwest_error(req_err);
                }
                tracing::warn!(error = %err, "Upstream response body error");
                return (
                    StatusCode::BAD_GATEWAY,
                    create_panier_error_header(),
                    Json(PanierHttpJsonError::new(Some(
                        "Upstream request failed".to_string(),
                    ))),
                )
                    .into_response();
            }
        };

        if let Err(err) = validate_response_content(proxy, &collected_bytes) {
            tracing::warn!(error = %err, "Response rejected");
            return map_after_request_inspection_error(&err);
        }

        response_headers.remove(header::TRANSFER_ENCODING);
        response_headers.remove(header::CONTENT_LENGTH);
        Body::from(collected_bytes)
    } else {
        // Validated profiles decompress every response, so non-`2xx` bodies get the cap too.
        let max_size_bytes = proxy
            .http_response_size_limit
            .map(|limit| limit.as_u64())
            .or(should_decompress.then_some(DEFAULT_VALIDATE_CONTENT_MAX_SIZE_BYTES));
        match max_size_bytes {
            Some(max_size_bytes) => {
                let max_bytes = usize::try_from(max_size_bytes).unwrap_or(usize::MAX);
                Body::new(Limited::new(upstream_body, max_bytes))
            }
            None => Body::new(upstream_body),
        }
    };

    tracing::info!(status = parts.status.as_u16(), "Request completed");
    (parts.status, response_headers, response_body).into_response()
}
