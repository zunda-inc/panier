use crate::after_request_inspection::{
    AfterRequestInspectionErrors, inspect_after_request, validate_response_content,
};
use crate::config_file::Proxy;
use crate::during_request_filter::prepare_client_response_headers;
use crate::inspection_http_errors::{
    is_length_limit_error, json_error_response, map_after_request_inspection_error,
    map_after_request_inspection_results_when_error,
};
use crate::reqwest_dns_resolver::PanierReqwestDnsResolver;
use crate::reqwest_redirect_policy::build_reqwest_redirect_policy;
use axum::body::{Body, Bytes, HttpBody};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use http_body_util::{BodyDataStream, BodyExt, Limited};
use std::sync::Arc;

pub fn build_upstream_client(
    proxy: &Proxy,
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .dns_resolver(PanierReqwestDnsResolver::new(proxy, resolver))
        .redirect(build_reqwest_redirect_policy(proxy))
        .build()
}

pub fn build_upstream_request_body(proxy: &Proxy, body: Body) -> reqwest::Body {
    if body.is_end_stream() {
        return reqwest::Body::default();
    }

    match proxy.http_request_size_limit {
        Some(limit) => {
            let max_bytes = usize::try_from(limit.as_u64()).unwrap_or(usize::MAX);
            let limited = Limited::new(body, max_bytes);
            reqwest::Body::wrap_stream(BodyDataStream::new(limited))
        }
        None => reqwest::Body::wrap_stream(body.into_data_stream()),
    }
}

pub async fn build_client_response(
    proxy: &Proxy,
    upstream_resp: reqwest::Response,
) -> Result<Response, Response> {
    let estimated_body_size_bytes = upstream_resp.content_length().unwrap_or(0);
    let after_inspection_results = inspect_after_request(
        proxy,
        upstream_resp.status().as_u16(),
        estimated_body_size_bytes,
    );
    map_after_request_inspection_results_when_error(&after_inspection_results)?;

    let http_resp: axum::http::Response<reqwest::Body> = upstream_resp.into();
    let (parts, upstream_body) = http_resp.into_parts();
    let mut response_headers = prepare_client_response_headers(proxy, &parts.headers);

    let response_body = if proxy.http_response_validate_content.is_some() {
        let collected_bytes = collect_response_body_with_limit(proxy, upstream_body).await?;
        if let Err(err) = validate_response_content(proxy, &collected_bytes) {
            return Err(map_after_request_inspection_error(&err));
        }
        response_headers.remove(header::CONTENT_LENGTH);
        Body::from(collected_bytes)
    } else {
        stream_response_body_with_limit(proxy, upstream_body)
    };

    Ok((parts.status, response_headers, response_body).into_response())
}

fn stream_response_body_with_limit(proxy: &Proxy, upstream_body: reqwest::Body) -> Body {
    match proxy.http_response_size_limit {
        Some(limit) => {
            let max_bytes = usize::try_from(limit.as_u64()).unwrap_or(usize::MAX);
            Body::new(Limited::new(upstream_body, max_bytes))
        }
        None => Body::new(upstream_body),
    }
}

async fn collect_response_body_with_limit(
    proxy: &Proxy,
    upstream_body: reqwest::Body,
) -> Result<Bytes, Response> {
    match proxy.http_response_size_limit {
        Some(limit) => {
            let max_size_bytes = limit.as_u64();
            let max_bytes = usize::try_from(max_size_bytes).unwrap_or(usize::MAX);
            Limited::new(upstream_body, max_bytes)
                .collect()
                .await
                .map(|collected| collected.to_bytes())
                .map_err(|err| {
                    if is_length_limit_error(err.as_ref()) {
                        map_after_request_inspection_error(
                            &AfterRequestInspectionErrors::ResponseBodyLimitExceeded {
                                max_size_bytes,
                            },
                        )
                    } else {
                        json_error_response(StatusCode::BAD_GATEWAY, err.to_string())
                    }
                })
        }
        None => upstream_body
            .collect()
            .await
            .map(|collected| collected.to_bytes())
            .map_err(|err| json_error_response(StatusCode::BAD_GATEWAY, err.to_string())),
    }
}
