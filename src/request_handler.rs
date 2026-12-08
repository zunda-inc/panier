use crate::before_request_inspection::inspect_before_request;
use crate::config_file::HttpMethods;
use crate::during_request_filter::filter_request_headers;
use crate::http_errors::{PanierHttpJsonError, extract_validated};
use crate::inspection_http_errors::map_before_request_inspection_results_when_error;
use crate::reqwest_dns_resolver::PanierReqwestDnsResolver;
use crate::server::AppState;
use axum::body::{Body, HttpBody};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, debug_handler};
use axum_valid::{Validated, ValidifyRejection};
use http_body_util::{BodyDataStream, Limited};
use reqwest::redirect::Policy;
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
    let http_method = match HttpMethods::try_from(&method) {
        Ok(o) => o,
        Err(e) => {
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

    // Prepare headers
    let filtered_headers = filter_request_headers(proxy, &headers);

    // start request
    let client = reqwest::Client::builder()
        .dns_resolver(PanierReqwestDnsResolver::new(proxy, state.resolver))
        .redirect(match proxy.http_max_redirects {
            Some(max_redirects) => Policy::limited(usize::try_from(max_redirects).unwrap()),
            None => Policy::none(),
        })
        .build()
        .unwrap();

    let upstream_req_body_stream = match proxy.http_request_size_limit {
        Some(limit) => {
            let limited = Limited::new(body, usize::try_from(limit.as_u64()).unwrap());
            reqwest::Body::wrap_stream(BodyDataStream::new(limited))
        }
        None => reqwest::Body::wrap_stream(body.into_data_stream()),
    };

    let upstream_resp = match client
        .request(method.clone(), &query_params.req.to_string())
        .headers(filtered_headers)
        .body(upstream_req_body_stream)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            if is_length_limit_error(&err) {
                // ストリーム途中で上限を超えた場合！
                // まだクライアントにはレスポンスを返していないので綺麗に 413 を返せる
            }
            // その他の通信エラー処理（502 Bad Gateway など）
            todo!()
        }
    };

    // 1. オリジンの Content-Length ヘッダー時点で上限超えが分かるなら、
    //    ボディを1バイトも読まずに upstream_resp を破棄してエラーレスポンスを返せる
    if let (Some(limit), Some(content_len)) = (max_resp_size, upstream_resp.content_length()) {
        if content_len > limit as u64 {
            // ここで 502 Bad Gateway 等を即 return
        }
    }

    // 2. reqwest::Response からステータス・ヘッダーとストリームボディを取り出す
    let http_resp: axum::http::Response<reqwest::Body> = upstream_resp.into();
    let (parts, upstream_body) = http_resp.into_parts();

    // 3. 容量制限をかけて axum::body::Body にそのまま繋ぐ
    let client_resp_body = match max_resp_size {
        Some(limit) => AxumBody::new(Limited::new(upstream_body, limit)),
        None => AxumBody::new(upstream_body),
    };

    (response_status, response_headers, response_body).into_response()
}
