use crate::server::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use validator::Validate;

#[derive(Debug, Validate, Deserialize)]
pub struct ProxyRequestQuery {
    /// Request URL comes here.
    #[validate(length(min = 1))]
    pub req: String,
}

pub async fn on_proxy_request(
    State(state): State<AppState>,
    method: Method,
    Path(proxy_name): Path<String>,
    Query(query_params): Query<ProxyRequestQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // この時点で取れていてほしいもの
    // proxy_name
    // すべてのクエリパラメータ
    // body
    // すべてのヘッダー
    // ついでにこれはgetのみならず全部のmethodでとりたい + 何のメソッドだったかはここで知りたい

    // 仮のレスポンス（分岐ごとに異なる型でも `.into_response()` で `Response` に統一可能）
    let response_status = StatusCode::OK;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    let response_body = Body::from("OK");

    (response_status, response_headers, response_body).into_response()
}
