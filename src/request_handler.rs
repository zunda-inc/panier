use axum::body::Body;
use axum::extract::{Path, Query};
use axum::http::{HeaderMap, Method};

pub async fn on_proxy_request(
    method: Method,
    Path(proxy_name): Path<String>,
    Query(query_params): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: Body,
) {
    todo!()
    // この時点で取れていてほしいもの
    // proxy_name
    // すべてのクエリパラメータ
    // body
    // すべてのヘッダー
    // ついでにこれはgetのみならず全部のmethodでとりたい + 何のメソッドだったかはここで知りたい
}
