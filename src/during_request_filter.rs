use crate::config_file::Proxy;
use axum::http::HeaderMap;

pub fn filter_request_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    filter_headers(
        headers,
        &proxy.http_request_pass_headers,
        &proxy.http_request_drop_headers,
    )
}

pub fn filter_response_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    filter_headers(
        headers,
        &proxy.http_response_pass_headers,
        &proxy.http_response_drop_headers,
    )
}

fn filter_headers(
    headers: &HeaderMap,
    pass_headers: &Option<Vec<String>>,
    drop_headers: &Option<Vec<String>>,
) -> HeaderMap {
    let mut filtered = HeaderMap::new();

    for (name, value) in headers {
        let is_dropped = match drop_headers.as_ref() {
            Some(drop_headers) => drop_headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name.as_str())),
            None => false,
        };

        let is_passed = match pass_headers.as_ref() {
            Some(pass_headers) => pass_headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name.as_str())),
            None => true,
        };

        if !is_dropped && is_passed {
            filtered.append(name.clone(), value.clone());
        }
    }

    filtered
}
