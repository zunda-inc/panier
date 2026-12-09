use crate::config_file::Proxy;
use axum::http::HeaderMap;
use reqwest::header;

pub fn filter_request_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    let mut headers = filter_headers(
        headers,
        &proxy.http_request_pass_headers,
        &proxy.http_request_drop_headers,
    );

    // This should never be forwarded(It's this server's host and the origin server should not know this)
    headers.remove(header::HOST);

    headers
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
        let is_dropped = match drop_headers {
            Some(drop_headers) => drop_headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name.as_str())),
            None => false,
        };

        let is_passed = match pass_headers {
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
