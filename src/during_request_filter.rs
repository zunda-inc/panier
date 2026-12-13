use crate::config_file::Proxy;
use axum::http::HeaderMap;
use reqwest::header;
use std::collections::HashSet;
use url::Url;

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn filter_request_url(proxy: &Proxy, url: &Url) -> Url {
    let mut filtered_url = url.clone();

    // `reqwest` converts URL userinfo (`user:pass@host`) into an `Authorization: Basic ...` header.
    // Strip userinfo whenever `Authorization` would not pass request header filtering.
    if !is_header_allowed(
        header::AUTHORIZATION.as_str(),
        &proxy.http_request_pass_headers,
        &proxy.http_request_drop_headers,
    ) {
        let _ = filtered_url.set_username("");
        let _ = filtered_url.set_password(None);
    }

    filtered_url
}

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
    let connection_nominated: HashSet<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|val| val.as_bytes().split(|&b| b == b','))
        .filter_map(|token| std::str::from_utf8(token.trim_ascii()).ok())
        .filter(|token| !token.is_empty())
        .map(|token| token.to_ascii_lowercase())
        .collect();

    let mut filtered = HeaderMap::new();

    for (name, value) in headers {
        let name_str = name.as_str();
        if is_hop_by_hop_header(name_str, &connection_nominated) {
            continue;
        }
        if is_header_allowed(name_str, pass_headers, drop_headers) {
            filtered.append(name.clone(), value.clone());
        }
    }

    filtered
}

fn is_hop_by_hop_header(header_name: &str, connection_nominated: &HashSet<String>) -> bool {
    HOP_BY_HOP_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(header_name))
        || connection_nominated.contains(&header_name.to_ascii_lowercase())
}

fn is_header_allowed(
    header_name: &str,
    pass_headers: &Option<Vec<String>>,
    drop_headers: &Option<Vec<String>>,
) -> bool {
    let is_dropped = match drop_headers {
        Some(drop_headers) => drop_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(header_name)),
        None => false,
    };

    let is_passed = match pass_headers {
        Some(pass_headers) => pass_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(header_name)),
        None => true,
    };

    !is_dropped && is_passed
}
