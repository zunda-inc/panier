use crate::config_file::Proxy;
use axum::http::{HeaderMap, HeaderName, header};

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

pub fn prepare_upstream_request_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    let mut filtered = filter_request_headers(proxy, headers);
    strip_hop_by_hop_headers(&mut filtered, headers);
    filtered.remove(header::HOST);
    filtered.remove(header::CONTENT_LENGTH);
    filtered
}

pub fn prepare_client_response_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    let mut filtered = filter_response_headers(proxy, headers);
    strip_hop_by_hop_headers(&mut filtered, headers);
    filtered
}

fn strip_hop_by_hop_headers(target: &mut HeaderMap, original: &HeaderMap) {
    for name in HOP_BY_HOP_HEADERS {
        target.remove(*name);
    }

    for value in original.get_all(header::CONNECTION) {
        if let Ok(raw) = value.to_str() {
            for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if let Ok(header_name) = HeaderName::from_bytes(token.as_bytes()) {
                    target.remove(header_name);
                }
            }
        }
    }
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
