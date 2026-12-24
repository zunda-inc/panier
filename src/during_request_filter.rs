use crate::config_file::Proxy;
use crate::http_errors::PANIER_ERROR_HEADER_NAME;
use axum::http::HeaderMap;
use reqwest::header;
use url::Url;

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
    let mut filtered = HeaderMap::new();

    for (name, value) in headers {
        if is_always_stripped_header(name.as_str(), headers) {
            continue;
        }
        if is_header_allowed(name.as_str(), pass_headers, drop_headers) {
            filtered.append(name.clone(), value.clone());
        }
    }

    filtered
}

const ALWAYS_STRIPPED_HEADERS: &[&str] = &[
    // hop-by-hop headers which should not pass through
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    // panier-error header which should not pass through
    PANIER_ERROR_HEADER_NAME,
];

fn is_always_stripped_header(header_name: &str, headers: &HeaderMap) -> bool {
    if ALWAYS_STRIPPED_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(header_name))
    {
        return true;
    }

    // Headers listed in `Connection` (e.g. `Connection: keep-alive, x-custom`) are also hop-by-hop.
    for connection_value in headers.get_all(header::CONNECTION) {
        let Ok(connection_str) = connection_value.to_str() else {
            continue;
        };
        for token in connection_str.split(',') {
            if token.trim().eq_ignore_ascii_case(header_name) {
                return true;
            }
        }
    }

    false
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
