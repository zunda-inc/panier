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

pub fn remove_hop_by_hop_headers(headers: &HeaderMap) -> HeaderMap {
    let mut cleaned = headers.clone();

    for value in headers.get_all(header::CONNECTION) {
        if let Ok(raw) = value.to_str() {
            for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if let Ok(header_name) = HeaderName::from_bytes(token.as_bytes()) {
                    cleaned.remove(header_name);
                }
            }
        }
    }

    for name in HOP_BY_HOP_HEADERS {
        cleaned.remove(*name);
    }

    cleaned
}
