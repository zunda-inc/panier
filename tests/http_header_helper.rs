use axum::http::{HeaderMap, HeaderName, HeaderValue};
use panier::http_header_helper::remove_hop_by_hop_headers;

fn build_headers(entries: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in entries {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

#[test]
fn test_remove_hop_by_hop_headers_strips_standard_and_connection_nominated_headers() {
    let input = build_headers(&[
        ("host", "example.com"),
        ("content-length", "42"),
        ("transfer-encoding", "chunked"),
        ("connection", "keep-alive, x-custom-hop"),
        ("keep-alive", "timeout=5"),
        ("x-custom-hop", "secret"),
        ("x-end-to-end", "preserved"),
    ]);

    assert_eq!(
        remove_hop_by_hop_headers(&input),
        build_headers(&[
            ("host", "example.com"),
            ("content-length", "42"),
            ("x-end-to-end", "preserved"),
        ])
    );
}
