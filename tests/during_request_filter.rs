use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use panier::config_file::Proxy;
use panier::during_request_filter::{
    filter_request_headers, filter_response_headers, prepare_client_response_headers,
    prepare_upstream_request_headers,
};
use rstest::rstest;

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

#[rstest]
#[case::both_none_keeps_all(
    None,
    None,
    vec![("accept", "application/json"), ("authorization", "Bearer token")],
)]
#[case::drop_only_removes_matched_case_insensitively(
    None,
    Some(vec!["Authorization"]),
    vec![("accept", "application/json")],
)]
#[case::pass_only_keeps_matched_case_insensitively(
    Some(vec!["Accept"]),
    None,
    vec![("accept", "application/json")],
)]
#[case::drop_takes_precedence_over_pass(
    Some(vec!["Accept", "Authorization"]),
    Some(vec!["AUTHORIZATION"]),
    vec![("accept", "application/json")],
)]
fn test_filter_request_headers(
    #[case] pass_headers: Option<Vec<&str>>,
    #[case] drop_headers: Option<Vec<&str>>,
    #[case] expected_entries: Vec<(&str, &str)>,
) {
    let mut proxy = Proxy::new();
    proxy.http_request_pass_headers =
        pass_headers.map(|list| list.into_iter().map(String::from).collect());
    proxy.http_request_drop_headers =
        drop_headers.map(|list| list.into_iter().map(String::from).collect());

    let input = build_headers(&[
        ("accept", "application/json"),
        ("authorization", "Bearer token"),
    ]);
    let expected = build_headers(&expected_entries);

    assert_eq!(filter_request_headers(&proxy, &input), expected);
}

#[test]
fn test_filter_response_headers_uses_response_config_and_preserves_multi_value_headers() {
    let mut proxy = Proxy::new();
    proxy.http_request_drop_headers = Some(vec!["Set-Cookie".to_string()]);
    proxy.http_response_pass_headers = Some(vec!["Set-Cookie".to_string(), "Server".to_string()]);
    proxy.http_response_drop_headers = Some(vec!["Server".to_string()]);

    let input = build_headers(&[
        ("set-cookie", "a=1"),
        ("set-cookie", "b=2"),
        ("server", "nginx"),
        ("x-powered-by", "rust"),
    ]);

    let filtered = filter_response_headers(&proxy, &input);

    let cookies: Vec<&str> = filtered
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies, vec!["a=1", "b=2"]);
    assert!(!filtered.contains_key(header::SERVER));
    assert!(!filtered.contains_key("x-powered-by"));
}

#[test]
fn test_prepare_upstream_request_headers_strips_hop_by_hop_host_and_content_length() {
    let proxy = Proxy::new();
    let input = build_headers(&[
        ("host", "localhost:8080"),
        ("content-length", "42"),
        ("transfer-encoding", "chunked"),
        ("connection", "keep-alive, x-custom-hop"),
        ("keep-alive", "timeout=5"),
        ("x-custom-hop", "secret"),
        ("x-forwarded-custom", "allowed"),
    ]);

    let prepared = prepare_upstream_request_headers(&proxy, &input);
    assert_eq!(prepared, build_headers(&[("x-forwarded-custom", "allowed")]));
}

#[test]
fn test_prepare_client_response_headers_strips_hop_by_hop_but_keeps_content_length() {
    let proxy = Proxy::new();
    let input = build_headers(&[
        ("content-length", "12"),
        ("content-type", "text/plain"),
        ("transfer-encoding", "chunked"),
        ("connection", "x-internal-hop"),
        ("x-internal-hop", "drop-me"),
    ]);

    let prepared = prepare_client_response_headers(&proxy, &input);
    assert_eq!(
        prepared,
        build_headers(&[("content-length", "12"), ("content-type", "text/plain")])
    );
}
