use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use panier::config_file::Proxy;
use panier::during_request_filter::{
    filter_request_headers, filter_request_url, filter_response_headers,
};
use rstest::rstest;
use url::Url;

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
#[case::both_none_keeps_all_except_host(
    None,
    None,
    vec![("accept", "application/json"), ("authorization", "Bearer token")],
)]
#[case::drop_only_removes_matched_case_insensitively(
    None,
    Some(vec!["Authorization"]),
    vec![("accept", "application/json")],
)]
#[case::pass_only_keeps_matched_and_still_strips_host(
    Some(vec!["Accept", "Host"]),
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
    let proxy = Proxy {
        http_request_pass_headers: pass_headers
            .map(|list| list.into_iter().map(String::from).collect()),
        http_request_drop_headers: drop_headers
            .map(|list| list.into_iter().map(String::from).collect()),
        ..Proxy::new()
    };

    let input = build_headers(&[
        ("host", "proxy.local:8080"),
        ("accept", "application/json"),
        ("authorization", "Bearer token"),
    ]);
    assert_eq!(
        filter_request_headers(&proxy, &input),
        build_headers(&expected_entries)
    );
}

#[test]
fn test_filter_response_headers_uses_response_config_and_preserves_multi_value_headers() {
    let proxy = Proxy {
        http_request_drop_headers: Some(vec!["Set-Cookie".to_string()]),
        http_response_pass_headers: Some(vec!["Set-Cookie".to_string(), "Server".to_string()]),
        http_response_drop_headers: Some(vec!["Server".to_string()]),
        ..Proxy::new()
    };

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
fn test_filter_headers_always_strips_hop_by_hop_connection_nominated_and_panier_error_headers() {
    let proxy = Proxy {
        http_request_pass_headers: Some(
            [
                "Accept",
                "Connection",
                "Keep-Alive",
                "Proxy-Authorization",
                "Transfer-Encoding",
                "TE",
                "Trailer",
                "Upgrade",
                "X-Custom-Hop",
                "X-Second-Hop",
                "Panier-Error",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        ),
        ..Proxy::new()
    };

    let req_input = build_headers(&[
        ("accept", "application/json"),
        ("connection", "keep-alive, X-Custom-Hop"),
        ("connection", "x-second-hop, close"),
        ("keep-alive", "timeout=5"),
        ("proxy-authorization", "Basic c2VjcmV0"),
        ("proxy-authenticate", "Basic"),
        ("proxy-connection", "keep-alive"),
        ("transfer-encoding", "chunked"),
        ("te", "trailers"),
        ("trailer", "x-checksum"),
        ("upgrade", "websocket"),
        ("x-custom-hop", "must-drop"),
        ("x-second-hop", "must-drop-too"),
        ("panier-error", "true"),
    ]);
    assert_eq!(
        filter_request_headers(&proxy, &req_input),
        build_headers(&[("accept", "application/json")])
    );

    let resp_input = build_headers(&[
        ("content-type", "application/json"),
        ("connection", "close, x-resp-hop"),
        ("transfer-encoding", "chunked"),
        ("x-resp-hop", "secret"),
        ("panier-error", "true"),
    ]);
    assert_eq!(
        filter_response_headers(&Proxy::new(), &resp_input),
        build_headers(&[("content-type", "application/json")])
    );
}

#[rstest]
#[case::both_none_preserves_userinfo(None, None, "https://user:secret@api.example.com/v1?a=1")]
#[case::pass_including_authorization_preserves_userinfo(
    Some(vec!["Accept", "authorization"]),
    None,
    "https://user:secret@api.example.com/v1?a=1"
)]
#[case::drop_authorization_strips_userinfo(
    None,
    Some(vec!["Authorization"]),
    "https://api.example.com/v1?a=1"
)]
#[case::pass_excluding_authorization_strips_userinfo(
    Some(vec!["Accept"]),
    None,
    "https://api.example.com/v1?a=1"
)]
#[case::drop_takes_precedence_over_pass_for_userinfo(
    Some(vec!["Accept", "Authorization"]),
    Some(vec!["AUTHORIZATION"]),
    "https://api.example.com/v1?a=1"
)]
fn test_filter_request_url(
    #[case] pass_headers: Option<Vec<&str>>,
    #[case] drop_headers: Option<Vec<&str>>,
    #[case] expected_url: &str,
) {
    let proxy = Proxy {
        http_request_pass_headers: pass_headers
            .map(|list| list.into_iter().map(String::from).collect()),
        http_request_drop_headers: drop_headers
            .map(|list| list.into_iter().map(String::from).collect()),
        ..Proxy::new()
    };

    let input = Url::parse("https://user:secret@api.example.com/v1?a=1").unwrap();
    assert_eq!(
        filter_request_url(&proxy, &input),
        Url::parse(expected_url).unwrap()
    );
}
