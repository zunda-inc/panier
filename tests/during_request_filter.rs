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
fn test_filter_headers_always_strips_hop_by_hop_and_connection_nominated_headers() {
    let mut proxy = Proxy::new();
    proxy.http_request_pass_headers = Some(vec![
        "Accept".to_string(),
        "Connection".to_string(),
        "Keep-Alive".to_string(),
        "Proxy-Authorization".to_string(),
        "Transfer-Encoding".to_string(),
        "TE".to_string(),
        "Trailer".to_string(),
        "Upgrade".to_string(),
        "X-Custom-Hop".to_string(),
        "X-Second-Hop".to_string(),
    ]);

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
    ]);

    let filtered_req = filter_request_headers(&proxy, &req_input);
    assert_eq!(
        filtered_req,
        build_headers(&[("accept", "application/json")])
    );

    let resp_input = build_headers(&[
        ("content-type", "application/json"),
        ("connection", "close, x-resp-hop"),
        ("keep-alive", "timeout=5"),
        ("proxy-authenticate", "Basic"),
        ("transfer-encoding", "chunked"),
        ("x-resp-hop", "secret"),
    ]);
    let filtered_resp = filter_response_headers(&Proxy::new(), &resp_input);
    assert_eq!(
        filtered_resp,
        build_headers(&[("content-type", "application/json")])
    );
}

#[rstest]
#[case::both_none_preserves_userinfo(
    None,
    None,
    "https://user:secret@api.example.com:8443/v1/items?a=1#frag",
    "https://user:secret@api.example.com:8443/v1/items?a=1#frag"
)]
#[case::drop_unrelated_header_preserves_userinfo(
    None,
    Some(vec!["X-Custom"]),
    "https://user:secret@api.example.com/v1",
    "https://user:secret@api.example.com/v1"
)]
#[case::pass_including_authorization_preserves_userinfo(
    Some(vec!["Accept", "authorization"]),
    None,
    "https://user:secret@api.example.com/v1",
    "https://user:secret@api.example.com/v1"
)]
#[case::drop_authorization_strips_userinfo_case_insensitively(
    None,
    Some(vec!["Authorization"]),
    "https://user:secret@api.example.com:8443/v1/items?a=1#frag",
    "https://api.example.com:8443/v1/items?a=1#frag"
)]
#[case::pass_excluding_authorization_strips_userinfo(
    Some(vec!["Accept"]),
    None,
    "https://user:secret@api.example.com/v1/items?a=1",
    "https://api.example.com/v1/items?a=1"
)]
#[case::empty_pass_list_strips_userinfo(
    Some(vec![]),
    None,
    "https://user:secret@api.example.com/v1",
    "https://api.example.com/v1"
)]
#[case::drop_takes_precedence_over_pass_for_userinfo(
    Some(vec!["Accept", "Authorization"]),
    Some(vec!["AUTHORIZATION"]),
    "https://user:secret@api.example.com/v1",
    "https://api.example.com/v1"
)]
#[case::username_only_stripped_when_authorization_blocked(
    None,
    Some(vec!["authorization"]),
    "http://user@api.example.com/path",
    "http://api.example.com/path"
)]
#[case::password_only_stripped_when_authorization_blocked(
    None,
    Some(vec!["authorization"]),
    "http://:secret@api.example.com/path",
    "http://api.example.com/path"
)]
#[case::non_utf8_percent_encoded_userinfo_stripped_when_authorization_blocked(
    None,
    Some(vec!["authorization"]),
    "http://%FF:%FE@api.example.com/path",
    "http://api.example.com/path"
)]
#[case::url_without_userinfo_unchanged(
    None,
    Some(vec!["Authorization"]),
    "https://api.example.com/v1?email=user@example.com",
    "https://api.example.com/v1?email=user@example.com"
)]
fn test_filter_request_url(
    #[case] pass_headers: Option<Vec<&str>>,
    #[case] drop_headers: Option<Vec<&str>>,
    #[case] raw_url: &str,
    #[case] expected_url: &str,
) {
    let mut proxy = Proxy::new();
    proxy.http_request_pass_headers =
        pass_headers.map(|list| list.into_iter().map(String::from).collect());
    proxy.http_request_drop_headers =
        drop_headers.map(|list| list.into_iter().map(String::from).collect());

    let input = Url::parse(raw_url).unwrap();
    let expected = Url::parse(expected_url).unwrap();

    assert_eq!(filter_request_url(&proxy, &input), expected);
}
