use crate::config_file::Proxy;
use axum::http::HeaderMap;

pub fn filter_request_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    let pass_headers = &proxy.http_request_pass_headers;
    let drop_headers = &proxy.http_request_drop_headers;

    filter_headers(&headers, pass_headers, drop_headers)
}

pub fn filter_response_headers(proxy: &Proxy, headers: &HeaderMap) -> HeaderMap {
    let pass_headers = &proxy.http_response_pass_headers;
    let drop_headers = &proxy.http_response_drop_headers;

    filter_headers(&headers, pass_headers, drop_headers)
}

fn filter_headers(
    headers: &HeaderMap,
    pass_headers: &Option<Vec<String>>,
    drop_headers: &Option<Vec<String>>,
) -> HeaderMap {
    let mut headers = headers.clone();

    match drop_headers {
        Some(drop_headers) => {
            for drop_header in drop_headers {
                headers.remove(drop_header);
            }
        }
        None => {}
    };

    match pass_headers {
        Some(pass_headers) => {
            let h_clone = headers.clone();
            let filtered_headers = h_clone
                .iter()
                .filter(|(header_name, _header_value)| {
                    pass_headers.contains(&header_name.to_string())
                })
                .collect::<Vec<_>>();

            headers = HeaderMap::new();
            for (header_name, header_value) in filtered_headers {
                headers.insert(header_name.clone(), header_value.clone());
            }
        }
        None => {}
    };

    headers
}
