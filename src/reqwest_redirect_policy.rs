use crate::before_request_inspection::inspect_url_before_request;
use crate::config_file::{HttpMethods, Proxy};
use crate::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_http_methods_during_redirect,
    check_is_allowed_url_ip_literal,
};
use crate::reqwest_dns_resolver::current_active_request_context;
use crate::resolved_host_policy::ResolvedHostPolicy;
use reqwest::redirect::{Action, Attempt, Policy};
use std::sync::{Arc, Mutex};

// WARN: Don't reuse this policy between the different requests. It will break the internal state.
pub fn build_reqwest_redirect_policy(
    proxy: &Proxy,
    host_policy: Arc<ResolvedHostPolicy>,
    initial_request_method: &HttpMethods,
) -> Policy {
    if !proxy.http_follow_redirects {
        return Policy::none();
    }

    let proxy = proxy.clone();
    let request_method = Arc::new(Mutex::new(initial_request_method.clone()));

    Policy::custom(move |attempt| {
        evaluate_redirect_attempt(&proxy, &host_policy, &request_method, attempt)
    })
}

pub(crate) fn build_shared_reqwest_redirect_policy(proxy: &Proxy) -> Policy {
    if !proxy.http_follow_redirects {
        return Policy::none();
    }

    let proxy = proxy.clone();

    Policy::custom(move |attempt| match current_active_request_context() {
        Some(ctx) => {
            evaluate_redirect_attempt(&proxy, &ctx.host_policy, &ctx.request_method, attempt)
        }
        None => attempt.error(std::io::Error::other(
            "missing active proxy request redirect context",
        )),
    })
}

fn evaluate_redirect_attempt(
    proxy: &Proxy,
    host_policy: &ResolvedHostPolicy,
    request_method: &Mutex<HttpMethods>,
    attempt: Attempt<'_>,
) -> Action {
    let max_redirects_usize = usize::try_from(proxy.http_max_redirects).unwrap();

    // `attempt.previous()` includes the initial request URL, so `len()` is 1 on the first redirect.
    if attempt.previous().len() > max_redirects_usize {
        return attempt.error(DuringRequestInspectionErrors::MaxRedirectsExceeded {
            max_redirects: proxy.http_max_redirects,
        });
    }

    for result in inspect_url_before_request(proxy, attempt.url()) {
        if let Err(err) = result {
            return attempt.error(err);
        }
    }

    // `reqwest` skips `Resolve::resolve` for IP-literal URLs, so inspect redirect IP literals synchronously here.
    if let Err(err) = check_is_allowed_url_ip_literal(host_policy, attempt.url()) {
        return attempt.error(err);
    }

    // URL userinfo filtering (`filter_request_url`) is intentionally omitted on redirects:
    // `reqwest` only converts URL userinfo into `Authorization: Basic ...` in `RequestBuilder::new`
    // for the initial request, whereas redirect hops (`tower_http::follow_redirect`) never synthesize
    // an `Authorization` header from `Location` userinfo (and `Policy::custom` only exposes `&Url`).

    let mut request_method_m = request_method.lock().unwrap();

    match check_is_allowed_http_methods_during_redirect(proxy, &request_method_m, &attempt.status())
    {
        Ok(changing_to_http_method) => {
            *request_method_m = changing_to_http_method;
        }
        Err(e) => {
            return attempt.error(e);
        }
    }

    attempt.follow()
}
