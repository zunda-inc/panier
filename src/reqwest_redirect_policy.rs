use crate::before_request_inspection::inspect_url_before_request;
use crate::config_file::{HttpMethods, Proxy};
use crate::during_request_inspection::{
    DuringRequestInspectionErrors, check_is_allowed_http_methods_during_redirect,
};
use reqwest::redirect::Policy;
use std::sync::{Arc, Mutex};

// WARN: Don't reuse this policy between the different requests. It will break the internal state.
pub fn build_reqwest_redirect_policy(
    proxy: &Proxy,
    initial_request_method: &HttpMethods,
) -> Policy {
    let proxy = proxy.clone();
    let request_method = Arc::new(Mutex::new(initial_request_method.clone()));

    Policy::custom(move |attempt| {
        let max_redirects_usize = usize::try_from(proxy.http_max_redirects).unwrap();

        // `attempt.previous()` includes the initial request URL, so `len()` is 1 on the first redirect.
        if attempt.previous().len() > max_redirects_usize {
            return attempt.error(DuringRequestInspectionErrors::MaxRedirectsExceeded {
                max_redirects: proxy.http_max_redirects,
            });
        }

        for result in inspect_url_before_request(&proxy, attempt.url()) {
            if let Err(err) = result {
                return attempt.error(err);
            }
        }

        let mut request_method_m = request_method.lock().unwrap();

        match check_is_allowed_http_methods_during_redirect(
            &proxy,
            &request_method_m,
            &attempt.status(),
        ) {
            Ok(changing_to_http_method) => {
                *request_method_m = changing_to_http_method;
            }
            Err(e) => {
                return attempt.error(e);
            }
        }

        attempt.follow()
    })
}
