use crate::before_request_inspection::inspect_url_before_request;
use crate::config_file::Proxy;
use crate::during_request_inspection::DuringRequestInspectionErrors;
use reqwest::redirect::Policy;

pub fn build_reqwest_redirect_policy(proxy: &Proxy) -> Policy {
    let proxy = proxy.clone();

    Policy::custom(move |attempt| {
        if let Some(max_redirects) = proxy.http_max_redirects {
            let max_redirects_usize = usize::try_from(max_redirects).unwrap();

            // `attempt.previous()` includes the initial request URL, so `len()` is 1 on the first redirect.
            if attempt.previous().len() > max_redirects_usize {
                return attempt.error(DuringRequestInspectionErrors::MaxRedirectsExceeded {
                    max_redirects,
                });
            }
        }

        for result in inspect_url_before_request(&proxy, attempt.url()) {
            if let Err(err) = result {
                return attempt.error(err);
            }
        }

        attempt.follow()
    })
}
