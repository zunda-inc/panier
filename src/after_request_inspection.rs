use crate::config_file::Proxy;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum AfterRequestInspectionErrors {
    #[error("Response code {code} is not allowed")]
    NotAllowedResponseCode { code: u16 },
}

pub fn check_is_allowed_response_code(
    proxy: &Proxy,
    response_code: u16,
) -> Result<(), AfterRequestInspectionErrors> {
    let allow_response_codes = &proxy.http_response_allow_status_codes;
    let deny_response_codes = &proxy.http_response_deny_status_codes;

    match deny_response_codes {
        Some(deny_response_codes) => {
            if deny_response_codes.contains(&response_code) {
                return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
                    code: response_code,
                });
            }
        }
        None => {}
    }

    match allow_response_codes {
        Some(allow_response_codes) => {
            if !allow_response_codes.contains(&response_code) {
                return Err(AfterRequestInspectionErrors::NotAllowedResponseCode {
                    code: response_code,
                });
            }
        }
        None => {}
    }

    Ok(())
}
