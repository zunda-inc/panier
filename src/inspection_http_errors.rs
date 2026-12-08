use crate::before_request_inspection::BeforeRequestInspectionErrors;
use axum::response::Response;

pub fn map_before_request_inspection_results_when_error(
    results: &Vec<Result<(), BeforeRequestInspectionErrors>>,
) -> Result<(), Response> {

}
