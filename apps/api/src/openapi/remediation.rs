//! OpenAPI paths for remediation tasks and control reviews.

use utoipa::OpenApi;

use crate::remediation_tasks;

#[derive(OpenApi)]
#[openapi(
    paths(
        remediation_tasks::list,
        remediation_tasks::assign,
        remediation_tasks::fix,
        remediation_tasks::verify,
        remediation_tasks::send_back,
        remediation_tasks::read,
        remediation_tasks::upload,
        remediation_tasks::due_dates,
        remediation_tasks::close,
        remediation_tasks::control_reviews::record
    )
)]
pub(super) struct RemediationApi;
