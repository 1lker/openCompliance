//! OpenAPI paths for remediation tasks and control reviews.

use crate::remediation_tasks;

define_openapi! {
    pub(super) struct RemediationApi("remediation");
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
        remediation_tasks::ad_hoc::read,
        remediation_tasks::ad_hoc::create,
        remediation_tasks::ad_hoc::update,
        remediation_tasks::ad_hoc::complete,
        remediation_tasks::ad_hoc::not_relevant,
        remediation_tasks::control_reviews::record
    ),
    components(schemas(remediation_tasks::RemediationListStatus))
}
