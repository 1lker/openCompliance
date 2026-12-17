//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::gitlab;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/gitlab",
            route_guard::get(Members(ADMINISTER), gitlab::routes::read),
        )
        .route(
            "/connectors/gitlab/connect",
            route_guard::post_collecting(DirectMembers(ADMINISTER), gitlab::routes::connect),
        )
        .route(
            "/connectors/gitlab/disconnect",
            route_guard::post(DirectMembers(ADMINISTER), gitlab::routes::disconnect),
        )
        .route(
            "/connectors/gitlab/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), gitlab::routes::run_now),
        )
        .route(
            "/connectors/gitlab/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                gitlab::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/gitlab/projects/{projectId}",
            route_guard::post_collecting(DirectMembers(ADMINISTER), gitlab::routes::decide_project),
        )
        .route(
            "/connectors/gitlab/retrospective-approvals",
            route_guard::post(
                DirectMembers(ADMINISTER),
                gitlab::routes::record_retrospective_approval,
            ),
        )
}
