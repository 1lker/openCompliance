//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::bitbucket;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/bitbucket",
            route_guard::get(Members(ADMINISTER), bitbucket::routes::read),
        )
        .route(
            "/connectors/bitbucket/connect",
            route_guard::post_collecting(DirectMembers(ADMINISTER), bitbucket::routes::connect),
        )
        .route(
            "/connectors/bitbucket/disconnect",
            route_guard::post(DirectMembers(ADMINISTER), bitbucket::routes::disconnect),
        )
        .route(
            "/connectors/bitbucket/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), bitbucket::routes::run_now),
        )
        .route(
            "/connectors/bitbucket/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                bitbucket::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/bitbucket/repositories/{repositoryUuid}",
            route_guard::post(
                DirectMembers(ADMINISTER),
                bitbucket::routes::decide_repository,
            ),
        )
        .route(
            "/connectors/bitbucket/retrospective-approvals",
            route_guard::post(
                DirectMembers(ADMINISTER),
                bitbucket::routes::record_retrospective_approval,
            ),
        )
        .route(
            "/connectors/bitbucket/manual-evidence",
            route_guard::post(
                DirectMembers(ADMINISTER),
                bitbucket::routes::record_manual_evidence,
            ),
        )
}
