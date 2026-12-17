//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::snyk;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/snyk",
            route_guard::get(Members(ADMINISTER), snyk::routes::read),
        )
        .route(
            "/connectors/snyk/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), snyk::routes::run_now),
        )
        .route(
            "/connectors/snyk/schedule",
            route_guard::post(DirectMembers(ADMINISTER), snyk::routes::configure_schedule),
        )
}
