//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::notion;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/notion",
            route_guard::get(Members(ADMINISTER), notion::routes::read),
        )
        .route(
            "/connectors/notion/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), notion::routes::run_now),
        )
        .route(
            "/connectors/notion/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                notion::routes::configure_schedule,
            ),
        )
}
