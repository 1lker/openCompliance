//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::confluence;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/confluence",
            route_guard::get(Members(ADMINISTER), confluence::routes::read),
        )
        .route(
            "/connectors/confluence/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), confluence::routes::run_now),
        )
        .route(
            "/connectors/confluence/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                confluence::routes::configure_schedule,
            ),
        )
}
