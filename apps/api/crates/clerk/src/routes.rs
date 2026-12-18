//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::clerk;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/clerk",
            route_guard::get(Members(ADMINISTER), clerk::routes::read),
        )
        .route(
            "/connectors/clerk/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), clerk::routes::run_now),
        )
        .route(
            "/connectors/clerk/schedule",
            route_guard::post(DirectMembers(ADMINISTER), clerk::routes::configure_schedule),
        )
}
