//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::personio;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/personio",
            route_guard::get(Members(ADMINISTER), personio::routes::read),
        )
        .route(
            "/connectors/personio/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), personio::routes::run_now),
        )
        .route(
            "/connectors/personio/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                personio::routes::configure_schedule,
            ),
        )
}
