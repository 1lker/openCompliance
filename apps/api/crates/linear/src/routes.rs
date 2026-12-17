//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::linear;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/linear",
            route_guard::get(Members(ADMINISTER), linear::routes::read),
        )
        .route(
            "/connectors/linear/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), linear::routes::run_now),
        )
        .route(
            "/connectors/linear/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                linear::routes::configure_schedule,
            ),
        )
}
