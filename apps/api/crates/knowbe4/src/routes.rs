//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::knowbe4;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/knowbe4",
            route_guard::get(Members(ADMINISTER), knowbe4::routes::read),
        )
        .route(
            "/connectors/knowbe4/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), knowbe4::routes::run_now),
        )
        .route(
            "/connectors/knowbe4/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                knowbe4::routes::configure_schedule,
            ),
        )
}
