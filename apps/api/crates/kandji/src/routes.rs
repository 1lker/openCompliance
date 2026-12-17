//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::kandji;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/kandji",
            route_guard::get(Members(ADMINISTER), kandji::routes::read),
        )
        .route(
            "/connectors/kandji/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), kandji::routes::run_now),
        )
        .route(
            "/connectors/kandji/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                kandji::routes::configure_schedule,
            ),
        )
}
