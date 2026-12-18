//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::sentinelone;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/sentinelone",
            route_guard::get(Members(ADMINISTER), sentinelone::routes::read),
        )
        .route(
            "/connectors/sentinelone/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), sentinelone::routes::run_now),
        )
        .route(
            "/connectors/sentinelone/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                sentinelone::routes::configure_schedule,
            ),
        )
}
