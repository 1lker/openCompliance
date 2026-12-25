//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::terraform;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/terraform",
            route_guard::get(Members(ADMINISTER), terraform::routes::read),
        )
        .route(
            "/connectors/terraform/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), terraform::routes::run_now),
        )
        .route(
            "/connectors/terraform/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                terraform::routes::configure_schedule,
            ),
        )
}
