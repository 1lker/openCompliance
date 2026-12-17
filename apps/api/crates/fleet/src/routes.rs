//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::fleet;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/fleet",
            route_guard::get(Members(ADMINISTER), fleet::routes::read),
        )
        .route(
            "/connectors/fleet/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), fleet::routes::run_now),
        )
        .route(
            "/connectors/fleet/schedule",
            route_guard::post(DirectMembers(ADMINISTER), fleet::routes::configure_schedule),
        )
}
