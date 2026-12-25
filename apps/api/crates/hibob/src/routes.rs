//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::hibob;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/hibob",
            route_guard::get(Members(ADMINISTER), hibob::routes::read),
        )
        .route(
            "/connectors/hibob/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), hibob::routes::run_now),
        )
        .route(
            "/connectors/hibob/schedule",
            route_guard::post(DirectMembers(ADMINISTER), hibob::routes::configure_schedule),
        )
}
