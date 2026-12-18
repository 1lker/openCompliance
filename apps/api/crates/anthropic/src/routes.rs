//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::anthropic;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/anthropic",
            route_guard::get(Members(ADMINISTER), anthropic::routes::read),
        )
        .route(
            "/connectors/anthropic/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), anthropic::routes::run_now),
        )
        .route(
            "/connectors/anthropic/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                anthropic::routes::configure_schedule,
            ),
        )
}
