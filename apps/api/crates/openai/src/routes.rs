//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::openai;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/openai",
            route_guard::get(Members(ADMINISTER), openai::routes::read),
        )
        .route(
            "/connectors/openai/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), openai::routes::run_now),
        )
        .route(
            "/connectors/openai/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                openai::routes::configure_schedule,
            ),
        )
}
