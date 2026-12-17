//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::netlify;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/netlify",
            route_guard::get(Members(ADMINISTER), netlify::routes::read),
        )
        .route(
            "/connectors/netlify/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), netlify::routes::run_now),
        )
        .route(
            "/connectors/netlify/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                netlify::routes::configure_schedule,
            ),
        )
}
