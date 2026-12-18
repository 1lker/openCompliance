//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::auth0;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/auth0",
            route_guard::get(Members(ADMINISTER), auth0::routes::read),
        )
        .route(
            "/connectors/auth0/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), auth0::routes::run_now),
        )
        .route(
            "/connectors/auth0/schedule",
            route_guard::post(DirectMembers(ADMINISTER), auth0::routes::configure_schedule),
        )
}
