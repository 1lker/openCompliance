//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::okta_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/okta",
            route_guard::get(Members(ADMINISTER), okta_connector::routes::read),
        )
        .route(
            "/connectors/okta/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                okta_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/okta/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                okta_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/okta/roster/{userId}",
            route_guard::post(DirectMembers(ADMINISTER), okta_connector::routes::decide),
        )
}
