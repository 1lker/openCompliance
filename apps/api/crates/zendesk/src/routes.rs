//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::zendesk;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/zendesk",
            route_guard::get(Members(ADMINISTER), zendesk::routes::read),
        )
        .route(
            "/connectors/zendesk/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), zendesk::routes::run_now),
        )
        .route(
            "/connectors/zendesk/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                zendesk::routes::configure_schedule,
            ),
        )
}
