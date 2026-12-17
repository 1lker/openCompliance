//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::jira;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/jira",
            route_guard::get(Members(ADMINISTER), jira::routes::read),
        )
        .route(
            "/connectors/jira/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), jira::routes::run_now),
        )
        .route(
            "/connectors/jira/schedule",
            route_guard::post(DirectMembers(ADMINISTER), jira::routes::configure_schedule),
        )
}
