//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::pagerduty_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/pagerduty",
            route_guard::get(Members(ADMINISTER), pagerduty_connector::routes::read),
        )
        .route(
            "/connectors/pagerduty/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                pagerduty_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/pagerduty/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                pagerduty_connector::routes::configure_schedule,
            ),
        )
}
