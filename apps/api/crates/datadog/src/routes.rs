//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::datadog;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/datadog",
            route_guard::get(Members(ADMINISTER), datadog::routes::read),
        )
        .route(
            "/connectors/datadog/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), datadog::routes::run_now),
        )
        .route(
            "/connectors/datadog/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                datadog::routes::configure_schedule,
            ),
        )
}
