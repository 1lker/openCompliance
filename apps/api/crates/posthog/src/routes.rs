//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::posthog;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/posthog",
            route_guard::get(Members(ADMINISTER), posthog::routes::read),
        )
        .route(
            "/connectors/posthog/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), posthog::routes::run_now),
        )
        .route(
            "/connectors/posthog/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                posthog::routes::configure_schedule,
            ),
        )
}
