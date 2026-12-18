//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::sentry;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/sentry",
            route_guard::get(Members(ADMINISTER), sentry::routes::read),
        )
        .route(
            "/connectors/sentry/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), sentry::routes::run_now),
        )
        .route(
            "/connectors/sentry/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                sentry::routes::configure_schedule,
            ),
        )
}
