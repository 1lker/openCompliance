//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::jamf_pro;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/jamf-pro",
            route_guard::get(Members(ADMINISTER), jamf_pro::routes::read),
        )
        .route(
            "/connectors/jamf-pro/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), jamf_pro::routes::run_now),
        )
        .route(
            "/connectors/jamf-pro/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                jamf_pro::routes::configure_schedule,
            ),
        )
}
