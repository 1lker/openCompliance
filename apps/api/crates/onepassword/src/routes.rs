//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::onepassword;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/onepassword",
            route_guard::get(Members(ADMINISTER), onepassword::routes::read),
        )
        .route(
            "/connectors/onepassword/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), onepassword::routes::run_now),
        )
        .route(
            "/connectors/onepassword/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                onepassword::routes::configure_schedule,
            ),
        )
}
