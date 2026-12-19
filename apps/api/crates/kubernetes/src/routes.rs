//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::kubernetes;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/kubernetes",
            route_guard::get(Members(ADMINISTER), kubernetes::routes::read),
        )
        .route(
            "/connectors/kubernetes/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), kubernetes::routes::run_now),
        )
        .route(
            "/connectors/kubernetes/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                kubernetes::routes::configure_schedule,
            ),
        )
}
