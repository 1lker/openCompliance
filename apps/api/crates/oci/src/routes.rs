//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::oci;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/oci",
            route_guard::get(Members(ADMINISTER), oci::routes::read),
        )
        .route(
            "/connectors/oci/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), oci::routes::run_now),
        )
        .route(
            "/connectors/oci/schedule",
            route_guard::post(DirectMembers(ADMINISTER), oci::routes::configure_schedule),
        )
}
