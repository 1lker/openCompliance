//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::microsoft_defender_endpoint;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/microsoft-defender-endpoint",
            route_guard::get(
                Members(ADMINISTER),
                microsoft_defender_endpoint::routes::read,
            ),
        )
        .route(
            "/connectors/microsoft-defender-endpoint/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                microsoft_defender_endpoint::routes::run_now,
            ),
        )
        .route(
            "/connectors/microsoft-defender-endpoint/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                microsoft_defender_endpoint::routes::configure_schedule,
            ),
        )
}
