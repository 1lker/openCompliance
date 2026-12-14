//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::sophos_central;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/sophos-central",
            route_guard::get(Members(ADMINISTER), sophos_central::routes::read),
        )
        .route(
            "/connectors/sophos-central/runs",
            route_guard::post_collecting(Members(ADMINISTER), sophos_central::routes::run_now),
        )
        .route(
            "/connectors/sophos-central/schedule",
            route_guard::post(
                Members(ADMINISTER),
                sophos_central::routes::configure_schedule,
            ),
        )
}
