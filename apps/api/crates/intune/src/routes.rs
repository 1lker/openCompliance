//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::intune;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/intune",
            route_guard::get(Members(ADMINISTER), intune::routes::read),
        )
        .route(
            "/connectors/intune/runs",
            route_guard::post_collecting(Members(ADMINISTER), intune::routes::run_now),
        )
        .route(
            "/connectors/intune/schedule",
            route_guard::post(Members(ADMINISTER), intune::routes::configure_schedule),
        )
}
