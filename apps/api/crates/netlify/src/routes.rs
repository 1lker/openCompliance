//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::netlify;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/netlify",
            route_guard::get(Members(ADMINISTER), netlify::routes::read),
        )
        .route(
            "/connectors/netlify/runs",
            route_guard::post_collecting(Members(ADMINISTER), netlify::routes::run_now),
        )
        .route(
            "/connectors/netlify/schedule",
            route_guard::post(Members(ADMINISTER), netlify::routes::configure_schedule),
        )
}
