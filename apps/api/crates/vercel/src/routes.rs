//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::vercel;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/vercel",
            route_guard::get(Members(ADMINISTER), vercel::routes::read),
        )
        .route(
            "/connectors/vercel/runs",
            route_guard::post_collecting(Members(ADMINISTER), vercel::routes::run_now),
        )
        .route(
            "/connectors/vercel/schedule",
            route_guard::post(Members(ADMINISTER), vercel::routes::configure_schedule),
        )
}
