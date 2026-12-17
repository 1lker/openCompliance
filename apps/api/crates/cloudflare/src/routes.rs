//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::cloudflare;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/cloudflare",
            route_guard::get(Members(ADMINISTER), cloudflare::routes::read),
        )
        .route(
            "/connectors/cloudflare/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), cloudflare::routes::run_now),
        )
        .route(
            "/connectors/cloudflare/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                cloudflare::routes::configure_schedule,
            ),
        )
}
