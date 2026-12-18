//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::tailscale;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/tailscale",
            route_guard::get(Members(ADMINISTER), tailscale::routes::read),
        )
        .route(
            "/connectors/tailscale/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), tailscale::routes::run_now),
        )
        .route(
            "/connectors/tailscale/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                tailscale::routes::configure_schedule,
            ),
        )
}
