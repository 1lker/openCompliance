//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::doppler;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/doppler",
            route_guard::get(Members(ADMINISTER), doppler::routes::read),
        )
        .route(
            "/connectors/doppler/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), doppler::routes::run_now),
        )
        .route(
            "/connectors/doppler/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                doppler::routes::configure_schedule,
            ),
        )
}
