//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::crowdstrike_falcon;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/crowdstrike-falcon",
            route_guard::get(Members(ADMINISTER), crowdstrike_falcon::routes::read),
        )
        .route(
            "/connectors/crowdstrike-falcon/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                crowdstrike_falcon::routes::run_now,
            ),
        )
        .route(
            "/connectors/crowdstrike-falcon/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                crowdstrike_falcon::routes::configure_schedule,
            ),
        )
}
