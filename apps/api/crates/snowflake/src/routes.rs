//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::snowflake;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/snowflake",
            route_guard::get(Members(ADMINISTER), snowflake::routes::read),
        )
        .route(
            "/connectors/snowflake/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), snowflake::routes::run_now),
        )
        .route(
            "/connectors/snowflake/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                snowflake::routes::configure_schedule,
            ),
        )
}
