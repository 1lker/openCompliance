//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::jumpcloud_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/jumpcloud",
            route_guard::get(Members(ADMINISTER), jumpcloud_connector::routes::read),
        )
        .route(
            "/connectors/jumpcloud/connect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                jumpcloud_connector::routes::connect,
            ),
        )
        .route(
            "/connectors/jumpcloud/verify",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                jumpcloud_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/jumpcloud/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                jumpcloud_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/jumpcloud/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                jumpcloud_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/jumpcloud/disconnect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                jumpcloud_connector::routes::disconnect,
            ),
        )
}
