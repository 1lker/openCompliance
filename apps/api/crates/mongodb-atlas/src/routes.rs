//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::mongodb_atlas_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/mongodb-atlas",
            route_guard::get(Members(ADMINISTER), mongodb_atlas_connector::routes::read),
        )
        .route(
            "/connectors/mongodb-atlas/connect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                mongodb_atlas_connector::routes::connect,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/verify",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                mongodb_atlas_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                mongodb_atlas_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                mongodb_atlas_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/disconnect",
            route_guard::post(
                DirectMembers(ADMINISTER),
                mongodb_atlas_connector::routes::disconnect,
            ),
        )
}
