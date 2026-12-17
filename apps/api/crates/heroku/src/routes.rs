//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::heroku_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/heroku",
            route_guard::get(Members(ADMINISTER), heroku_connector::routes::read),
        )
        .route(
            "/connectors/heroku/connect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                heroku_connector::routes::connect,
            ),
        )
        .route(
            "/connectors/heroku/verify",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                heroku_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/heroku/runs",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                heroku_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/heroku/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                heroku_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/heroku/disconnect",
            route_guard::post(
                DirectMembers(ADMINISTER),
                heroku_connector::routes::disconnect,
            ),
        )
}
