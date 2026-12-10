//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::digitalocean_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/digitalocean",
            route_guard::get(Members(ADMINISTER), digitalocean_connector::routes::read),
        )
        .route(
            "/connectors/digitalocean/connect",
            route_guard::post_collecting(
                Members(ADMINISTER),
                digitalocean_connector::routes::connect,
            ),
        )
        .route(
            "/connectors/digitalocean/verify",
            route_guard::post_collecting(
                Members(ADMINISTER),
                digitalocean_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/digitalocean/runs",
            route_guard::post_collecting(
                Members(ADMINISTER),
                digitalocean_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/digitalocean/schedule",
            route_guard::post(
                Members(ADMINISTER),
                digitalocean_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/digitalocean/disconnect",
            route_guard::post(
                Members(ADMINISTER),
                digitalocean_connector::routes::disconnect,
            ),
        )
}
