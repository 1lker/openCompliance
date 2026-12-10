//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::aws_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/aws",
            route_guard::get(Members(ADMINISTER), aws_connector::routes::read),
        )
        .route(
            "/connectors/aws/verify",
            route_guard::post_collecting(Members(ADMINISTER), aws_connector::routes::verify),
        )
        .route(
            "/connectors/aws/runs",
            route_guard::post_collecting(Members(ADMINISTER), aws_connector::routes::run_now),
        )
        .route(
            "/connectors/aws/schedule",
            route_guard::post(
                Members(ADMINISTER),
                aws_connector::routes::configure_schedule,
            ),
        )
}
