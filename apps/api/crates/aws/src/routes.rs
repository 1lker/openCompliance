//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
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
            route_guard::post_collecting(DirectMembers(ADMINISTER), aws_connector::routes::verify),
        )
        .route(
            "/connectors/aws/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), aws_connector::routes::run_now),
        )
        .route(
            "/connectors/aws/accounts",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                aws_connector::routes::add_account,
            ),
        )
        .route(
            "/connectors/aws/accounts/{accountId}/remove",
            route_guard::post(
                DirectMembers(ADMINISTER),
                aws_connector::routes::remove_account,
            ),
        )
        .route(
            "/connectors/aws/organization/accounts/find",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                aws_connector::organization::find_accounts,
            ),
        )
        .route(
            "/connectors/aws/organization/accounts",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                aws_connector::organization::add_accounts,
            ),
        )
        .route(
            "/connectors/aws/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                aws_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/aws/inspector-feed",
            route_guard::post(
                DirectMembers(ADMINISTER),
                aws_connector::routes::set_inspector_feed,
            ),
        )
}
