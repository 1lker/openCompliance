//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members, Public};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::slack_connector;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/slack",
            route_guard::get(Members(ADMINISTER), slack_connector::routes::read),
        )
        .route(
            "/connectors/slack/start",
            route_guard::post_collecting(DirectMembers(ADMINISTER), slack_connector::routes::start),
        )
        .route(
            "/connectors/slack/callback",
            route_guard::get(
                Public("Slack returns the browser here; the next step re-checks the session"),
                slack_connector::routes::callback,
            ),
        )
        .route(
            "/connectors/slack/complete",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                slack_connector::routes::complete,
            )
            .presenting_refusals(slack_connector::routes::install_not_allowed)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/connectors/slack/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                slack_connector::routes::reschedule,
            ),
        )
        .route(
            "/connectors/slack/verify",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                slack_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/slack/run",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                slack_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/slack/disconnect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                slack_connector::routes::disconnect,
            ),
        )
}
