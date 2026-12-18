//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members, Public};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::google_routes;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/google-workspace/runs/{id}/export",
            route_guard::post(DirectMembers(ADMINISTER), google_routes::export),
        )
        .route(
            "/connectors/google-workspace/start",
            route_guard::post_collecting(DirectMembers(ADMINISTER), google_routes::start),
        )
        .route(
            "/connectors/google-workspace/callback",
            route_guard::get(
                Public("Google returns the browser here; the next step re-checks the session"),
                google_routes::callback,
            ),
        )
        .route(
            "/connectors/google-workspace/complete",
            route_guard::post_collecting(DirectMembers(ADMINISTER), google_routes::complete)
                .presenting_refusals(google_routes::consent_not_allowed)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/connectors/google-workspace/latest",
            route_guard::get(Members(ADMINISTER), google_routes::latest),
        )
        .route(
            "/connectors/google-workspace/status",
            route_guard::get(Members(ADMINISTER), google_routes::screen::status),
        )
        .route(
            "/connectors/google-workspace/schedule",
            route_guard::put(
                DirectMembers(ADMINISTER),
                google_routes::screen::configure_schedule,
            ),
        )
        .route(
            "/connectors/google-workspace/run",
            route_guard::post(
                DirectMembers(ADMINISTER),
                google_routes::screen::request_run,
            ),
        )
        .route(
            "/connectors/google-workspace/roster/{user_id}",
            route_guard::post(DirectMembers(ADMINISTER), google_routes::screen::decide),
        )
        .route(
            "/connectors/google-workspace/disconnect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                google_routes::screen::disconnect,
            ),
        )
}
