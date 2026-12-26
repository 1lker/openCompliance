//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{
    self, ADMINISTER, ADMINISTER_OR_MANAGE_PROGRAM, ApiRoutes, MANAGE_PROGRAM,
};

use crate::{
    github_remediation, github_repositories, github_routes, github_schedule, github_tests,
};

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/github",
            route_guard::get(Members(ADMINISTER), github_routes::status),
        )
        .route(
            "/connectors/github/coverage",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                github_routes::coverage::read,
            ),
        )
        .route(
            "/connectors/github/verify",
            route_guard::post_collecting(DirectMembers(ADMINISTER), github_routes::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/repositories",
            route_guard::get(Members(ADMINISTER), github_repositories::routes::list),
        )
        .route(
            "/connectors/github/repositories/verify",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                github_repositories::routes::verify,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/repositories/decisions",
            route_guard::post(
                DirectMembers(ADMINISTER),
                github_repositories::routes::decisions,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/connectors/github/tests",
            route_guard::get(Members(ADMINISTER), github_tests::routes::list),
        )
        .route(
            "/connectors/github/tests/run",
            route_guard::post_collecting(DirectMembers(ADMINISTER), github_tests::routes::run_now)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/dependabot-feed",
            route_guard::post(
                DirectMembers(ADMINISTER),
                github_tests::routes::set_dependabot_feed,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/app-manifest",
            route_guard::get(Members(ADMINISTER), github_tests::manifest::read),
        )
        .route(
            "/connectors/github/app-manifest/conversions",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                github_tests::manifest::convert,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/app-installations",
            route_guard::post(
                DirectMembers(ADMINISTER),
                github_tests::manifest::installations,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/capture",
            route_guard::post_collecting(DirectMembers(ADMINISTER), github_routes::capture)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/retrospective-approvals",
            route_guard::get(Members(ADMINISTER), github_routes::retrospective::list)
                .post_collecting(
                    DirectMembers(ADMINISTER),
                    github_routes::retrospective::record,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/connectors/github/window",
            route_guard::post_collecting(DirectMembers(ADMINISTER), github_routes::capture_window)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/schedule",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                github_schedule::history,
            )
            .post_collecting(DirectMembers(ADMINISTER), github_schedule::configure)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/github",
            route_guard::get(Members(MANAGE_PROGRAM), github_remediation::history)
                .post(Members(MANAGE_PROGRAM), github_remediation::assign)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/github/{id}/verify",
            route_guard::post_collecting(Members(MANAGE_PROGRAM), github_remediation::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}
