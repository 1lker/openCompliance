//! Route registrations for dated user access reviews and the list of accounts they read.

use axum::extract::DefaultBodyLimit;
use open_compliance_connectors::connector_inventory::accounts::Registry;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ANY_INTERNAL_MEMBER, ApiRoutes, MANAGE_PROGRAM};

use crate::{access_reviews, system_accounts};

pub(super) fn routes(registry: Registry) -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/access-reviews",
            route_guard::get(Members(ANY_INTERNAL_MEMBER), access_reviews::list)
                .post(Members(MANAGE_PROGRAM), access_reviews::start)
                .layer(axum::Extension(registry))
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/access-reviews/sources",
            route_guard::get(Members(MANAGE_PROGRAM), access_reviews::sources)
                .layer(axum::Extension(registry)),
        )
        .route(
            "/program/accounts",
            route_guard::get(Members(MANAGE_PROGRAM), system_accounts::list)
                .layer(axum::Extension(registry)),
        )
        .route(
            "/program/accounts/history",
            route_guard::get(Members(MANAGE_PROGRAM), system_accounts::history::list),
        )
        .route(
            "/program/accounts/history/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), system_accounts::history::read),
        )
        .route(
            "/access-reviews/schedules",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                access_reviews::schedule::list_schedules,
            ),
        )
        .route(
            "/access-reviews/schedules/{id}/stop",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                access_reviews::schedule::stop_schedule,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/access-reviews/{id}",
            route_guard::get(Members(ANY_INTERNAL_MEMBER), access_reviews::read),
        )
        .route(
            "/access-reviews/{id}/decisions",
            route_guard::post(Members(ANY_INTERNAL_MEMBER), access_reviews::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/access-reviews/{id}/decisions/keep",
            route_guard::post(Members(ANY_INTERNAL_MEMBER), access_reviews::keep::keep)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/access-reviews/{id}/decisions/several",
            route_guard::post(Members(ANY_INTERNAL_MEMBER), access_reviews::keep::several)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/access-reviews/{id}/removals",
            route_guard::post(Members(ANY_INTERNAL_MEMBER), access_reviews::record_removal)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/access-reviews/{id}/changes",
            route_guard::post(Members(ANY_INTERNAL_MEMBER), access_reviews::record_change)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/access-reviews/{id}/export",
            route_guard::post(Members(ANY_INTERNAL_MEMBER), access_reviews::export)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/access-reviews/{id}/evidence",
            route_guard::post(Members(MANAGE_PROGRAM), access_reviews::evidence::add)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/access-reviews/{id}/sign-off",
            route_guard::post(Members(MANAGE_PROGRAM), access_reviews::sign_off)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
}
