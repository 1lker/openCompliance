//! Route registrations for the People register and trainings.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ANY_MEMBER, ApiRoutes, MANAGE_PROGRAM};

use crate::{people_register, training};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/program/people",
            route_guard::get(Members(MANAGE_PROGRAM), people_register::list),
        )
        .route(
            "/program/trainings",
            route_guard::get(Members(MANAGE_PROGRAM), training::list)
                .post(Members(MANAGE_PROGRAM), training::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/program/trainings/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), training::detail)
                .put(Members(MANAGE_PROGRAM), training::update)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/program/training-files",
            route_guard::post(Members(MANAGE_PROGRAM), training::upload_material),
        )
        .route(
            "/program/trainings/{id}/material",
            route_guard::get(Members(MANAGE_PROGRAM), training::download_material),
        )
        .route(
            "/program/trainings/{id}/archive",
            route_guard::post(Members(MANAGE_PROGRAM), training::archive)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/trainings/{id}/completions",
            route_guard::post(Members(MANAGE_PROGRAM), training::record_completion)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/trainings/{id}/completions/{completion_id}/withdraw",
            route_guard::post(Members(MANAGE_PROGRAM), training::withdraw_completion)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/trainings/mine",
            route_guard::get(Members(ANY_MEMBER), training::list_mine),
        )
        .route(
            "/trainings/{id}/material",
            route_guard::get(Members(ANY_MEMBER), training::download_my_material),
        )
        .route(
            "/trainings/{id}/complete",
            route_guard::post(Members(ANY_MEMBER), training::complete_mine)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}
