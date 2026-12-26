//! Route registrations for the People register and trainings.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{Members, MembersRecordingRefusals};
use open_compliance_core::route_guard::{self, ANY_MEMBER, ApiRoutes, MANAGE_PROGRAM};

use crate::{devices, new_hires, offboarding, people_register, people_source, training};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/program/people",
            route_guard::get(Members(MANAGE_PROGRAM), people_register::list),
        )
        .route(
            "/program/people/org-chart",
            route_guard::get(Members(MANAGE_PROGRAM), people_register::org_chart),
        )
        .route(
            "/program/people/{id}/training-records",
            route_guard::get(Members(MANAGE_PROGRAM), people_register::training_records),
        )
        .route(
            "/program/people/{id}/manager",
            route_guard::put(Members(MANAGE_PROGRAM), people_register::set_manager)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/people/{id}/details",
            route_guard::put(Members(MANAGE_PROGRAM), people_register::details::correct)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/program/people/{id}/departure/undo",
            route_guard::post(Members(MANAGE_PROGRAM), people_register::departures::undo)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/people/{id}/departure/return",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                people_register::departures::record_return,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/people-source",
            route_guard::get(Members(MANAGE_PROGRAM), people_source::read)
                .put_collecting(Members(MANAGE_PROGRAM), people_source::choose)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/people-source/by-hand",
            route_guard::put(Members(MANAGE_PROGRAM), people_source::confirm_by_hand)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/program/people-source/by-hand/withdraw",
            route_guard::post(Members(MANAGE_PROGRAM), people_source::withdraw_by_hand)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/people-source/read",
            route_guard::post_collecting(Members(MANAGE_PROGRAM), people_source::read_now)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/people-source/accounts",
            route_guard::get(Members(MANAGE_PROGRAM), people_source::accounts),
        )
        .route(
            "/program/people-source/decisions",
            route_guard::post(Members(MANAGE_PROGRAM), people_source::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/program/devices",
            route_guard::get(Members(MANAGE_PROGRAM), devices::list),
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
            route_guard::post(
                MembersRecordingRefusals(MANAGE_PROGRAM),
                training::upload_material,
            ),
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
            "/program/offboarding",
            route_guard::get(Members(MANAGE_PROGRAM), offboarding::list),
        )
        .route(
            "/program/offboarding/export",
            route_guard::get(Members(MANAGE_PROGRAM), offboarding::export),
        )
        .route(
            "/program/offboarding/settings",
            route_guard::put(Members(MANAGE_PROGRAM), offboarding::update_settings)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/offboarding/systems",
            route_guard::post(Members(MANAGE_PROGRAM), offboarding::create_system)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/offboarding/systems/{id}/archive",
            route_guard::post(Members(MANAGE_PROGRAM), offboarding::archive_system)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/offboarding/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), offboarding::detail),
        )
        .route(
            "/program/offboarding/{id}/vendors",
            route_guard::get(Members(MANAGE_PROGRAM), offboarding::vendors::offered)
                .post(Members(MANAGE_PROGRAM), offboarding::vendors::add)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/program/offboarding/{id}/vendors/{vendor_id}/remove",
            route_guard::post(Members(MANAGE_PROGRAM), offboarding::vendors::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/offboarding/{id}/confirmations",
            route_guard::post(Members(MANAGE_PROGRAM), offboarding::confirm)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/offboarding/{id}/confirmations/{confirmation_id}/withdraw",
            route_guard::post(Members(MANAGE_PROGRAM), offboarding::withdraw)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/new-hires",
            route_guard::get(Members(MANAGE_PROGRAM), new_hires::list)
                .post(Members(MANAGE_PROGRAM), new_hires::add)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/new-hires/export",
            route_guard::get(Members(MANAGE_PROGRAM), new_hires::export),
        )
        .route(
            "/program/new-hires/recorded-steps/{step}",
            route_guard::put(Members(MANAGE_PROGRAM), new_hires::update_recorded_step)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/new-hires/steps",
            route_guard::post(Members(MANAGE_PROGRAM), new_hires::create_step)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/new-hires/steps/{id}/owner",
            route_guard::put(Members(MANAGE_PROGRAM), new_hires::assign_step)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/new-hires/steps/{id}/archive",
            route_guard::post(Members(MANAGE_PROGRAM), new_hires::archive_step)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/new-hires/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), new_hires::detail),
        )
        .route(
            "/program/new-hires/{id}/dismiss",
            route_guard::post(Members(MANAGE_PROGRAM), new_hires::dismiss)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/new-hires/{id}/confirmations",
            route_guard::post(Members(MANAGE_PROGRAM), new_hires::confirm)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/new-hires/{id}/confirmations/{confirmation_id}/withdraw",
            route_guard::post(Members(MANAGE_PROGRAM), new_hires::withdraw)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/devices/mine",
            route_guard::get(Members(ANY_MEMBER), devices::list_mine),
        )
        .route(
            "/devices/mine/statement",
            route_guard::put(
                Members(devices::statements::STAFF),
                devices::statements::state_own,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/program/device-statements",
            route_guard::get(Members(MANAGE_PROGRAM), devices::statements::list),
        )
        .route(
            "/program/device-statements/asking",
            route_guard::put(Members(MANAGE_PROGRAM), devices::statements::ask)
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
            "/trainings/{id}/answers",
            route_guard::post(Members(ANY_MEMBER), training::questions::answer_mine)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/trainings/{id}/complete",
            route_guard::post(Members(ANY_MEMBER), training::complete_mine)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}
