//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::{bamboohr, deel, people_joins, rippling};

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/rippling",
            route_guard::get(Members(ADMINISTER), rippling::routes::read),
        )
        .route(
            "/connectors/rippling/joiners-and-leavers",
            route_guard::get(Members(ADMINISTER), rippling::routes::joiners_and_leavers),
        )
        .route(
            "/connectors/rippling/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), rippling::routes::run_now),
        )
        .route(
            "/connectors/rippling/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                rippling::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/bamboohr",
            route_guard::get(Members(ADMINISTER), bamboohr::routes::read),
        )
        .route(
            "/connectors/bamboohr/joiners-and-leavers",
            route_guard::get(Members(ADMINISTER), bamboohr::routes::joiners_and_leavers),
        )
        .route(
            "/connectors/bamboohr/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), bamboohr::routes::run_now),
        )
        .route(
            "/connectors/bamboohr/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                bamboohr::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/deel",
            route_guard::get(Members(ADMINISTER), deel::routes::read),
        )
        .route(
            "/connectors/deel/joiners-and-leavers",
            route_guard::get(Members(ADMINISTER), deel::routes::joiners_and_leavers),
        )
        .route(
            "/connectors/deel/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), deel::routes::run_now),
        )
        .route(
            "/connectors/deel/schedule",
            route_guard::post(DirectMembers(ADMINISTER), deel::routes::configure_schedule),
        )
        .route(
            "/people-joins",
            route_guard::get(Members(ADMINISTER), people_joins::routes::status),
        )
        .route(
            "/people-joins/screening-imports",
            route_guard::post(
                DirectMembers(ADMINISTER),
                people_joins::routes::import_screening,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_3M)),
        )
        .route(
            "/people-joins/training-imports",
            route_guard::post(
                DirectMembers(ADMINISTER),
                people_joins::routes::import_training,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_3M)),
        )
        .route(
            "/people-joins/runs",
            route_guard::post(DirectMembers(ADMINISTER), people_joins::routes::run_checks)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/people-joins/runs/{id}",
            route_guard::get(Members(ADMINISTER), people_joins::routes::read_run),
        )
}
