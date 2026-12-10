//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::{bamboohr, deel, rippling};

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
            route_guard::post_collecting(Members(ADMINISTER), rippling::routes::run_now),
        )
        .route(
            "/connectors/rippling/schedule",
            route_guard::post(Members(ADMINISTER), rippling::routes::configure_schedule),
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
            route_guard::post_collecting(Members(ADMINISTER), bamboohr::routes::run_now),
        )
        .route(
            "/connectors/bamboohr/schedule",
            route_guard::post(Members(ADMINISTER), bamboohr::routes::configure_schedule),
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
            route_guard::post_collecting(Members(ADMINISTER), deel::routes::run_now),
        )
        .route(
            "/connectors/deel/schedule",
            route_guard::post(Members(ADMINISTER), deel::routes::configure_schedule),
        )
}
