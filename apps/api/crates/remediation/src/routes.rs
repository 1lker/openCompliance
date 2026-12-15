//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{
    self, ASSIGNED_WORK, ApiRoutes, MANAGE_PROGRAM, OWN_CONTROLS,
};

use crate::{control_register, remediation_tasks};

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/remediations",
            route_guard::get(Members(ASSIGNED_WORK), remediation_tasks::list)
                .post(Members(MANAGE_PROGRAM), remediation_tasks::assign)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/remediations/due-dates",
            route_guard::get(Members(MANAGE_PROGRAM), remediation_tasks::due_dates),
        )
        .route(
            "/remediations/{id}",
            route_guard::get(Members(ASSIGNED_WORK), remediation_tasks::read),
        )
        .route(
            "/remediations/{id}/documents",
            route_guard::post(Members(ASSIGNED_WORK), remediation_tasks::upload),
        )
        .route(
            "/remediations/{id}/fix",
            route_guard::post(Members(ASSIGNED_WORK), remediation_tasks::fix)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/{id}/verify",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/{id}/send-back",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::send_back)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/remediations/{id}/close",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::close)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/work-items/ad-hoc",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::ad_hoc::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/work-items/ad-hoc/{id}",
            route_guard::get(Members(ASSIGNED_WORK), remediation_tasks::ad_hoc::read)
                .put(Members(MANAGE_PROGRAM), remediation_tasks::ad_hoc::update)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/work-items/ad-hoc/{id}/complete",
            route_guard::post(Members(ASSIGNED_WORK), remediation_tasks::ad_hoc::complete)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/work-items/ad-hoc/{id}/not-relevant",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                remediation_tasks::ad_hoc::not_relevant,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/reviews",
            route_guard::get(Members(OWN_CONTROLS), control_register::reviews::list)
                .post(
                    Members(OWN_CONTROLS),
                    remediation_tasks::control_reviews::record,
                )
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
}
