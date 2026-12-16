//! Route registrations for the HIPAA security risk assessment, open to the people who manage the
//! risk register.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ApiRoutes, MANAGE_PROGRAM};

use crate::hipaa_sra;

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/hipaa-sra/catalogue",
            route_guard::get(Members(MANAGE_PROGRAM), hipaa_sra::read_catalogue),
        )
        .route(
            "/hipaa-sra/assessments",
            route_guard::get(Members(MANAGE_PROGRAM), hipaa_sra::list)
                .post(Members(MANAGE_PROGRAM), hipaa_sra::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/hipaa-sra/assessments/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), hipaa_sra::read),
        )
        .route(
            "/hipaa-sra/assessments/{id}/safeguards/{safeguardId}",
            route_guard::put(Members(MANAGE_PROGRAM), hipaa_sra::answer_safeguard)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/hipaa-sra/assessments/{id}/threats/{threatKey}",
            route_guard::put(Members(MANAGE_PROGRAM), hipaa_sra::rate_threat)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/hipaa-sra/assessments/{id}/threats/{threatKey}/risk",
            route_guard::put(Members(MANAGE_PROGRAM), hipaa_sra::link_risk)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/hipaa-sra/assessments/{id}/complete",
            route_guard::post(Members(MANAGE_PROGRAM), hipaa_sra::complete)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/hipaa-sra/assessments/{id}/versions",
            route_guard::post(Members(MANAGE_PROGRAM), hipaa_sra::start_version)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/hipaa-sra/assessments/{id}/versions/{version}",
            route_guard::get(Members(MANAGE_PROGRAM), hipaa_sra::read_version),
        )
        .route(
            "/hipaa-sra/assessments/{id}/versions/{version}/export",
            route_guard::get(Members(MANAGE_PROGRAM), hipaa_sra::export),
        )
}
