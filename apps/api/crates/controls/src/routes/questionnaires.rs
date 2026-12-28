//! Route registrations for inbound security questionnaires and the answer library.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ApiRoutes, MANAGE_PROGRAM};

use crate::control_register::starter_controls::import::limit_body;
use crate::security_questionnaires::{self, library, library_import, library_undo};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/security-questionnaires",
            route_guard::get(Members(MANAGE_PROGRAM), security_questionnaires::list)
                .post(Members(MANAGE_PROGRAM), security_questionnaires::create)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(limit_body)),
        )
        .route(
            "/security-questionnaires/preview",
            route_guard::post(Members(MANAGE_PROGRAM), security_questionnaires::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(limit_body)),
        )
        .route(
            "/security-questionnaires/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), security_questionnaires::read),
        )
        .route(
            "/security-questionnaires/{id}/questions/{position}",
            route_guard::put(Members(MANAGE_PROGRAM), security_questionnaires::answer)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/security-questionnaires/{id}/questions/{position}/draft",
            route_guard::post_collecting(
                Members(MANAGE_PROGRAM),
                security_questionnaires::draft::draft,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/security-questionnaires/{id}/suggestions",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                security_questionnaires::suggest::suggest,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/security-questionnaires/{id}/visitor-action",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                security_questionnaires::visitor_action,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/security-questionnaires/{id}/complete",
            route_guard::post(Members(MANAGE_PROGRAM), security_questionnaires::complete)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/security-questionnaires/{id}/export",
            route_guard::get(Members(MANAGE_PROGRAM), security_questionnaires::export),
        )
        .route(
            "/security-questionnaires/{id}/answered-file",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                security_questionnaires::original::download,
            ),
        )
        .route(
            "/questionnaire-answers",
            route_guard::get(Members(MANAGE_PROGRAM), library::list)
                .post(Members(MANAGE_PROGRAM), library::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/questionnaire-answers/import/preview",
            route_guard::post(Members(MANAGE_PROGRAM), library_import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(limit_body)),
        )
        .route(
            "/questionnaire-answers/import",
            route_guard::post(Members(MANAGE_PROGRAM), library_import::import)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(limit_body)),
        )
        .route(
            "/questionnaire-answers/imports/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), library_undo::read)
                .put(Members(MANAGE_PROGRAM), library_undo::correct)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/questionnaire-answers/imports/{id}/undo",
            route_guard::post(Members(MANAGE_PROGRAM), library_undo::undo)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/questionnaire-answers/{id}",
            route_guard::put(Members(MANAGE_PROGRAM), library::revise)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/questionnaire-answers/{id}/archive",
            route_guard::post(Members(MANAGE_PROGRAM), library::archive)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}
