//! Route registrations for the SOC 2 documents management writes and signs.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, APPROVE, ApiRoutes, MANAGE_PROGRAM, READ_POLICIES};

use crate::soc2_documents;

/// Reads admit approvers as the policy library does: whoever approves a document reads it first.
pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/soc2-documents",
            route_guard::get(Members(READ_POLICIES), soc2_documents::list)
                .post(Members(MANAGE_PROGRAM), soc2_documents::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/soc2-documents/{id}",
            route_guard::get(Members(READ_POLICIES), soc2_documents::read)
                .put(Members(MANAGE_PROGRAM), soc2_documents::revise)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/soc2-documents/{id}/approval",
            route_guard::post(Members(APPROVE), soc2_documents::approve)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/soc2-documents/{id}/signed-copies",
            route_guard::post(Members(MANAGE_PROGRAM), soc2_documents::add_signed_copy)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/soc2-documents/{id}/signed-copies/{copy_id}/withdraw",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                soc2_documents::withdraw_signed_copy,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/soc2-documents/{id}/exports",
            route_guard::post(Members(READ_POLICIES), soc2_documents::export)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}
