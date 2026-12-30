//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::access::Role;
use open_compliance_core::api_tokens::Scope;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{
    DirectMembers, Members, MembersRecordingRefusals, Token,
};
use open_compliance_core::route_guard::{
    self, ADMINISTER, ADMINISTER_AND_ASSIGNED_WORK, ADMINISTER_AND_OWN_CONTROLS, APPROVE,
    APPROVE_AND_MANAGE_PROGRAM, Admits, ApiRoutes, MANAGE_PROGRAM, OWN_CONTROLS,
    READ_CHECKS_OR_APPROVE,
};

use crate::{
    check_basis, check_drafts, check_review, code_checks, connector_record, control_register,
    evidence_documents, evidence_forms, evidence_prechecks, evidence_upload, external_findings,
    framework_packs, restore_drills, test_applicability,
};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/recovery/drills",
            route_guard::get(Members(ADMINISTER), restore_drills::list)
                .post(DirectMembers(ADMINISTER), restore_drills::record)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/recovery/drills/{id}",
            route_guard::get(Members(ADMINISTER), restore_drills::read),
        )
        .route(
            "/checks/{id}/review",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::read,
            ),
        )
        .route(
            "/checks/{id}/exceptions",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::exceptions::read,
            )
            .post(Members(MANAGE_PROGRAM), check_review::exceptions::propose)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/checks/{id}/exceptions/earlier",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::exceptions::earlier,
            ),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/decision",
            route_guard::post(Members(APPROVE), check_review::exceptions::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/withdraw",
            route_guard::post(Members(MANAGE_PROGRAM), check_review::exceptions::withdraw)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/retest",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                check_review::exceptions::retest::link,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/covered-runs",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::exceptions::coverage::list,
            ),
        )
        .route(
            "/checks/{id}/basis",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_basis::read,
            ),
        )
        .route(
            "/test-catalog/{ruleId}/applicability",
            route_guard::put(Members(APPROVE), test_applicability::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/revisions/{digest}",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::read_revision,
            ),
        )
        .route(
            "/checks/{id}/review/disposition",
            route_guard::post(
                Members(Admits::external(&[Role::Reviewer])),
                check_review::disposition,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/follow-ups",
            route_guard::post(
                Members(Admits::external(&[Role::Reviewer])),
                check_review::request_follow_up,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/follow-ups/{follow_up_id}/responses",
            route_guard::post(Members(MANAGE_PROGRAM), check_review::respond)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/follow-ups/{follow_up_id}/resolve",
            route_guard::post(
                Members(Admits::external(&[Role::Reviewer])),
                check_review::resolve,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings",
            route_guard::get(
                Members(external_findings::FINDING_READERS),
                external_findings::list,
            )
            .post(Members(MANAGE_PROGRAM), external_findings::create)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/message-templates",
            route_guard::get(
                Members(ADMINISTER.or(&[Role::Reviewer])),
                external_findings::templates::list_templates,
            )
            .post(DirectMembers(ADMINISTER), external_findings::templates::create_template)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/message-templates/{id}",
            route_guard::put(DirectMembers(ADMINISTER), external_findings::templates::update_template)
            .delete(DirectMembers(ADMINISTER), external_findings::templates::delete_template)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/{id}",
            route_guard::get(
                Members(external_findings::FINDING_READERS),
                external_findings::read,
            )
            .put(Members(MANAGE_PROGRAM), external_findings::update)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/{id}/reports",
            route_guard::post(
                Members(Admits::external(&[Role::Tester])),
                external_findings::record_report,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/{id}/report-files",
            route_guard::post(
                Members(Admits::external(&[Role::Tester])),
                external_findings::report_files::upload,
            ),
        )
        .route(
            "/external-findings/{id}/reports/{report_id}/file",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Tester])),
                external_findings::report_files::download,
            ),
        )
        .route(
            "/controls/{id}/restore-drills",
            route_guard::get(Members(OWN_CONTROLS), restore_drills::list_for_control)
                .post(
                    DirectMembers(ADMINISTER_AND_OWN_CONTROLS),
                    restore_drills::attach_to_control,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/workspace/readiness/exceptions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                check_review::exceptions::readiness::list,
            ),
        )
        .route(
            "/api-tokens/upload-targets/controls",
            route_guard::get(
                Members(ADMINISTER_AND_OWN_CONTROLS),
                evidence_upload::control_choices,
            ),
        )
        .route(
            "/api-tokens/upload-targets/evidence-requests",
            route_guard::get(
                Members(ADMINISTER_AND_ASSIGNED_WORK),
                evidence_upload::evidence_request_choices,
            ),
        )
        .route(
            "/v1/controls/{controlId}/files",
            route_guard::post(
                Token(Scope::UploadEvidence),
                evidence_upload::upload_to_control,
            ),
        )
        .route(
            "/v1/evidence-requests/{evidenceRequestId}/files",
            route_guard::post(
                Token(Scope::UploadEvidence),
                evidence_upload::upload_to_evidence_request,
            ),
        )
        .route(
            "/evidence-forms",
            route_guard::post(MembersRecordingRefusals(OWN_CONTROLS), evidence_forms::submit)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/documents",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::list,
            )
            .post(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::upload,
            ),
        )
        .route(
            "/documents/{id}",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::detail,
            ),
        )
        .route(
            "/documents/{id}/uses",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                control_register::document_uses::list,
            ),
        )
        .route(
            "/documents/{id}/prechecks",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_prechecks::list,
            ),
        )
        .route(
            "/evidence-prechecks/availability",
            route_guard::get(Members(OWN_CONTROLS), evidence_prechecks::availability),
        )
        .route(
            "/documents/{id}/versions",
            route_guard::post(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::upload_version,
            ),
        )
        .route(
            "/documents/{id}/versions/{version}/download",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::download,
            ),
        )
        .route(
            "/documents/{id}/versions/{version}",
            route_guard::delete(
                MembersRecordingRefusals(MANAGE_PROGRAM),
                evidence_documents::holders::delete_version,
            ),
        )
        .route(
            "/checks/{id}/connector-record",
            route_guard::post(
                Members(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                connector_record::export,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/v1/code-check-settings",
            route_guard::get(
                Token(Scope::ReadCodeCheckSettings),
                check_review::exceptions::code_check::read,
            ),
        )
        .route(
            "/v1/code-check-results",
            route_guard::post(Token(Scope::PushCodeCheckResults), code_checks::send)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/v1/frameworks",
            route_guard::get(Token(Scope::ReadRecords), framework_packs::packs::tokens::list),
        )
        .route(
            "/v1/frameworks/{id}",
            route_guard::put(Token(Scope::ManageFrameworks), framework_packs::packs::tokens::set)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/framework-packs",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::packs::list),
        )
        .route(
            "/framework-packs/editor",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::editor::read)
                .post(Members(MANAGE_PROGRAM), framework_packs::editor::write)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2M)),
        )
        .route(
            "/framework-packs/imports/preview",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::packs::preview)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2M)),
        )
        .route(
            "/framework-packs/imports",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::packs::import)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2M)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/activation",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                framework_packs::packs::set_activation,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::gaps::requirements),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/control-tests",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::control_tests::read),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/applicability",
            route_guard::put(
                Members(APPROVE_AND_MANAGE_PROGRAM),
                framework_packs::applicability::decide,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/level",
            route_guard::put(
                Members(APPROVE_AND_MANAGE_PROGRAM),
                framework_packs::levels::choose,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/crosswalks",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::crosswalks::read),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/readiness",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::readiness::read),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/comparison",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::editions::comparison),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/move",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::editions::move_edition)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/control-suggestions",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::suggestions::list)
                .post(Members(MANAGE_PROGRAM), framework_packs::suggestions::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/mappings",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::gaps::map)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/mappings/{requirement_identifier}/{control_id}",
            route_guard::delete(Members(MANAGE_PROGRAM), framework_packs::gaps::unmap),
        )
        .route(
            "/framework-packs/controls/{id}/requirements",
            route_guard::get(Members(OWN_CONTROLS), framework_packs::gaps::for_control),
        )
        .route(
            "/checks/{id}/drafts",
            route_guard::get(Members(MANAGE_PROGRAM), check_drafts::read)
                .post_collecting(Members(MANAGE_PROGRAM), check_drafts::generate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/checks/{id}/drafts/{draft_id}/decisions",
            route_guard::post(Members(MANAGE_PROGRAM), check_drafts::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
}
