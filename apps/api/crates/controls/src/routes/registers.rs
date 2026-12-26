//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::access::Role;
use open_compliance_core::api_tokens::Scope;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{Members, Token};
use open_compliance_core::route_guard::{
    self, ADMINISTER_OR_MANAGE_PROGRAM, APPROVE, ApiRoutes, MANAGE_PROGRAM, OWN_CONTROLS,
    READ_CHANGES, READ_PROWLER_IMPORTS, READ_RETENTION, READ_VULNERABILITIES,
};

use crate::{
    change_records, control_register, custom_lists, custom_rules, custom_tests, prowler_imports,
    vulnerabilities,
};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/custom-rules",
            route_guard::get(Members(ADMINISTER_OR_MANAGE_PROGRAM), custom_rules::list)
                .post(Members(MANAGE_PROGRAM), custom_rules::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-rules/{ruleId}/versions",
            route_guard::post(Members(MANAGE_PROGRAM), custom_rules::revise)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-rules/{ruleId}/retire",
            route_guard::post(Members(MANAGE_PROGRAM), custom_rules::retire)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-tests/sources",
            route_guard::get(Members(MANAGE_PROGRAM), custom_tests::sources),
        )
        .route(
            "/custom-tests/preview",
            route_guard::post(Members(MANAGE_PROGRAM), custom_tests::preview)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-tests",
            route_guard::post(Members(MANAGE_PROGRAM), custom_tests::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-tests/{ruleId}/versions",
            route_guard::post(Members(MANAGE_PROGRAM), custom_tests::revise)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-lists",
            route_guard::get(Members(MANAGE_PROGRAM), custom_lists::list)
                .post(Members(MANAGE_PROGRAM), custom_lists::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-lists/records",
            route_guard::get(Members(READ_RETENTION), custom_lists::find_records),
        )
        .route(
            "/custom-lists/{listId}",
            route_guard::delete(Members(MANAGE_PROGRAM), custom_lists::remove),
        )
        .route(
            "/v1/custom-lists/{listId}/records",
            route_guard::post(Token(Scope::PushRecords), custom_lists::push)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2M)),
        )
        .route(
            "/v1/custom-rules/{ruleId}/results",
            route_guard::post(Token(Scope::PushResults), custom_rules::push)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/export",
            route_guard::get(
                Members(READ_VULNERABILITIES),
                vulnerabilities::export::export,
            ),
        )
        .route(
            "/vulnerabilities",
            route_guard::get(Members(READ_VULNERABILITIES), vulnerabilities::list)
                .post(Members(MANAGE_PROGRAM), vulnerabilities::create)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/policy",
            route_guard::get(Members(MANAGE_PROGRAM), vulnerabilities::policy::read)
                .post(Members(MANAGE_PROGRAM), vulnerabilities::policy::update)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/import/preview",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/vulnerabilities/import/apply",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::import::apply)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/vulnerabilities/reassign-owner",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::bulk::reassign_owner,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/change-status",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::bulk::change_status,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}",
            route_guard::get(Members(READ_VULNERABILITIES), vulnerabilities::detail)
                .post(Members(MANAGE_PROGRAM), vulnerabilities::update)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/history",
            route_guard::get(Members(READ_VULNERABILITIES), vulnerabilities::history),
        )
        .route(
            "/vulnerabilities/{id}/owner",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::change_owner)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/vulnerabilities/{id}/fix",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::closure::fix)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/reopen",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::closure::reopen)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/acceptances",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::propose_acceptance,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/acceptances/{acceptance_id}/decision",
            route_guard::post(
                Members(APPROVE),
                vulnerabilities::closure::decide_acceptance,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/false-positive",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::propose_false_positive,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/false-positive/{proposal_id}/decision",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::decide_false_positive,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/reviewer-selections",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::select_for_reviewer,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/reviewer-selections/{engagement_id}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::unselect_for_reviewer,
            ),
        )
        .route(
            "/changes",
            route_guard::get(Members(READ_CHANGES), change_records::routes::list)
                .post(
                    Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                    change_records::routes::create,
                )
                .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/changes/systems",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::systems,
            ),
        )
        .route(
            "/changes/settings",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                change_records::routes::update_settings,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/changes/not-carried-out",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                change_records::routes::several_not_carried_out,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/imports/preview",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::csv_import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/changes/imports",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::csv_import::commit)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/changes/{id}",
            route_guard::get(Members(READ_CHANGES), change_records::routes::detail)
                .put(
                    Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                    change_records::routes::update,
                )
                .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/changes/{id}/submit",
            route_guard::post(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::submit,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/changes/{id}/return-to-draft",
            route_guard::post(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::return_to_draft,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/{id}/approve",
            route_guard::post(Members(APPROVE), change_records::routes::approve)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/{id}/reject",
            route_guard::post(Members(APPROVE), change_records::routes::reject)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/{id}/implement",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::routes::implement)
                .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/changes/{id}/close",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::routes::close)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/{id}/not-carried-out",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                change_records::routes::not_carried_out,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/v1/changes",
            route_guard::post(
                Token(Scope::RecordChanges),
                change_records::automation::record,
            )
            .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/prowler-imports/settings",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::get_settings,
            )
            .put(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                prowler_imports::routes::update_settings,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/prowler-imports/catalog",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_catalog,
            ),
        )
        .route(
            "/prowler-imports",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_imports,
            )
            .post(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                prowler_imports::routes::import_scan,
            )
            .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/prowler-imports/{id}",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::read_import,
            ),
        )
        .route(
            "/prowler-imports/{id}/findings",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_findings,
            ),
        )
        .route(
            "/prowler-imports/{id}/findings/{finding_id}/verification",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::get_finding_verification,
            ),
        )
        .route(
            "/prowler-imports/{id}/source",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::download_source,
            ),
        )
        .route(
            "/prowler-imports/{id}/framework-suggestions",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_framework_suggestions,
            ),
        )
        .route(
            "/prowler-imports/{id}/framework-suggestions/{suggestion_id}/decision",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                prowler_imports::routes::decide_framework_suggestion,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/prowler-findings",
            route_guard::get(
                Members(OWN_CONTROLS),
                prowler_imports::routes::list_control_findings,
            ),
        )
}
