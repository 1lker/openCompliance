//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::access::Role;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{
    self, ANY_INTERNAL_MEMBER, APPROVE, ASSIGNED_WORK, ApiRoutes, MANAGE_PROGRAM, READ_VENDORS,
};

use crate::{control_register, governance, incidents, vendors};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/program/policies/{id}/governance",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::update,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/retire",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::retire,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/periodic-reviews",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::record_review,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/vendors/export",
            route_guard::get(Members(READ_VENDORS), vendors::export::export),
        )
        .route(
            "/vendors",
            route_guard::get(Members(READ_VENDORS), vendors::list)
                .post(Members(MANAGE_PROGRAM), vendors::create)
                .layer(DefaultBodyLimit::max(crate::limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/import/preview",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/vendors/import/apply",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::import::apply)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/vendors/catalog",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::catalog::list),
        )
        .route(
            "/vendors/suggestions",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::suggestions::list),
        )
        .route(
            "/vendors/suggestions/dismiss",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::suggestions::dismiss),
        )
        .route(
            "/vendors/suggestions/restore",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::suggestions::restore),
        )
        .route(
            "/vendors/{id}",
            route_guard::get(Members(READ_VENDORS), vendors::detail),
        )
        .route(
            "/vendors/{id}/services",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::sections::services)
                .put(Members(MANAGE_PROGRAM), vendors::sections::replace_services)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/subprocessors",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::sections::subprocessors)
                .put(
                    Members(MANAGE_PROGRAM),
                    vendors::sections::replace_subprocessors,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/agreements",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::sections::agreements)
                .put(
                    Members(MANAGE_PROGRAM),
                    vendors::sections::replace_agreements,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/stakeholders",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::sections::stakeholders)
                .put(
                    Members(MANAGE_PROGRAM),
                    vendors::sections::replace_stakeholders,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/dora-register",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::dora::register::read),
        )
        .route(
            "/vendors/dora-register/export",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::dora::export::download),
        )
        .route(
            "/vendors/dora-register/entity",
            route_guard::put(Members(MANAGE_PROGRAM), vendors::dora::entity::replace)
                .layer(DefaultBodyLimit::max(crate::limits::BODY_LIMIT_64K)),
        )
        .route(
            "/vendors/dora-register/functions",
            route_guard::put(Members(MANAGE_PROGRAM), vendors::dora::functions::replace)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/dora-register/group",
            route_guard::put(Members(MANAGE_PROGRAM), vendors::dora::group::replace)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/ict-contracts",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::dora::facts::contracts)
                .put(
                    Members(MANAGE_PROGRAM),
                    vendors::dora::facts::replace_contracts,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/ict-provider",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::dora::facts::provider)
                .put(
                    Members(MANAGE_PROGRAM),
                    vendors::dora::facts::replace_provider,
                )
                .layer(DefaultBodyLimit::max(crate::limits::BODY_LIMIT_64K)),
        )
        .route(
            "/vendors/{id}/ict-subcontractors",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::dora::subcontractors::list)
                .put(
                    Members(MANAGE_PROGRAM),
                    vendors::dora::subcontractors::replace,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/revisions",
            route_guard::get(Members(READ_VENDORS), vendors::revisions)
                .post(Members(MANAGE_PROGRAM), vendors::edit)
                .layer(DefaultBodyLimit::max(crate::limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/tier",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::answer_tier)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/approval",
            route_guard::post(Members(APPROVE), vendors::approve)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/use",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::start_use)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/offboarding",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::offboard)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/reassign-owner",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::bulk::reassign_owner)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/owner",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::change_owner)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/reopen",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::reopen)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/transfer-assessments",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::transfers::list)
                .post(Members(MANAGE_PROGRAM), vendors::transfers::record)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/vendors/{id}/reviews",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::reviews::record)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/review-questions",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::questions::for_vendor),
        )
        .route(
            "/vendors/{id}/review-questions/draft",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::questionnaire_draft::read)
                .put(Members(MANAGE_PROGRAM), vendors::questionnaire_draft::save)
                .delete(Members(MANAGE_PROGRAM), vendors::questionnaire_draft::clear)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/vendors/{id}/public-signals",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::public_signals::read),
        )
        .route(
            "/vendors/{id}/public-signals/domains",
            route_guard::post_collecting(
                Members(MANAGE_PROGRAM),
                vendors::public_signals::add_domain,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/vendors/{id}/public-signals/domains/{domain}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                vendors::public_signals::remove_domain,
            ),
        )
        .route(
            "/vendors/{id}/public-signals/read",
            route_guard::post_collecting(
                Members(MANAGE_PROGRAM),
                vendors::public_signals::read_again,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/vendors/{id}/public-signals/changes/seen",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::signal_changes::mark_seen)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/risks/{id}/vendor-findings",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::reviews::for_risk),
        )
        .route(
            "/governance/cadence",
            route_guard::get(Members(MANAGE_PROGRAM), governance::cadence::read),
        )
        .route(
            "/governance/cadence",
            route_guard::put(Members(MANAGE_PROGRAM), governance::cadence::update)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/internal-audits",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::internal_audits::list,
            )
            .post(Members(MANAGE_PROGRAM), governance::internal_audits::create)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/internal-audits/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::internal_audits::read,
            ),
        )
        .route(
            "/internal-audits/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::internal_audits::list_revisions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::internal_audits::append_revision,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/internal-audits/{id}/findings",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::internal_audits::record_finding,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/management-reviews",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::management_reviews::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/management-reviews/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::management_reviews::read,
            ),
        )
        .route(
            "/management-reviews/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::management_reviews::list_revisions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::append_revision,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/management-reviews/{id}/complete",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::complete,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/management-reviews/{id}/actions",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::create_action,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/management-reviews/{id}/actions/{action_id}/complete",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::complete_action,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/nonconformities",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Reviewer])),
                governance::nonconformities::list,
            )
            .post(Members(MANAGE_PROGRAM), governance::nonconformities::create)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/nonconformities/{id}",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Reviewer])),
                governance::nonconformities::read,
            ),
        )
        .route(
            "/nonconformities/{id}/revisions",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Reviewer])),
                governance::nonconformities::list_revisions,
            )
            .post(
                Members(ASSIGNED_WORK),
                governance::nonconformities::append_revision,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/nonconformities/{id}/effectiveness-reviews",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::nonconformities::record_effectiveness_review,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/incidents/export",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::export::export,
            ),
        )
        .route(
            "/incidents",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::list,
            )
            .post(Members(MANAGE_PROGRAM), incidents::routes::create)
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/reassign-owner",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::bulk::reassign_owner)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/settings",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::get_settings,
            ),
        )
        .route(
            "/incidents/settings",
            route_guard::put(Members(MANAGE_PROGRAM), incidents::routes::update_settings)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/follow-ups",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                incidents::routes::list_follow_up_items,
            ),
        )
        .route(
            "/incidents/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::detail,
            ),
        )
        .route(
            "/incidents/{id}",
            route_guard::put(Members(MANAGE_PROGRAM), incidents::routes::update)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/state",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::change_state)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/owner",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::change_owner)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/severity",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::change_severity)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/timeline",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::list_timeline,
            )
            .post(Members(MANAGE_PROGRAM), incidents::routes::append_timeline)
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/breach",
            route_guard::put(Members(MANAGE_PROGRAM), incidents::routes::upsert_breach)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/reporting/{law}",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                incidents::reporting::routes::decide_reporting_duty,
            )
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/reporting/{law}/reports/{report}",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                incidents::reporting::routes::record_authority_report,
            )
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/exercise",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                incidents::exercise::upsert_exercise,
            )
            .layer(DefaultBodyLimit::max(crate::limits::BODY_LIMIT_64K)),
        )
        .route(
            "/incidents/{id}/exercise/approval",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                incidents::exercise::approve_exercise,
            )
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/close",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::close)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/follow-ups/{follow_up_id}/complete",
            route_guard::post(
                Members(ANY_INTERNAL_MEMBER),
                incidents::routes::complete_follow_up,
            )
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/engagements",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::pin_engagement)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/engagements/{engagement_id}",
            route_guard::delete(Members(MANAGE_PROGRAM), incidents::routes::unpin_engagement),
        )
        .route(
            "/incidents/{id}/activity",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::activity,
            ),
        )
}
