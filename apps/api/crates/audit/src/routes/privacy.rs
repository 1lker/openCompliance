//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::access::Role;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{Members, Public};
use open_compliance_core::route_guard::{
    self, ApiRoutes, MANAGE_PROGRAM, PRIVACY, READ_DATA_SUBJECT_REQUESTS,
};

use crate::{
    control_register, cookies, data_subject_requests, gdpr_profile, processing_activities,
};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/privacy-assessments",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                processing_activities::assessments::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::assessments::save,
            )
            .layer(DefaultBodyLimit::max(
                processing_activities::DPIA_BODY_LIMIT,
            )),
        )
        .route(
            "/privacy-assessments/approval",
            route_guard::post(
                Members(processing_activities::DPIA_APPROVERS),
                processing_activities::approvals::approve,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/privacy-assessments/options",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::assessments::options,
            ),
        )
        .route(
            "/privacy-assessments/selection",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                processing_activities::assessments::select,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/cookie-banner",
            route_guard::get(Members(MANAGE_PROGRAM), cookies::dashboard)
                .put(Members(MANAGE_PROGRAM), cookies::publish)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/cookie-banner/{site}",
            route_guard::get(
                Public("Visitors need the published notice"),
                cookies::notice,
            )
            .post(
                Public("Visitors submit choices and cookie names without a workspace session"),
                cookies::report,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/gdpr/profile",
            route_guard::put(Members(MANAGE_PROGRAM), gdpr_profile::update)
                .layer(DefaultBodyLimit::max(gdpr_profile::PROFILE_BODY_LIMIT)),
        )
        .route(
            "/processing-activities",
            route_guard::get(Members(MANAGE_PROGRAM), processing_activities::routes::list)
                .post(
                    Members(MANAGE_PROGRAM),
                    processing_activities::routes::create,
                )
                .layer(DefaultBodyLimit::max(
                    processing_activities::ACTIVITY_BODY_LIMIT,
                )),
        )
        .route(
            "/processing-activities/export",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::direct_export,
            ),
        )
        .route(
            "/processing-activities/exports",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_exports,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::create_export,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/exports/{exportId}/download",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::download_export,
            ),
        )
        .route(
            "/processing-activities/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::detail,
            ),
        )
        .route(
            "/processing-activities/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_revisions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::revise,
            )
            .layer(DefaultBodyLimit::max(
                processing_activities::ACTIVITY_BODY_LIMIT,
            )),
        )
        .route(
            "/processing-activities/{id}/reviews",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::record_review,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/owner",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::change_owner,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/review-interval",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::change_review_interval,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/status",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::change_status,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/dpia/screenings",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_dpia_screenings,
            )
            .post(
                Members(processing_activities::DPIA_APPROVERS),
                processing_activities::routes::record_dpia_screening,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/dpia/records",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_dpia_records,
            )
            .post(
                Members(processing_activities::DPIA_APPROVERS),
                processing_activities::routes::record_dpia,
            )
            .layer(DefaultBodyLimit::max(
                processing_activities::DPIA_BODY_LIMIT,
            )),
        )
        .route(
            "/audit-engagements/{id}/processing-activity-exports",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                processing_activities::routes::list_engagement_exports,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::select_engagement_export,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/{id}/processing-activity-exports/{exportId}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::remove_engagement_export,
            ),
        )
        .route(
            "/audit-engagements/{id}/processing-activity-exports/{exportId}/download",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                processing_activities::routes::download_engagement_export,
            ),
        )
        .route(
            "/data-subject-requests",
            route_guard::get(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::list,
            )
            .post(Members(PRIVACY), data_subject_requests::create)
            .layer(DefaultBodyLimit::max(
                data_subject_requests::CREATE_UPDATE_BODY_LIMIT,
            )),
        )
        .route(
            "/data-subject-requests/settings",
            route_guard::put(Members(PRIVACY), data_subject_requests::update_settings)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/retention/run",
            route_guard::post(Members(PRIVACY), data_subject_requests::run_retention)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/export",
            route_guard::post(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::export,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}",
            route_guard::get(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::detail,
            )
            .put(Members(PRIVACY), data_subject_requests::update)
            .layer(DefaultBodyLimit::max(
                data_subject_requests::CREATE_UPDATE_BODY_LIMIT,
            )),
        )
        .route(
            "/data-subject-requests/{id}/events",
            route_guard::get(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::list_events,
            ),
        )
        .route(
            "/data-subject-requests/{id}/requester",
            route_guard::get(Members(PRIVACY), data_subject_requests::requester),
        )
        .route(
            "/data-subject-requests/{id}/owner",
            route_guard::post(Members(PRIVACY), data_subject_requests::change_owner)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/identity",
            route_guard::post(Members(PRIVACY), data_subject_requests::update_identity)
                .layer(DefaultBodyLimit::max(data_subject_requests::BODY_LIMIT)),
        )
        .route(
            "/data-subject-requests/{id}/pause",
            route_guard::post(Members(PRIVACY), data_subject_requests::pause_clock)
                .layer(DefaultBodyLimit::max(data_subject_requests::BODY_LIMIT)),
        )
        .route(
            "/data-subject-requests/{id}/resume",
            route_guard::post(Members(PRIVACY), data_subject_requests::resume_clock)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/extension",
            route_guard::post(Members(PRIVACY), data_subject_requests::extend_deadline)
                .layer(DefaultBodyLimit::max(data_subject_requests::BODY_LIMIT)),
        )
        .route(
            "/data-subject-requests/{id}/workflow",
            route_guard::post(Members(PRIVACY), data_subject_requests::update_workflow).layer(
                DefaultBodyLimit::max(data_subject_requests::WORKFLOW_BODY_LIMIT),
            ),
        )
        .route(
            "/data-subject-requests/{id}/accept",
            route_guard::post(Members(PRIVACY), data_subject_requests::accept).layer(
                DefaultBodyLimit::max(data_subject_requests::ACCEPT_BODY_LIMIT),
            ),
        )
        .route(
            "/data-subject-requests/{id}/systems/{scopeEntryId}/owner",
            route_guard::post(
                Members(PRIVACY),
                data_subject_requests::reassign_system_task_owner,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/response",
            route_guard::post(Members(PRIVACY), data_subject_requests::record_response).layer(
                DefaultBodyLimit::max(data_subject_requests::RESPONSE_BODY_LIMIT),
            ),
        )
        .route(
            "/data-subject-requests/{id}/anonymise",
            route_guard::post(Members(PRIVACY), data_subject_requests::anonymise)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/engagements",
            route_guard::post(
                Members(PRIVACY),
                data_subject_requests::select_for_engagement,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/engagements/{engagementId}",
            route_guard::delete(
                Members(PRIVACY),
                data_subject_requests::remove_from_engagement,
            ),
        )
        .route(
            "/data-subject-requests/{id}/erasure/kept-accounts/remove",
            route_guard::post(Members(PRIVACY), data_subject_requests::remove_kept_account)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/data-subject-requests/{id}/erasure/execute",
            route_guard::post(Members(PRIVACY), data_subject_requests::execute_erasure)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_3M)),
        )
}
