//! Data subject requests register (IAN-97): GDPR Art. 12 & 15-22 intake, identity verification,
//! statutory deadline clock with extension and ID-verification wait pauses, permanent late mark,
//! restricted requester details (privacy capability only), retention anonymisation, and
//! pseudonymised period audit exports.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    config::DueSoonWindow,
    errors::{self, invalid},
    evidence_retention::cleanup_unreferenced_blobs,
    limits::TEXT_MAX,
    people, valid_id,
    validation::positive_id,
};

pub mod deadline;
pub mod store;
pub mod types;

pub use types::{
    ACCEPT_BODY_LIMIT, AcceptDataSubjectRequest, BODY_LIMIT, CREATE_UPDATE_BODY_LIMIT,
    ChangeDsrOwner, CreateDataSubjectRequest, DataSubjectRequestDetail,
    DataSubjectRequestDetailResponse, DataSubjectRequestPage, DataSubjectRequestSummary,
    DsrActorBinding, DsrAffectedSystem, DsrArt19Status, DsrAuditEvent, DsrClockPause,
    DsrErasureBlockedError, DsrErasureBlockedItem, DsrErasureResultResponse,
    DsrErasureRetainedItem, DsrEventKind, DsrEventPage, DsrExportRow, DsrIntakeChannel, DsrOutcome,
    DsrPauseReason, DsrPeriodExport, DsrProcessingRole, DsrQueueCounts, DsrQueueState,
    DsrRequesterType, DsrRetentionRunResult, DsrRightType, DsrSettings, DsrSettingsResponse,
    DsrSystemAssignment, DsrSystemExecutionStatus, DsrSystemExecutionUpdate, DsrTimelinessSummary,
    DsrVerificationStatus, DsrWorkflowSteps, ErasureTarget, ExecuteDsrErasureRequest,
    ExportDsrRequest, ExtendDsrDeadline, ListDsrEventsQuery, ListDsrQuery, PauseDsrClock,
    RESPONSE_BODY_LIMIT, ReassignDsrSystemTaskOwner, RecordDsrResponse,
    RemoveDsrKeptAccountRequest, RequesterDetails, RequesterDetailsInput, RequesterDetailsResponse,
    ResumeDsrClock, RetainedLegalBasisInput, SelectDsrEngagement, UpdateDataSubjectRequest,
    UpdateDsrIdentity, UpdateDsrSettings, UpdateDsrWorkflow, WORKFLOW_BODY_LIMIT,
};

fn due_soon_extension(window: Option<Extension<DueSoonWindow>>) -> Option<DueSoonWindow> {
    window.map(|Extension(window)| window)
}

#[utoipa::path(
    get,
    path = "/api/data-subject-requests",
    operation_id = "listDataSubjectRequests",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page; cannot be combined with page"),
        ("page" = Option<String>, Query, description = "1-based page number; cannot be combined with before"),
        ("queueState" = Option<DsrQueueState>, Query, description = "Filter by queue or closure timeliness state"),
        ("requestType" = Option<DsrRightType>, Query, description = "Filter by GDPR right type"),
        ("verificationStatus" = Option<DsrVerificationStatus>, Query, description = "Filter by identity verification status"),
        ("outcome" = Option<DsrOutcome>, Query, description = "Filter by recorded outcome"),
        ("search" = Option<String>, Query, description = "Case-insensitive search across pseudonymous requesterRef and summary")
    ),
    responses(
        (status = 200, description = "Up to 30 pseudonymised data subject requests, newest first, with queue counts and settings", body = DataSubjectRequestPage),
        (status = 400, description = "Invalid cursor or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read data subject requests", body = ApiError),
        (status = 500, description = "Data subject requests could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<ListDsrQuery>, QueryRejection>,
) -> Result<Json<DataSubjectRequestPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let reader = store::reader_for(&member)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let (counts, requests, total, next_before) =
        store::list(&mut tx, &member, reader, &settings, &query).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestPage {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        counts,
        requests,
        total,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests",
    operation_id = "createDataSubjectRequest",
    request_body = CreateDataSubjectRequest,
    responses(
        (status = 201, description = "Data subject request logged with its computed GDPR Art. 12(3) statutory deadline", body = DataSubjectRequestDetailResponse),
        (status = 200, description = "Idempotent replay for the same requestId", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid request fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Workspace, owner, or affected system not found", body = ApiError),
        (status = 409, description = "Duplicate requesterRef or reused requestId", body = ApiError),
        (status = 500, description = "Data subject request could not be logged", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateDataSubjectRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<DataSubjectRequestDetailResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    types::validate_member_id(&input.owner_member_id)?;
    types::validate_date(input.received_on)?;
    let requester_ref = types::normalize_requester_ref(input.requester_ref.as_deref())?;
    let request_types = types::normalize_request_types(&input.request_types)?;
    let summary = types::require_summary(&input.summary)?;
    let identity_verification_method = types::optional_text(
        input.identity_verification_method.as_deref(),
        types::NOTE_MAX,
    )?;
    let affected_system_ids = types::normalize_system_ids(&input.affected_system_ids)?;
    let requester_details = input
        .requester_details
        .map(RequesterDetailsInput::normalize)
        .transpose()?
        .flatten();
    let digest = types::request_digest(&(
        &requester_ref,
        input.received_on,
        input.intake_channel,
        input.processing_role,
        input.requester_type,
        &request_types,
        &summary,
        &input.owner_member_id,
        input.identity_verification_status,
        &identity_verification_method,
        &affected_system_ids,
        &requester_details,
    ))?;

    let (status, dsr_id) = store::create(
        &mut tx,
        store::Intake::Member(&member),
        store::CreateParams {
            request_id: input.request_id,
            request_digest: digest,
            requester_ref,
            received_on: input.received_on,
            intake_channel: input.intake_channel,
            processing_role: input.processing_role,
            requester_type: input.requester_type,
            request_types,
            summary,
            owner_member_id: input.owner_member_id,
            identity_verification_status: input.identity_verification_status,
            identity_verification_method,
            affected_system_ids,
            requester_details,
        },
    )
    .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok((
        status,
        Json(DataSubjectRequestDetailResponse {
            access: member,
            can_read_requester_details: can_privacy,
            can_manage: can_privacy,
            settings,
            request,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/data-subject-requests/{id}",
    operation_id = "getDataSubjectRequest",
    params(("id" = String, Path, description = "Data subject request ID")),
    responses(
        (status = 200, description = "Data subject request detail; identifying requester details are omitted unless the caller holds privacy:workspace", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read data subject requests", body = ApiError),
        (status = 404, description = "Data subject request not found in this scope", body = ApiError),
        (status = 500, description = "Data subject request could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let reader = store::reader_for(&member)?;
    let dsr_id = positive_id(&id)?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request = store::load_detail(&mut tx, &member, reader, &settings, dsr_id).await?;
    store::record_reviewer_read(&mut tx, &member, reader, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    get,
    path = "/api/data-subject-requests/{id}/events",
    operation_id = "listDataSubjectRequestEvents",
    params(
        ("id" = String, Path, description = "Data subject request ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 append-only audit trail events for a data subject request, newest first", body = DsrEventPage),
        (status = 400, description = "Invalid ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read data subject requests", body = ApiError),
        (status = 404, description = "Data subject request not found in this scope", body = ApiError),
        (status = 500, description = "Audit trail events could not be read", body = ApiError)
    )
)]
pub async fn list_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ListDsrEventsQuery>, QueryRejection>,
) -> Result<Json<DsrEventPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let reader = store::reader_for(&member)?;
    let dsr_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (events, total, next_before) =
        store::list_events(&mut tx, &member, reader, dsr_id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DsrEventPage {
        access: member,
        events,
        total,
        next_before,
    }))
}

#[utoipa::path(
    get,
    path = "/api/data-subject-requests/{id}/requester",
    operation_id = "getDataSubjectRequestRequester",
    params(("id" = String, Path, description = "Data subject request ID")),
    responses(
        (status = 200, description = "Restricted identifying requester details (privacy capability only)", body = RequesterDetailsResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found in this workspace", body = ApiError),
        (status = 500, description = "Requester details could not be read", body = ApiError)
    )
)]
pub async fn requester(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RequesterDetailsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !member.has_privacy() {
        return Err(crate::route_guard::wrong_role_error());
    }
    let dsr_id = positive_id(&id)?;
    let (requester_ref, anonymised_at, requester_details) =
        store::read_requester_details_only(&mut tx, &member.workspace_id, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RequesterDetailsResponse {
        access: member,
        dsr_id: dsr_id.to_string(),
        requester_ref,
        anonymised_at,
        requester_details,
    }))
}

#[utoipa::path(
    put,
    path = "/api/data-subject-requests/{id}",
    operation_id = "updateDataSubjectRequest",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = UpdateDataSubjectRequest,
    responses(
        (status = 200, description = "Updated open data subject request", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid request fields, or ownerMemberId is not admitted to own remediation tasks when adding affected systems to an accepted request (invalid_remediation_owner)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request, owner, or affected system not found", body = ApiError),
        (status = 409, description = "Request already closed or changed since it was read, or accepted request drops all erasure/rectification/restriction right types (dsr_not_actionable) or removes an affected system with a linked remediation task (dsr_system_has_task)", body = ApiError),
        (status = 500, description = "Data subject request could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateDataSubjectRequest>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let expected_updated_at = input
        .expected_updated_at
        .ok_or_else(|| errors::invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    types::validate_member_id(&input.owner_member_id)?;
    let request_types = types::normalize_request_types(&input.request_types)?;
    let summary = types::require_summary(&input.summary)?;
    let affected_system_ids = types::normalize_system_ids(&input.affected_system_ids)?;
    let update_requester_details = match input.requester_details {
        None => None,
        Some(None) => Some(None),
        Some(Some(details)) => Some(details.normalize()?),
    };

    store::update(
        &mut tx,
        &member,
        dsr_id,
        store::UpdateParams {
            expected_updated_at,
            intake_channel: input.intake_channel,
            processing_role: input.processing_role,
            requester_type: input.requester_type,
            request_types,
            summary,
            owner_member_id: input.owner_member_id,
            affected_system_ids,
            update_requester_details,
        },
    )
    .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/owner",
    operation_id = "changeDataSubjectRequestOwner",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = ChangeDsrOwner,
    responses(
        (status = 200, description = "Owner updated", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID or owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request or owner not found", body = ApiError),
        (status = 500, description = "Owner could not be changed", body = ApiError)
    )
)]
pub async fn change_owner(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeDsrOwner>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    types::validate_member_id(&input.owner_member_id)?;

    store::change_owner(&mut tx, &member, dsr_id, &input.owner_member_id).await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/identity",
    operation_id = "updateDataSubjectRequestIdentity",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = UpdateDsrIdentity,
    responses(
        (status = 200, description = "Identity verification status updated (automatically closes an active ID-wait pause when verified)", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid verification status or date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found", body = ApiError),
        (status = 409, description = "Request is already closed, or revision_changed when it changed since expectedUpdatedAt", body = ApiError),
        (status = 500, description = "Identity verification could not be updated", body = ApiError)
    )
)]
pub async fn update_identity(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateDsrIdentity>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let method = types::normalize_optional_text_patch(input.method, types::NOTE_MAX)?;

    store::update_identity(
        &mut tx,
        &member,
        dsr_id,
        input.expected_updated_at,
        input.status,
        method,
        input.verified_on,
    )
    .await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/pause",
    operation_id = "pauseDataSubjectRequestClock",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = PauseDsrClock,
    responses(
        (status = 200, description = "Clock paused for a recorded identity-verification wait", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid pause reason or date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found", body = ApiError),
        (status = 409, description = "Clock already paused or request closed", body = ApiError),
        (status = 500, description = "Clock pause could not be recorded", body = ApiError)
    )
)]
pub async fn pause_clock(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PauseDsrClock>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    types::validate_date(input.paused_on)?;
    let note = types::optional_text(input.note.as_deref(), types::NOTE_MAX)?;

    store::pause_clock(
        &mut tx,
        &member,
        dsr_id,
        input.reason,
        input.paused_on,
        note,
    )
    .await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/resume",
    operation_id = "resumeDataSubjectRequestClock",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = ResumeDsrClock,
    responses(
        (status = 200, description = "Identity-verification wait pause ended and verified pause days added to effective deadline", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid resume date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found", body = ApiError),
        (status = 409, description = "Clock is not paused or request closed", body = ApiError),
        (status = 500, description = "Clock resume could not be recorded", body = ApiError)
    )
)]
pub async fn resume_clock(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ResumeDsrClock>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    types::validate_date(input.resumed_on)?;

    store::resume_clock(&mut tx, &member, dsr_id, input.resumed_on).await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/extension",
    operation_id = "extendDataSubjectRequestDeadline",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = ExtendDsrDeadline,
    responses(
        (status = 200, description = "GDPR Art. 12(3) extension of 1 or 2 calendar months recorded", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Missing reason or notification date, invalid month count, or notification outside initial month", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found", body = ApiError),
        (status = 409, description = "Extension already applied or request already closed", body = ApiError),
        (status = 500, description = "Extension could not be recorded", body = ApiError)
    )
)]
pub async fn extend_deadline(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExtendDsrDeadline>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;

    store::extend_deadline(
        &mut tx,
        &member,
        dsr_id,
        input.additional_months,
        input.extension_reason.as_deref(),
        input.extension_notified_on,
    )
    .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/workflow",
    operation_id = "updateDataSubjectRequestWorkflow",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = UpdateDsrWorkflow,
    responses(
        (status = 200, description = "5-step workflow progress, Art. 19 recipient notice, and per-system execution status updated", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid workflow fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request or affected system not found", body = ApiError),
        (status = 409, description = "Request already closed, or executionStatus cannot be changed manually for an affected system controlled by a linked remediation task (dsr_task_controls_system_status), or revision_changed when the request changed since expectedUpdatedAt", body = ApiError),
        (status = 500, description = "Workflow could not be updated", body = ApiError)
    )
)]
pub async fn update_workflow(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateDsrWorkflow>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let art19_recipients_note =
        types::normalize_optional_text_patch(input.art19_recipients_note, TEXT_MAX)?;

    store::update_workflow(
        &mut tx,
        &member,
        dsr_id,
        store::WorkflowParams {
            expected_updated_at: input.expected_updated_at,
            intake_done: input.intake_done,
            verification_done: input.verification_done,
            assessment_done: input.assessment_done,
            execution_done: input.execution_done,
            delivery_done: input.delivery_done,
            art19_notice_status: input.art19_notice_status,
            art19_recipients_note,
            art19_notified_on: input.art19_notified_on,
            third_party_rights_redacted: input.third_party_rights_redacted,
            system_updates: input.system_updates,
        },
    )
    .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/accept",
    operation_id = "acceptDataSubjectRequest",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = AcceptDataSubjectRequest,
    responses(
        (status = 200, description = "Erasure, rectification, or restriction request accepted and one remediation task opened per affected system (or idempotent replay for the same requestId)", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid request, duplicate system assignment, or assignee not admitted to own remediation tasks", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request or assigned affected system not found", body = ApiError),
        (status = 409, description = "Request already accepted or closed, not erasure/rectification/restriction, clock paused, identity not verified, no affected systems linked, or requestId reused with different assignments", body = ApiError),
        (status = 500, description = "Data subject request could not be accepted", body = ApiError)
    )
)]
pub async fn accept(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AcceptDataSubjectRequest>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let system_assignments = types::normalize_system_assignments(&input.system_assignments)?;
    let digest = types::accept_request_digest(dsr_id, &system_assignments)?;

    store::accept(
        &mut tx,
        &member,
        dsr_id,
        &input.request_id,
        digest,
        &system_assignments,
    )
    .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/systems/{scopeEntryId}/owner",
    operation_id = "reassignDataSubjectRequestSystemTaskOwner",
    params(
        ("id" = String, Path, description = "Data subject request ID"),
        ("scopeEntryId" = String, Path, description = "Affected Program scope entry ID")
    ),
    request_body = ReassignDsrSystemTaskOwner,
    responses(
        (status = 200, description = "Linked system remediation task assignee updated", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID or assignee not admitted to own remediation tasks", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request or linked system remediation task not found", body = ApiError),
        (status = 409, description = "Request or task already closed, or task has a recorded fix waiting for verification", body = ApiError),
        (status = 500, description = "System task assignee could not be updated", body = ApiError)
    )
)]
pub async fn reassign_system_task_owner(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path((id, scope_entry_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReassignDsrSystemTaskOwner>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let scope_id = positive_id(&scope_entry_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    types::validate_member_id(&input.owner_member_id)?;

    store::reassign_system_task_owner(&mut tx, &member, dsr_id, scope_id, &input.owner_member_id)
        .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/response",
    operation_id = "recordDataSubjectRequestResponse",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = RecordDsrResponse,
    responses(
        (status = 200, description = "Outcome and response recorded; answeredLate permanently locked if respondedOn > effectiveDueOn", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Response date before the receipt or after today, or missing refusal reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found", body = ApiError),
        (status = 409, description = "Request already closed, clock still paused, or linked system remediation tasks are still open", body = ApiError),
        (status = 500, description = "Response could not be recorded", body = ApiError)
    )
)]
pub async fn record_response(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordDsrResponse>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    types::validate_date(input.responded_on)?;
    if let Some(Some(day)) = input.art19_notified_on {
        types::validate_date(day)?;
    }
    let refusal_reason = types::optional_text(input.refusal_reason.as_deref(), TEXT_MAX)?;
    let refusal_legal_basis =
        types::optional_text(input.refusal_legal_basis.as_deref(), types::NOTE_MAX)?;
    let response_evidence_ref =
        types::optional_text(input.response_evidence_ref.as_deref(), types::NOTE_MAX)?;
    let art19_recipients_note =
        types::normalize_optional_text_patch(input.art19_recipients_note, TEXT_MAX)?;

    store::record_response(
        &mut tx,
        &member,
        dsr_id,
        store::ResponseParams {
            outcome: input.outcome,
            responded_on: input.responded_on,
            refusal_reason,
            refusal_legal_basis,
            response_evidence_ref,
            art19_notice_status: input.art19_notice_status,
            art19_recipients_note,
            art19_notified_on: input.art19_notified_on,
            third_party_rights_redacted: input.third_party_rights_redacted,
        },
    )
    .await?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/anonymise",
    operation_id = "anonymiseDataSubjectRequest",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = DsrActorBinding,
    responses(
        (status = 200, description = "Identifying requester details deleted while preserving the deadline and compliance audit trail", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID or actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request not found", body = ApiError),
        (status = 409, description = "Request is not closed or is already anonymised", body = ApiError),
        (status = 500, description = "Anonymisation failed", body = ApiError)
    )
)]
pub async fn anonymise(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DsrActorBinding>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;

    store::anonymise_one(&mut tx, &member, dsr_id).await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/retention/run",
    operation_id = "runDataSubjectRequestRetention",
    request_body = DsrActorBinding,
    responses(
        (status = 200, description = "Anonymised all closed requests past the workspace retention period while keeping deadline audit trails", body = DsrRetentionRunResult),
        (status = 400, description = "Invalid actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 500, description = "Retention anonymisation failed", body = ApiError)
    )
)]
pub async fn run_retention(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<DsrActorBinding>, JsonRejection>,
) -> Result<Json<DsrRetentionRunResult>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let (cutoff_date, anonymised_ids) = store::run_retention(&mut tx, &member, &settings).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let anonymised_count = anonymised_ids.len() as i64;
    Ok(Json(DsrRetentionRunResult {
        access: member,
        retention_days: settings.retention_days,
        cutoff_date,
        anonymised_count,
        anonymised_ids,
    }))
}

#[utoipa::path(
    put,
    path = "/api/data-subject-requests/settings",
    operation_id = "updateDataSubjectRequestSettings",
    request_body = UpdateDsrSettings,
    responses(
        (status = 200, description = "Workspace closed-request retention period updated", body = DsrSettingsResponse),
        (status = 400, description = "Invalid settings values", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 500, description = "Settings could not be updated", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<UpdateDsrSettings>, JsonRejection>,
) -> Result<Json<DsrSettingsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let retention_days = types::validate_retention_days(input.retention_days)?;

    let settings =
        store::upsert_settings(&mut tx, &member, retention_days, due_soon_extension(window))
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DsrSettingsResponse {
        access: member,
        settings,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/export",
    operation_id = "exportDataSubjectRequests",
    request_body = ExportDsrRequest,
    responses(
        (status = 200, description = "Strictly pseudonymised JSON attachment containing period DSR log rows and timeliness summary (never includes identifying requester details)", body = DsrPeriodExport,
         headers(("Content-Disposition" = String, description = "Period-based attachment filename"))),
        (status = 400, description = "Invalid period or actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot export data subject requests", body = ApiError),
        (status = 422, description = "Export exceeds 8 MiB limit", body = ApiError),
        (status = 500, description = "Export could not be generated", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ExportDsrRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let reader = store::reader_for(&member)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    types::validate_date(input.period_from)?;
    types::validate_date(input.period_until)?;
    if input.period_from > input.period_until {
        return Err(invalid());
    }

    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let snapshot = store::build_period_export(
        &mut tx,
        &member,
        reader,
        &settings,
        input.period_from,
        input.period_until,
    )
    .await?;
    let bytes = serde_json::to_vec(&snapshot)
        .map_err(|_| AppError::internal(ErrorCode::DsrExportUnavailable))?;
    if bytes.len() > types::MAX_EXPORT_BYTES {
        return Err(AppError::unprocessable(ErrorCode::DsrExportTooLarge));
    }
    let file_name = format!(
        "data-subject-requests-{}-to-{}.json",
        input.period_from, input.period_until
    );
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(open_compliance_core::attachment::response(
        "application/json",
        &file_name,
        bytes,
    ))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/engagements",
    operation_id = "selectDataSubjectRequestForEngagement",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = SelectDsrEngagement,
    responses(
        (status = 200, description = "Data subject request selected for read-only pseudonymised access in the audit engagement", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID or actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Data subject request or audit engagement not found", body = ApiError),
        (status = 500, description = "Engagement selection failed", body = ApiError)
    )
)]
pub async fn select_for_engagement(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SelectDsrEngagement>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.engagement_id) {
        return Err(invalid());
    }

    store::select_for_engagement(&mut tx, &member, dsr_id, &input.engagement_id).await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    delete,
    path = "/api/data-subject-requests/{id}/engagements/{engagementId}",
    operation_id = "removeDataSubjectRequestFromEngagement",
    params(
        ("id" = String, Path, description = "Data subject request ID"),
        ("engagementId" = String, Path, description = "Audit engagement ID")
    ),
    responses(
        (status = 200, description = "Data subject request removed from the audit engagement", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Selection not found in this workspace", body = ApiError),
        (status = 500, description = "Engagement removal failed", body = ApiError)
    )
)]
pub async fn remove_from_engagement(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path((id, engagement_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    if !valid_id(&engagement_id) {
        return Err(invalid());
    }

    store::remove_from_engagement(&mut tx, &member, dsr_id, &engagement_id).await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/erasure/kept-accounts/remove",
    operation_id = "removeDataSubjectRequestKeptAccount",
    description = "Removes the chosen entries of accounts that an erasure of this request kept, once the account has closed or only the history of accounts names it. Nothing else goes.",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = RemoveDsrKeptAccountRequest,
    responses(
        (status = 200, description = "The request without the entries", body = DataSubjectRequestDetailResponse),
        (status = 400, description = "Invalid ID or body", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability and workspace administration are required", body = ApiError),
        (status = 404, description = "No such request or kept entry in this workspace", body = ApiError),
        (status = 409, description = "kept_account_open: an account has not closed; legal_hold_active: a legal hold covers one", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn remove_kept_account(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RemoveDsrKeptAccountRequest>, JsonRejection>,
) -> Result<Json<DataSubjectRequestDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if input.account_ids.is_empty() || input.account_ids.len() > types::KEPT_ENTRIES_MAX {
        return Err(invalid());
    }
    store::remove_kept_account(&mut tx, &member, dsr_id, &input.account_ids).await?;
    let settings =
        store::read_settings(&mut tx, &member.workspace_id, due_soon_extension(window)).await?;
    let request =
        store::load_detail(&mut tx, &member, store::Reader::Operator, &settings, dsr_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let can_privacy = member.has_privacy();
    Ok(Json(DataSubjectRequestDetailResponse {
        access: member,
        can_read_requester_details: can_privacy,
        can_manage: can_privacy,
        settings,
        request,
    }))
}

#[utoipa::path(
    post,
    path = "/api/data-subject-requests/{id}/erasure/execute",
    operation_id = "executeDataSubjectRequestErasure",
    description = "Executes data subject request erasure through the shared retention deletion-to-tombstone engine. Targets under `people_records` accept `member:`, `google_admin:`, `hr_roster:`, `azure_devops_identity:`, `azure_devops_pr_author:`, `bitbucket_identity:`, `gitlab_identity:`, `gitlab_mr_author:`, `gitlab_retrospective_approval:`, `vendor_contact:`, `training_snapshot:`, `people_joins_screening_import:`, `people_joins_training_import:`, `account_asset:`, `custom_list_record:`, `okta_admin:`, `entra_admin:`, and `person:` record IDs (using deterministic `:sha256:<64-hex>` compact form for long code-host keys).",
    params(("id" = String, Path, description = "Data subject request ID")),
    request_body = ExecuteDsrErasureRequest,
    responses(
        (status = 200, description = "Erasure executed through the shared deletion-to-tombstone path; retained held records carry their recorded legal basis", body = DsrErasureResultResponse),
        (status = 400, description = "Invalid ID, targets, or legal basis input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability is required, and the member must also read every record class the erasure touches (connector receipts need an operator, uploaded documents need program management and contribution reaching own controls or the workspace, and people records and the Activity log need workspace administration); or the session binding is refused", body = ApiError),
        (status = 404, description = "Data subject request or targeted evidence record not found in this workspace", body = ApiError),
        (status = 409, description = "Request closed, not an erasure request, held item missing legal basis (retention_legal_basis_required), already tombstoned, or requestId reused with different payload", body = DsrErasureBlockedError),
        (status = 500, description = "Erasure execution failed", body = ApiError)
    )
)]
pub async fn execute_erasure(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<ExecuteDsrErasureRequest>, JsonRejection>,
) -> Result<Json<DsrErasureResultResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let dsr_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    types::bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let targets = types::normalize_erasure_targets(&input.targets)?;
    let retained_legal_bases = types::normalize_retained_legal_bases(&input.retained_legal_bases)?;
    let digest = types::erasure_request_digest(dsr_id, &targets, &retained_legal_bases)?;

    let outcome = match store::execute_erasure(
        &mut tx,
        &member,
        dsr_id,
        &input.request_id,
        digest,
        &targets,
        &retained_legal_bases,
        window.map(|Extension(window)| window),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            // A dropped transaction rolls back later and holds the retention lock until then, so the
            // member's next retention run could be refused as already running.
            let _ = tx.rollback().await;
            return Err(error);
        }
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    cleanup_unreferenced_blobs(
        &state.pool,
        state.evidence_store.as_ref(),
        &outcome.candidate_digests,
    )
    .await;

    let viewer_role = member.role;
    let mut response = DsrErasureResultResponse {
        access: member,
        dsr_id: dsr_id.to_string(),
        tombstones: outcome.tombstones,
        retained_items: outcome.retained_items,
        audit_figure_lost: outcome.audit_figure_lost,
    };
    people::as_seen_by(viewer_role, [&mut response]);

    Ok(Json(response))
}
