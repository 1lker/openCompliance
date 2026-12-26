//! HTTP handlers for records of processing activities, revisions, periodic reviews, DPIA
//! screening and records, deterministic Article 30 exports, and audit-engagement export selection.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
};

use super::{
    export::AsOfCutoff,
    store,
    types::{
        ChangeActivityOwner, ChangeActivityReviewInterval, ChangeActivityStatus,
        CreateProcessingActivity, CreateProcessingActivityExport, DirectExportQuery,
        DpiaRecordPage, DpiaRecordResponse, DpiaScreeningPage, DpiaScreeningResponse,
        EngagementProcessingExportPage, EngagementProcessingExportResponse, ListActivitiesQuery,
        PagedQuery, ProcessingActivityDetail, ProcessingActivityExportPage,
        ProcessingActivityExportResponse, ProcessingActivityPage, ProcessingActivityResponse,
        ProcessingActivityRevisionPage, RecordActivityReview, RecordDpia, RecordDpiaScreening,
        ReviseProcessingActivity, SelectEngagementProcessingExport,
    },
    validate_actor, validate_binding,
};
use crate::{
    ApiError, AppError, AppState, access,
    config::DueSoonWindow,
    errors::{self, invalid},
    validation::positive_id,
};

fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<i32> {
    window.map(|Extension(w)| i32::from(w.days()))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities",
    operation_id = "listProcessingActivities",
    params(ListActivitiesQuery),
    responses(
        (status = 200, description = "Paged processing activities (newest first) and workspace summary counts for active records", body = ProcessingActivityPage),
        (status = 400, description = "Invalid filter, search, page cursor, or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 500, description = "Processing activities could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<ListActivitiesQuery>, QueryRejection>,
) -> Result<Json<ProcessingActivityPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (summary, activities, next_before) =
        store::list_activities(&mut tx, &member.workspace_id, &query, due_soon_days(window))
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProcessingActivityPage {
        access: member,
        summary,
        activities,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities",
    operation_id = "createProcessingActivity",
    request_body = CreateProcessingActivity,
    responses(
        (status = 201, description = "Processing activity recorded at revision 1", body = ProcessingActivityResponse),
        (status = 200, description = "Original processing activity for an identical retry", body = ProcessingActivityResponse),
        (status = 400, description = "Invalid fields, transfer safeguard without transfers, future review date, or identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Workspace, owner, vendor, control, or scope entry unavailable", body = ApiError),
        (status = 409, description = "Request ID already used for a different payload", body = ApiError),
        (status = 500, description = "Processing activity could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateProcessingActivity>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity) =
        store::create_activity(&mut tx, &member, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityResponse {
            access: member,
            activity,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/{id}",
    operation_id = "getProcessingActivity",
    params(("id" = String, Path, description = "Processing activity ID")),
    responses(
        (status = 200, description = "Current processing activity revision with latest DPIA screening and DPIA record", body = ProcessingActivityDetail),
        (status = 400, description = "Invalid activity ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Processing activity unavailable in this scope", body = ApiError),
        (status = 500, description = "Processing activity could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<ProcessingActivityDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let activity = store::read_activity(
        &mut tx,
        &member.workspace_id,
        id,
        None,
        due_soon_days(window),
    )
    .await?;
    let latest_screening = store::latest_screening(&mut tx, &member.workspace_id, id).await?;
    let latest_dpia = if let Some(screening) = latest_screening.as_ref() {
        let screening_id = positive_id(&screening.id)?;
        store::latest_dpia_for_screening(&mut tx, &member.workspace_id, id, screening_id).await?
    } else {
        None
    };
    let waiting_screening = store::waiting_screening(&mut tx, &member.workspace_id, id).await?;
    let waiting_dpia = store::waiting_dpia(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProcessingActivityDetail {
        access: member,
        activity,
        latest_screening,
        latest_dpia,
        waiting_screening,
        waiting_dpia,
    }))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/{id}/revisions",
    operation_id = "listProcessingActivityRevisions",
    params(
        ("id" = String, Path, description = "Processing activity ID"),
        PagedQuery
    ),
    responses(
        (status = 200, description = "Append-only immutable revisions of the processing activity, newest first", body = ProcessingActivityRevisionPage),
        (status = 400, description = "Invalid activity ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Processing activity unavailable in this scope", body = ApiError),
        (status = 500, description = "Revisions could not be read", body = ApiError)
    )
)]
pub async fn list_revisions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<PagedQuery>, QueryRejection>,
) -> Result<Json<ProcessingActivityRevisionPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    let (revisions, next_before) = store::list_revisions(
        &mut tx,
        &member.workspace_id,
        id,
        before,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProcessingActivityRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/revisions",
    operation_id = "reviseProcessingActivity",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = ReviseProcessingActivity,
    responses(
        (status = 201, description = "New immutable revision recorded", body = ProcessingActivityResponse),
        (status = 200, description = "Original saved revision for an identical retry", body = ProcessingActivityResponse),
        (status = 400, description = "Invalid fields or revision number", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Activity, owner, vendor, control, or scope entry unavailable", body = ApiError),
        (status = 409, description = "Expected revision is stale (revision_changed) or request ID reused", body = ApiError),
        (status = 500, description = "Revision could not be recorded", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ReviseProcessingActivity>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity) =
        store::revise_activity(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityResponse {
            access: member,
            activity,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/reviews",
    operation_id = "recordProcessingActivityReview",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = RecordActivityReview,
    responses(
        (status = 201, description = "Periodic review recorded as a new revision", body = ProcessingActivityResponse),
        (status = 200, description = "Original review revision for an identical retry", body = ProcessingActivityResponse),
        (status = 400, description = "Invalid fields or future review date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Processing activity unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID reused", body = ApiError),
        (status = 500, description = "Review could not be recorded", body = ApiError)
    )
)]
pub async fn record_review(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<RecordActivityReview>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity) =
        store::record_review(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityResponse {
            access: member,
            activity,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/owner",
    operation_id = "changeProcessingActivityOwner",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = ChangeActivityOwner,
    responses(
        (status = 201, description = "Activity owner updated in a new revision", body = ProcessingActivityResponse),
        (status = 200, description = "Original owner change revision for an identical retry", body = ProcessingActivityResponse),
        (status = 400, description = "Invalid owner member ID or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Activity or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID reused", body = ApiError),
        (status = 500, description = "Owner change could not be recorded", body = ApiError)
    )
)]
pub async fn change_owner(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ChangeActivityOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity) =
        store::change_owner(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityResponse {
            access: member,
            activity,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/review-interval",
    operation_id = "changeProcessingActivityReviewInterval",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = ChangeActivityReviewInterval,
    responses(
        (status = 201, description = "Review interval updated in a new revision", body = ProcessingActivityResponse),
        (status = 200, description = "Original review interval change for an identical retry", body = ProcessingActivityResponse),
        (status = 400, description = "Invalid review interval or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Activity unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID reused", body = ApiError),
        (status = 500, description = "Review interval change could not be recorded", body = ApiError)
    )
)]
pub async fn change_review_interval(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ChangeActivityReviewInterval>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity) =
        store::change_review_interval(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityResponse {
            access: member,
            activity,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/status",
    operation_id = "changeProcessingActivityStatus",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = ChangeActivityStatus,
    responses(
        (status = 201, description = "Activity status updated in a new revision", body = ProcessingActivityResponse),
        (status = 200, description = "Original status change for an identical retry", body = ProcessingActivityResponse),
        (status = 400, description = "Invalid status or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Activity unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID reused", body = ApiError),
        (status = 500, description = "Status change could not be recorded", body = ApiError)
    )
)]
pub async fn change_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ChangeActivityStatus>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity) =
        store::change_status(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityResponse {
            access: member,
            activity,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/{id}/dpia/screenings",
    operation_id = "listDpiaScreenings",
    params(
        ("id" = String, Path, description = "Processing activity ID"),
        PagedQuery
    ),
    responses(
        (status = 200, description = "Recorded DPIA screenings for the processing activity, newest first", body = DpiaScreeningPage),
        (status = 400, description = "Invalid activity ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Processing activity unavailable in this scope", body = ApiError),
        (status = 500, description = "DPIA screenings could not be read", body = ApiError)
    )
)]
pub async fn list_dpia_screenings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<PagedQuery>, QueryRejection>,
) -> Result<Json<DpiaScreeningPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (screenings, next_before) =
        store::list_dpia_screenings(&mut tx, &member.workspace_id, id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DpiaScreeningPage {
        access: member,
        screenings,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/dpia/screenings",
    operation_id = "recordDpiaScreening",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = RecordDpiaScreening,
    responses(
        (status = 201, description = "DPIA screening decision recorded", body = DpiaScreeningResponse),
        (status = 200, description = "Original screening for an identical retry", body = DpiaScreeningResponse),
        (status = 400, description = "Invalid screening fields or singleOperator flag", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, session binding, or self-approval refused (when another eligible DPIA approver exists or singleOperator is not confirmed)", body = ApiError),
        (status = 404, description = "Activity or approver unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused with different content", body = ApiError),
        (status = 422, description = "Special-category large-scale activity cannot be marked not_required without both reason and approver", body = ApiError),
        (status = 500, description = "DPIA screening could not be stored", body = ApiError)
    )
)]
pub async fn record_dpia_screening(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<RecordDpiaScreening>, JsonRejection>,
) -> Result<(StatusCode, Json<DpiaScreeningResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity, screening) =
        store::record_dpia_screening(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(DpiaScreeningResponse {
            access: member,
            activity,
            screening,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/{id}/dpia/records",
    operation_id = "listDpiaRecords",
    params(
        ("id" = String, Path, description = "Processing activity ID"),
        PagedQuery
    ),
    responses(
        (status = 200, description = "Recorded DPIA assessment versions for the activity, newest first", body = DpiaRecordPage),
        (status = 400, description = "Invalid activity ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Processing activity unavailable in this scope", body = ApiError),
        (status = 500, description = "DPIA records could not be read", body = ApiError)
    )
)]
pub async fn list_dpia_records(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<PagedQuery>, QueryRejection>,
) -> Result<Json<DpiaRecordPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    let (records, next_before) =
        store::list_dpia_records(&mut tx, &member.workspace_id, id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DpiaRecordPage {
        access: member,
        records,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/{id}/dpia/records",
    operation_id = "recordDpia",
    params(("id" = String, Path, description = "Processing activity ID")),
    request_body = RecordDpia,
    responses(
        (status = 201, description = "DPIA record version saved", body = DpiaRecordResponse),
        (status = 200, description = "Original DPIA record for an identical retry", body = DpiaRecordResponse),
        (status = 400, description = "Invalid DPIA fields, IDs, or singleOperator flag, or expected_version_required", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, session binding, or self-approval refused (when another eligible DPIA approver exists or singleOperator is not confirmed)", body = ApiError),
        (status = 404, description = "Activity, linked risk, or approver unavailable in this scope", body = ApiError),
        (status = 409, description = "Latest screening did not require a DPIA (dpia_not_required), the newest version came from the full form and holds more than this record (dpia_already_exists; save the new version through POST /api/privacy-assessments with its previousId), another version was saved since the one read (revision_changed), or request ID reused", body = ApiError),
        (status = 500, description = "DPIA record could not be stored", body = ApiError)
    )
)]
pub async fn record_dpia(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<RecordDpia>, JsonRejection>,
) -> Result<(StatusCode, Json<DpiaRecordResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, activity, record) =
        store::record_dpia(&mut tx, &member, id, &input, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(DpiaRecordResponse {
            access: member,
            activity,
            record,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/export",
    operation_id = "exportProcessingActivitiesDirect",
    params(DirectExportQuery),
    responses(
        (status = 200, description = "Deterministic Article 30(1) controller or Article 30(2) processor export attachment (CSV or JSON)", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid role, format, or asOf date/timestamp", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 422, description = "Export exceeds size limit", body = ApiError),
        (status = 500, description = "Export could not be generated", body = ApiError)
    )
)]
pub async fn direct_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<DirectExportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let cutoff = query
        .as_of
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(AsOfCutoff::parse)
        .transpose()?;
    let rendered = store::build_export(
        &mut tx,
        &member.workspace_id,
        query.processing_role,
        query.format,
        cutoff.as_ref(),
        query.separator,
    )
    .await?;
    store::record_direct_export_event(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let suffix = cutoff
        .as_ref()
        .map(|c| format!("-{}", c.label.replace(':', "-")))
        .unwrap_or_default();
    let filename = format!(
        "processing-activities-{}{suffix}.{}",
        query.processing_role.as_str(),
        query.format.extension()
    );
    let digest = HeaderValue::from_str(&rendered.content_digest).map_err(|_| invalid())?;
    Ok(open_compliance_core::attachment::response_with_headers(
        query.format.content_type(),
        &filename,
        rendered.bytes,
        [(HeaderName::from_static("x-content-digest"), digest)],
    ))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/exports",
    operation_id = "listProcessingActivityExports",
    params(PagedQuery),
    responses(
        (status = 200, description = "Saved deterministic register export snapshots, newest first", body = ProcessingActivityExportPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 500, description = "Exports could not be read", body = ApiError)
    )
)]
pub async fn list_exports(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PagedQuery>, QueryRejection>,
) -> Result<Json<ProcessingActivityExportPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (exports, next_before) =
        store::list_saved_exports(&mut tx, &member.workspace_id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProcessingActivityExportPage {
        access: member,
        exports,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/processing-activities/exports",
    operation_id = "createProcessingActivityExport",
    request_body = CreateProcessingActivityExport,
    responses(
        (status = 201, description = "Deterministic export snapshot saved", body = ProcessingActivityExportResponse),
        (status = 200, description = "Original export snapshot for an identical retry", body = ProcessingActivityExportResponse),
        (status = 400, description = "Invalid role, format, asOf, or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 409, description = "Request ID reused with different export parameters", body = ApiError),
        (status = 422, description = "Export exceeds size limit", body = ApiError),
        (status = 500, description = "Export could not be stored", body = ApiError)
    )
)]
pub async fn create_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateProcessingActivityExport>, JsonRejection>,
) -> Result<(StatusCode, Json<ProcessingActivityExportResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (status, export) = store::create_saved_export(&mut tx, &member, &input).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProcessingActivityExportResponse {
            access: member,
            export,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/processing-activities/exports/{exportId}/download",
    operation_id = "downloadProcessingActivityExport",
    params(("exportId" = String, Path, description = "Saved export snapshot ID")),
    responses(
        (status = 200, description = "Stored deterministic export attachment bytes", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid export ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Export unavailable in this scope", body = ApiError),
        (status = 500, description = "Export could not be read", body = ApiError)
    )
)]
pub async fn download_export(
    State(state): State<AppState>,
    Path(export_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let export_id = positive_id(&export_id)?;
    let stored = store::load_saved_export(&mut tx, &member.workspace_id, export_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let filename = format!(
        "processing-activities-{}-export-{}.{}",
        stored.processing_role.as_str(),
        stored.id,
        stored.format.extension()
    );
    let digest = HeaderValue::from_str(&stored.content_digest).map_err(|_| invalid())?;
    Ok(open_compliance_core::attachment::response_with_headers(
        stored.format.content_type(),
        &filename,
        stored.content_bytes,
        [(HeaderName::from_static("x-content-digest"), digest)],
    ))
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/processing-activity-exports",
    operation_id = "listEngagementProcessingActivityExports",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        PagedQuery
    ),
    responses(
        (status = 200, description = "Saved Article 30 exports selected for the engagement, newest export ID first", body = EngagementProcessingExportPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 500, description = "Selected exports could not be read", body = ApiError)
    )
)]
pub async fn list_engagement_exports(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<PagedQuery>, QueryRejection>,
) -> Result<Json<EngagementProcessingExportPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (exports, next_before) =
        store::list_engagement_exports(&mut tx, &member, &id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EngagementProcessingExportPage {
        access: member,
        exports,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/audit-engagements/{id}/processing-activity-exports",
    operation_id = "selectEngagementProcessingActivityExport",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = SelectEngagementProcessingExport,
    responses(
        (status = 201, description = "Export selected for the engagement", body = EngagementProcessingExportResponse),
        (status = 200, description = "Export was already selected for the engagement", body = EngagementProcessingExportResponse),
        (status = 400, description = "Invalid export ID or payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, capability, or session binding refused", body = ApiError),
        (status = 404, description = "Engagement or export unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is completed or revoked", body = ApiError),
        (status = 500, description = "Selection could not be recorded", body = ApiError)
    )
)]
pub async fn select_engagement_export(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SelectEngagementProcessingExport>, JsonRejection>,
) -> Result<(StatusCode, Json<EngagementProcessingExportResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    let (status, selection) =
        store::select_engagement_export(&mut tx, &member, &id, &input.export_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(EngagementProcessingExportResponse {
            access: member,
            selection,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/audit-engagements/{id}/processing-activity-exports/{exportId}",
    operation_id = "removeEngagementProcessingActivityExport",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("exportId" = String, Path, description = "Selected export snapshot ID")
    ),
    responses(
        (status = 204, description = "Export selection removed from the engagement"),
        (status = 400, description = "Invalid export ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or capability refused", body = ApiError),
        (status = 404, description = "Engagement or selection unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is completed or revoked", body = ApiError),
        (status = 500, description = "Selection could not be removed", body = ApiError)
    )
)]
pub async fn remove_engagement_export(
    State(state): State<AppState>,
    Path((id, export_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let export_id = positive_id(&export_id)?;
    store::remove_engagement_export(&mut tx, &member, &id, export_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/processing-activity-exports/{exportId}/download",
    operation_id = "downloadEngagementProcessingActivityExport",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("exportId" = String, Path, description = "Selected export snapshot ID")
    ),
    responses(
        (status = 200, description = "Stored deterministic export attachment selected in this engagement", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid export ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Engagement or selected export unavailable in this scope", body = ApiError),
        (status = 500, description = "Selected export could not be read", body = ApiError)
    )
)]
pub async fn download_engagement_export(
    State(state): State<AppState>,
    Path((id, export_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let export_id = positive_id(&export_id)?;
    let stored = store::download_engagement_export(&mut tx, &member, &id, export_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let filename = format!(
        "processing-activities-{}-export-{}.{}",
        stored.processing_role.as_str(),
        stored.id,
        stored.format.extension()
    );
    let digest = HeaderValue::from_str(&stored.content_digest).map_err(|_| invalid())?;
    Ok(open_compliance_core::attachment::response_with_headers(
        stored.format.content_type(),
        &filename,
        stored.content_bytes,
        [(HeaderName::from_static("x-content-digest"), digest)],
    ))
}
