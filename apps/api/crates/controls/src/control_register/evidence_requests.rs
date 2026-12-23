use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::Datelike;

use super::{
    ControlQuery, PAGE_SIZE,
    retirement::require_not_retired,
    revisions::{batch_ids, current_revision, require_control, require_own_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, invalid},
    limits, valid_id,
    validation::{positive_id, text},
};

pub mod files;
mod queries;
pub mod reassign;
pub mod register;
pub mod review;
pub mod roles;
mod submit;
mod types;

pub use queries::{
    PINNED_REQUEST_JOINS, REQUEST_AWAITING_SUBMISSION, pinned_request_fields, tell_assignee,
};
pub(crate) use queries::{REQUEST_UNANSWERED, request_period_covered};
pub use submit::{__path_submit, submit};
pub use types::{
    BulkCreateEvidenceRequest, BulkEvidenceRequestResponse, CreateEvidenceRequest,
    EvidenceRequestPage, EvidenceRequestResponse, SubmitEvidenceRequest,
};

pub(crate) use submit::{
    PreparedTokenSubmission, TokenSubmission, prepare_token_upload, record_token_upload,
    token_submission_by_key,
};

pub(super) use queries::assignee_eligibility;

use queries::{
    NewEvidenceRequest, answerable_request, bind_actor, by_id, insert_request, issued_request,
    issued_requests_by_request_id, request_select, visible_request,
};
use types::EvidenceRequest;

#[utoipa::path(
    get, path="/api/controls/{id}/evidence-requests", operation_id="listControlEvidenceRequests",
    params(("id"=String,Path,description="Control ID"), ("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200, description="Up to 30 evidence requests across control revisions", body=EvidenceRequestPage),
        (status=400, description="Invalid control ID or cursor", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=404, description="Control or requests unavailable in this scope", body=ApiError),
        (status=500, description="Evidence requests could not be read", body=ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<EvidenceRequestPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut requests = sqlx::query_as::<_, EvidenceRequest>(sqlx::AssertSqlSafe(format!(
        "{} AND ($3::bigint IS NULL OR request.id<$3) ORDER BY request.id DESC LIMIT $4",
        request_select(&member),
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if requests.len() > PAGE_SIZE {
        requests.truncate(PAGE_SIZE);
        requests.last().map(|request| request.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceRequestPage {
        access: member,
        requests,
        next_before,
    }))
}

#[utoipa::path(
    get, path="/api/controls/{id}/evidence-requests/{evidence_request_id}", operation_id="getControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID"),("evidence_request_id"=String,Path,description="Evidence request ID")),
    responses(
        (status=200, description="Saved request with its control title, pinned scope, latest submission and review, earlier returned submissions, reassignments and due date changes. An operator opens any request of the workspace; a participant only one assigned to them", body=EvidenceRequestResponse),
        (status=400, description="Invalid control or evidence request ID", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=404, description="Evidence request unavailable in this scope", body=ApiError),
        (status=500, description="Evidence request could not be read", body=ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRequestResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let request = visible_request(
        &mut tx,
        &member,
        positive_id(&id)?,
        positive_id(&request_id)?,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceRequestResponse::seen_by(member, request)))
}

#[utoipa::path(
    post, path="/api/controls/{id}/evidence-requests", operation_id="createControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID")), request_body=CreateEvidenceRequest,
    responses(
        (status=200, description="Original request for identical input", body=EvidenceRequestResponse),
        (status=201, description="Evidence requested for the selected control revision", body=EvidenceRequestResponse),
        (status=400, description="Invalid request, assignee or due date", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin, actor binding or role refused", body=ApiError),
        (status=404, description="Control or assignee unavailable in this scope", body=ApiError),
        (status=409, description="Revision changed or request ID already used", body=ApiError),
        (status=422, description="The assignee's role may not be asked for evidence (evidence_request_assignee_role_not_allowed)", body=ApiError),
        (status=500, description="Evidence request could not be recorded", body=ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.expected_revision < 1
        || !valid_id(&input.assignee_member_id)
        || !(1..=9999).contains(&input.due_on.year())
    {
        return Err(invalid());
    }
    input.prompt = text(&input.prompt, limits::TEXT_MAX)?;
    require_control(&mut tx, &member, id, false).await?;
    require_own_control(&mut tx, &member, id).await?;
    let (existing, eligible) = match issued_request(&mut tx, &member, id, &input.request_id).await?
    {
        Some(saved) => (Some(saved), Ok(())),
        None => {
            let eligible =
                assignee_eligibility(&mut tx, &member.workspace_id, &input.assignee_member_id)
                    .await?;
            require_control(&mut tx, &member, id, true).await?;
            require_own_control(&mut tx, &member, id).await?;
            (
                issued_request(&mut tx, &member, id, &input.request_id).await?,
                eligible,
            )
        }
    };
    let (status, request) = if let Some(saved) = existing {
        if saved.control_revision != input.expected_revision
            || saved.prompt != input.prompt
            || saved.due_on != input.due_on
            || saved.first_assignee() != input.assignee_member_id
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, saved)
    } else {
        require_not_retired(&mut tx, &member, id).await?;
        eligible?;
        if current_revision(&mut tx, &member, id).await? != input.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let request_id = insert_request(
            &mut tx,
            &member,
            id,
            NewEvidenceRequest {
                control_revision: input.expected_revision,
                assignee_member_id: &input.assignee_member_id,
                prompt: &input.prompt,
                due_on: input.due_on,
                request_id: &input.request_id,
            },
        )
        .await?;
        (
            StatusCode::CREATED,
            by_id(&mut tx, &member, id, request_id).await?,
        )
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(EvidenceRequestResponse::seen_by(member, request)),
    ))
}

#[utoipa::path(
    post, path="/api/controls/evidence-requests", operation_id="bulkCreateControlEvidenceRequests",
    request_body=BulkCreateEvidenceRequest,
    responses(
        (status=200, description="Original requests for an exact retry", body=BulkEvidenceRequestResponse),
        (status=201, description="Evidence requested for each selected control at its current revision", body=BulkEvidenceRequestResponse),
        (status=400, description="Invalid control list, prompt, assignee or due date", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin, actor binding or role refused", body=ApiError),
        (status=404, description="A control or assignee is unavailable in this scope", body=ApiError),
        (status=409, description="Request ID already used for another request", body=ApiError),
        (status=422, description="The assignee's role may not be asked for evidence (evidence_request_assignee_role_not_allowed)", body=ApiError),
        (status=500, description="Evidence requests could not be recorded", body=ApiError)
    )
)]
pub async fn bulk_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkCreateEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkEvidenceRequestResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.assignee_member_id) || !(1..=9999).contains(&input.due_on.year()) {
        return Err(invalid());
    }
    input.prompt = text(&input.prompt, limits::TEXT_MAX)?;
    let control_ids = batch_ids(&input.control_ids)?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('control-evidence-request-batch'::text, $1::text, $2::text, $3::text)::text, 0))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let existing = issued_requests_by_request_id(&mut tx, &member, &input.request_id).await?;
    if !existing.is_empty() {
        if existing.len() != control_ids.len() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let mut by_control: HashMap<String, EvidenceRequest> = existing
            .into_iter()
            .map(|request| (request.control_id.clone(), request))
            .collect();
        let mut ordered = Vec::with_capacity(control_ids.len());
        for control_id in &control_ids {
            let Some(saved) = by_control.remove(&control_id.to_string()) else {
                return Err(conflict(ErrorCode::RequestIdReused));
            };
            if saved.prompt != input.prompt
                || saved.due_on != input.due_on
                || saved.first_assignee() != input.assignee_member_id
            {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            ordered.push(saved);
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(BulkEvidenceRequestResponse::seen_by(member, ordered)),
        ));
    }

    assignee_eligibility(&mut tx, &member.workspace_id, &input.assignee_member_id).await??;
    let sorted_ids: BTreeSet<i64> = control_ids.iter().copied().collect();
    for control_id in sorted_ids {
        require_control(&mut tx, &member, control_id, true).await?;
        require_not_retired(&mut tx, &member, control_id).await?;
    }
    let mut created = Vec::with_capacity(control_ids.len());
    for control_id in control_ids {
        let revision = current_revision(&mut tx, &member, control_id).await?;
        let request_id = insert_request(
            &mut tx,
            &member,
            control_id,
            NewEvidenceRequest {
                control_revision: revision,
                assignee_member_id: &input.assignee_member_id,
                prompt: &input.prompt,
                due_on: input.due_on,
                request_id: &input.request_id,
            },
        )
        .await?;
        created.push(by_id(&mut tx, &member, control_id, request_id).await?);
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(BulkEvidenceRequestResponse::seen_by(member, created)),
    ))
}
