use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    EvidenceRequest, EvidenceRequestResponse, assignee_eligibility, bind_actor, by_id,
    tell_assignee,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlActivity, TEXT_MAX, record_activity, retirement::require_not_retired,
        revisions::require_control,
    },
    errors::{self, conflict, invalid},
    valid_id,
    validation::{positive_id, text},
};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReassignEvidenceRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// An active operator or participant other than the current assignee.
    assignee_member_id: String,
    /// The assignee when the request was read. When somebody else has it by now, nothing changes and
    /// the answer is 409 `revision_changed`. Without it, the request moves whoever has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_assignee_member_id: Option<String>,
    reason: String,
}

#[utoipa::path(
    post, path="/api/controls/{id}/evidence-requests/{evidence_request_id}/reassign", operation_id="reassignControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID"),("evidence_request_id"=String,Path,description="Evidence request ID")),
    request_body=ReassignEvidenceRequest,
    responses(
        (status=200, description="Original reassignment for an exact retry", body=EvidenceRequestResponse),
        (status=201, description="Request moved to the new assignee; the reason and the earlier assignee are kept and recorded in Activity", body=EvidenceRequestResponse),
        (status=400, description="Invalid reason or assignee, or the request is already assigned to that member", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin or actor binding refused", body=ApiError),
        (status=404, description="Control, request or assignee unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused, another assignee than the expected one, or the request does not wait for a submission", body=ApiError),
        (status=422, description="The assignee's role may not be asked for evidence (evidence_request_assignee_role_not_allowed)", body=ApiError),
        (status=500, description="Reassignment could not be recorded", body=ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReassignEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let control_id = positive_id(&id)?;
    let request_id = positive_id(&request_id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.assignee_member_id) {
        return Err(invalid());
    }
    input.reason = text(&input.reason, TEXT_MAX)?;
    let serialized = serde_json::to_vec(&(request_id, &input.assignee_member_id, &input.reason))
        .map_err(|_| invalid())?;
    let digest = Sha256::digest(serialized);
    require_control(&mut tx, &member, control_id, true).await?;
    if let Some(request) = replay(
        &mut tx,
        &member,
        control_id,
        request_id,
        &input.request_id,
        &digest,
    )
    .await?
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceRequestResponse::seen_by(member, request)),
        ));
    }
    require_not_retired(&mut tx, &member, control_id).await?;
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    if !request.awaiting_submission() {
        return Err(request.not_waiting(ErrorCode::EvidenceRequestNotOpen));
    }
    if request.assignee_member_id == input.assignee_member_id {
        return Err(invalid());
    }
    if input
        .expected_assignee_member_id
        .is_some_and(|expected| expected != request.assignee_member_id)
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    assignee_eligibility(&mut tx, &member.workspace_id, &input.assignee_member_id).await??;
    sqlx::query(
        "INSERT INTO control_evidence_request_reassignments (workspace_id,control_id,evidence_request_id,
             from_member_id,to_member_id,reason,reassigned_by_member_id,request_id,request_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(&request.assignee_member_id)
    .bind(&input.assignee_member_id)
    .bind(&input.reason)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id=$4
         WHERE (workspace_id,control_id,id)=($1,$2,$3)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(&input.assignee_member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_activity(
        &mut tx,
        &member,
        control_id,
        request.control_revision,
        ControlActivity::EvidenceRequestReassigned,
    )
    .await?;
    tell_assignee(
        &mut tx,
        &member.workspace_id,
        Some(&member.member_id),
        control_id,
        request_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(EvidenceRequestResponse::seen_by(member, request)),
    ))
}

async fn replay(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
    nonce: &str,
    digest: &[u8],
) -> Result<Option<EvidenceRequest>, AppError> {
    let recorded: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT evidence_request_id,request_digest FROM control_evidence_request_reassignments
         WHERE workspace_id=$1 AND control_id=$2 AND reassigned_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(&member.member_id)
    .bind(nonce)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((saved_id, saved_digest)) = recorded else {
        return Ok(None);
    };
    if saved_id != request_id || saved_digest != digest {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    by_id(connection, member, control_id, request_id)
        .await
        .map(Some)
}
