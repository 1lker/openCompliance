use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    check_review_store::{self as store, Action, Receipt},
    checks, errors,
    limits::{FOLLOW_UP_TEXT_LIMIT, TEXT_MAX},
    validation,
};

pub mod exceptions;
mod queries;
mod types;

pub use queries::{
    CheckLock, evidence_revision, require_check, valid_revision, workspace_evidence_revisions,
};
pub use types::{
    CreateFollowUpRequest, EvidenceRevision, FollowUpResponseRequest, RecordDispositionRequest,
    ReplayAcknowledgement, ResolveFollowUpRequest, ReviewMutationResponse, ReviewResponse,
};

pub(crate) use queries::{authorize, authorize_member, workspace_evidence_revision};

use queries::{
    database_error, database_write_error, require_check_row, store_error, store_write_error,
    unavailable, valid_reference,
};
use types::{Binding, ReplayKind, ReviewErrorBody};

type ReviewResult = Result<Json<ReviewResponse>, AppError>;
type MutationResult = Result<(StatusCode, Json<ReviewMutationResponse>), AppError>;

#[utoipa::path(
    get,
    path = "/api/checks/{id}/review",
    operation_id = "getCheckReview",
    params(("id" = String, Path, description = "Workspace check ID")),
    responses(
        (status = 200, description = "Evidence revision and review history", body = ReviewResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Check access was withdrawn (`audit_record_withdrawn`) or restricted to redacted derivatives only (`unredacted_export_restricted`) for this reviewer", body = ApiError),
        (status = 404, description = "Check unavailable in this scope", body = ApiError),
        (status = 500, description = "Review unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ReviewResult {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    let revision = evidence_revision(&state, &mut tx, &member, &id).await?;
    let review = store::read(&mut tx, &member, &id, &revision.digest)
        .await
        .map_err(store_error)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "review_read",
        Some(&id),
    )
    .await
    .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    Ok(Json(ReviewResponse {
        review,
        evidence: revision.evidence,
    }))
}

#[utoipa::path(
    get,
    path = "/api/checks/{id}/review/revisions/{digest}",
    operation_id = "getReviewedEvidenceRevision",
    params(("id" = String, Path, description = "Workspace check ID"), ("digest" = String, Path, description = "Recorded SHA-256 revision")),
    responses(
        (status = 200, description = "Evidence snapshot retained for a recorded review, exception, retest, or operator-accessible control evidence link", body = Receipt),
        (status = 400, description = "Invalid digest", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Check access restricted or withdrawn for this reviewer", body = ApiError),
        (status = 404, description = "Check or revision unavailable in this scope", body = ApiError),
        (status = 409, description = "Receipt was deleted under retention or DSR erasure; its digest tombstone remains", body = ApiError),
        (status = 500, description = "Review unavailable", body = ApiError)
    )
)]
pub async fn read_revision(
    State(state): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Receipt>, AppError> {
    if !valid_revision(&digest) {
        return Err(errors::invalid());
    }
    let (tx, member) = authorize_member(&state, &headers).await?;
    let mut tx = checks::reviewer_guard::enforce_reviewer_check_access(tx, &member, &id).await?;
    require_check_row(&mut tx, &member, &id, CheckLock::Read, true).await?;
    sqlx::query_scalar::<_, bool>(
        "SELECT true WHERE EXISTS (
             SELECT 1 FROM review_mutation_requests WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3
         ) OR EXISTS (
             SELECT 1 FROM check_exception_proposals WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3
         ) OR EXISTS (
             SELECT 1 FROM check_exception_retests WHERE workspace_id=$1 AND proof_check_id=$2 AND proof_evidence_revision_digest=$3
         ) OR ($4 AND EXISTS (
             SELECT 1 FROM control_evidence_links WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3
         ))",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .bind(member.is_operator())
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(errors::not_found)?;
    let receipt = store::receipt(&mut tx, &member, &id, &digest)
        .await
        .map_err(store_error)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "review_read",
        Some(&id),
    )
    .await
    .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    Ok(Json(receipt))
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/review/disposition",
    operation_id = "recordReviewDisposition",
    params(("id" = String, Path, description = "Workspace check ID")),
    request_body = RecordDispositionRequest,
    responses(
        (status = 200, description = "Recorded disposition and review history or replay acknowledgement", body = ReviewMutationResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Reviewer or session binding required", body = ApiError),
        (status = 404, description = "Check unavailable in this scope", body = ApiError),
        (status = 409, description = "Review or evidence revision conflict", body = ReviewErrorBody),
        (status = 500, description = "Review unavailable", body = ApiError)
    )
)]
pub async fn disposition(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordDispositionRequest>, JsonRejection>,
) -> MutationResult {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let rationale =
        validation::multiline_text(&payload.rationale, TEXT_MAX, ErrorCode::RationaleRequired)?;
    mutate(
        &state,
        &headers,
        &id,
        payload.binding,
        Action::Disposition {
            disposition: payload.disposition,
            rationale,
        },
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/review/follow-ups",
    operation_id = "createReviewFollowUp",
    params(("id" = String, Path, description = "Workspace check ID")),
    request_body = CreateFollowUpRequest,
    responses(
        (status = 201, description = "Follow-up opened", body = ReviewResponse),
        (status = 200, description = "Committed follow-up request acknowledged", body = ReplayAcknowledgement),
        (status = 400, description = "Invalid request or observation", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Reviewer or session binding required", body = ApiError),
        (status = 404, description = "Check unavailable in this scope", body = ApiError),
        (status = 409, description = "Review or evidence revision conflict", body = ReviewErrorBody),
        (status = 500, description = "Review unavailable", body = ApiError)
    )
)]
pub async fn request_follow_up(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateFollowUpRequest>, JsonRejection>,
) -> MutationResult {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let prompt = validation::multiline_text(
        &payload.prompt,
        FOLLOW_UP_TEXT_LIMIT,
        ErrorCode::PromptRequired,
    )?;
    let observation_id = payload
        .observation_id
        .as_deref()
        .map(|value| validation::multiline_text(value, 256, ErrorCode::InvalidObservation))
        .transpose()?;
    mutate(
        &state,
        &headers,
        &id,
        payload.binding,
        Action::Request {
            observation_id,
            prompt,
        },
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/review/follow-ups/{followUpId}/responses",
    operation_id = "respondToReviewFollowUp",
    params(("id" = String, Path, description = "Workspace check ID"), ("followUpId" = String, Path, description = "Decimal follow-up ID")),
    request_body = FollowUpResponseRequest,
    responses(
        (status = 200, description = "Response recorded or replay acknowledgement", body = ReviewMutationResponse),
        (status = 400, description = "Invalid response", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or session binding required", body = ApiError),
        (status = 404, description = "Follow-up unavailable in this scope", body = ApiError),
        (status = 409, description = "Review or evidence revision conflict", body = ReviewErrorBody),
        (status = 500, description = "Review unavailable", body = ApiError)
    )
)]
pub async fn respond(
    State(state): State<AppState>,
    Path((id, follow_up_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<FollowUpResponseRequest>, JsonRejection>,
) -> MutationResult {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let source_reference = payload
        .source_reference
        .as_deref()
        .map(|value| validation::multiline_text(value, 512, ErrorCode::InvalidSourceReference))
        .transpose()?;
    if source_reference
        .as_deref()
        .is_some_and(|value| !valid_reference(value))
    {
        return Err(errors::invalid_code(ErrorCode::InvalidSourceReference));
    }
    let note = validation::multiline_text(&payload.note, TEXT_MAX, ErrorCode::NoteRequired)?;
    mutate(
        &state,
        &headers,
        &id,
        payload.binding,
        Action::Respond {
            follow_up_id: validation::positive_id(&follow_up_id)?,
            note,
            source_reference,
        },
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/review/follow-ups/{followUpId}/resolve",
    operation_id = "resolveReviewFollowUp",
    params(("id" = String, Path, description = "Workspace check ID"), ("followUpId" = String, Path, description = "Decimal follow-up ID")),
    request_body = ResolveFollowUpRequest,
    responses(
        (status = 200, description = "Follow-up resolved or replay acknowledgement", body = ReviewMutationResponse),
        (status = 400, description = "Invalid resolution", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Reviewer or session binding required", body = ApiError),
        (status = 404, description = "Follow-up unavailable in this scope", body = ApiError),
        (status = 409, description = "Review or evidence revision conflict", body = ReviewErrorBody),
        (status = 500, description = "Review unavailable", body = ApiError)
    )
)]
pub async fn resolve(
    State(state): State<AppState>,
    Path((id, follow_up_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ResolveFollowUpRequest>, JsonRejection>,
) -> MutationResult {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let resolution_note = payload
        .resolution_note
        .as_deref()
        .map(|value| {
            validation::multiline_text(
                value,
                crate::limits::REVIEW_MESSAGE_MAX,
                ErrorCode::InvalidRequest,
            )
        })
        .transpose()?;
    mutate(
        &state,
        &headers,
        &id,
        payload.binding,
        Action::Resolve {
            follow_up_id: validation::positive_id(&follow_up_id)?,
            resolution_note,
        },
    )
    .await
}

async fn mutate(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    binding: Binding,
    action: Action,
) -> MutationResult {
    if !crate::valid_id(&binding.request_id) || !valid_revision(&binding.evidence_revision_digest) {
        return Err(errors::invalid());
    }
    let (mut tx, member) = authorize(state, headers, id, true).await?;
    if member.workspace_id != binding.workspace_id {
        return Err(errors::not_found());
    }
    if member.member_id != binding.member_id {
        return Err(errors::forbidden(ErrorCode::SessionChanged));
    }
    if store::recorded_request(
        &mut tx,
        &member,
        id,
        &binding.evidence_revision_digest,
        &binding.request_id,
        &action,
    )
    .await
    .map_err(store_error)?
    {
        store::receipt(&mut tx, &member, id, &binding.evidence_revision_digest)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(database_error)?;
        return Ok((
            StatusCode::OK,
            Json(ReviewMutationResponse::Acknowledged(
                ReplayAcknowledgement {
                    kind: ReplayKind::ReplayAcknowledged,
                    workspace_id: member.workspace_id,
                    member_id: member.member_id,
                    check_id: id.to_owned(),
                    evidence_revision_digest: binding.evidence_revision_digest,
                    request_id: binding.request_id,
                },
            )),
        ));
    }
    let revision = evidence_revision(state, &mut tx, &member, id).await?;
    if revision.digest != binding.evidence_revision_digest {
        return Err(AppError::with_payload(
            StatusCode::CONFLICT,
            ErrorCode::RevisionChanged,
            ReviewErrorBody {
                error: ErrorCode::RevisionChanged,
                current_revision_digest: Some(revision.digest),
            },
        ));
    }
    store::save_receipt(
        &mut tx,
        &member,
        id,
        &revision.digest,
        &revision.evidence,
        revision.capture_digest(),
    )
    .await
    .map_err(store_error)?;
    let status = if matches!(&action, Action::Request { .. }) {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    store::apply(
        &mut tx,
        &member,
        id,
        &revision.digest,
        &binding.request_id,
        action,
    )
    .await
    .map_err(store_write_error)?;
    let review = store::read(&mut tx, &member, id, &revision.digest)
        .await
        .map_err(store_error)?;
    tx.commit().await.map_err(database_error)?;
    Ok((
        status,
        Json(ReviewMutationResponse::Updated(Box::new(ReviewResponse {
            review,
            evidence: revision.evidence,
        }))),
    ))
}
