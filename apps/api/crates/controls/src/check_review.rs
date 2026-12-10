use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review_store::{self as store, Action, CheckReview, Disposition, Receipt},
    checks, errors,
    github_store::{self, ReviewCapture},
    limits::{FOLLOW_UP_TEXT_LIMIT, TEXT_MAX},
    validation,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Binding {
    workspace_id: String,
    member_id: String,
    /// Reuse this token only when retrying the same action.
    request_id: String,
    evidence_revision_digest: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordDispositionRequest {
    #[serde(flatten)]
    binding: Binding,
    disposition: Disposition,
    rationale: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateFollowUpRequest {
    #[serde(flatten)]
    binding: Binding,
    observation_id: Option<String>,
    prompt: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FollowUpResponseRequest {
    #[serde(flatten)]
    binding: Binding,
    note: String,
    source_reference: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResolveFollowUpRequest {
    #[serde(flatten)]
    binding: Binding,
    resolution_note: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ReviewErrorBody {
    error: ErrorCode,
    /// Present when the submitted evidence revision has changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    current_revision_digest: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviewResponse {
    #[serde(flatten)]
    review: CheckReview,
    #[schema(value_type = checks::Check)]
    evidence: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ReplayKind {
    ReplayAcknowledged,
}

/// The original request committed. Read the current review card before another action.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplayAcknowledgement {
    kind: ReplayKind,
    workspace_id: String,
    member_id: String,
    check_id: String,
    evidence_revision_digest: String,
    request_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum ReviewMutationResponse {
    Updated(Box<ReviewResponse>),
    Acknowledged(ReplayAcknowledgement),
}

pub struct EvidenceRevision {
    pub digest: String,
    pub evidence: serde_json::Value,
    pub capture: Option<ReviewCapture>,
}

impl EvidenceRevision {
    pub fn capture_digest(&self) -> Option<&str> {
        self.capture.as_ref().map(|capture| capture.digest.as_str())
    }
}

pub mod exceptions;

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
        .map(|value| validation::multiline_text(value, 1000, ErrorCode::InvalidRequest))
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

pub(crate) async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    write: bool,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let (tx, member) = authorize_member(state, headers).await?;
    let mut tx = checks::reviewer_guard::enforce_reviewer_check_access(tx, &member, id).await?;
    let lock = if write {
        CheckLock::Write
    } else {
        CheckLock::Read
    };
    require_check(&mut tx, &member, id, lock).await?;
    Ok((tx, member))
}

pub(crate) async fn authorize_member(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    access::guard(state, headers).await
}

pub enum CheckLock {
    None,
    Read,
    Write,
}

pub async fn require_check(
    connection: &mut sqlx::PgConnection,
    member: &Member,
    id: &str,
    lock: CheckLock,
) -> Result<(), AppError> {
    require_check_row(connection, member, id, lock, false).await
}

async fn require_check_row(
    connection: &mut sqlx::PgConnection,
    member: &Member,
    id: &str,
    lock: CheckLock,
    allow_tombstoned: bool,
) -> Result<(), AppError> {
    // An assignee reads only the checks their open tasks name, and an approval-only member reads
    // only the checks that have an exception proposal (pending or decided). A member holding both
    // sees their union; another check reads as not found, as an unshared check does for a reviewer.
    if !member.is_operator() {
        if member.task_scope().is_some() || member.exception_approval_scope() {
            let mut clauses = Vec::new();
            if member.task_scope().is_some() {
                clauses.push(checks::open_task_names("$2", "$3"));
            }
            if member.exception_approval_scope() {
                clauses.push(checks::exception_proposal_check("$2", "$3"));
            }
            sqlx::query_scalar::<_, bool>(&format!("SELECT true WHERE {}", clauses.join(" OR ")))
                .bind(&member.workspace_id)
                .bind(&member.member_id)
                .bind(id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(database_error)?
                .ok_or_else(errors::not_found)?;
        } else {
            sqlx::query_scalar::<_, i32>(
                "SELECT 1 FROM review_grants WHERE workspace_id = $1 AND check_id = $2 AND member_id = $3 FOR SHARE"
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(database_error)?
            .ok_or_else(errors::not_found)?;
        }
    }
    let query = match (lock, allow_tombstoned) {
        (CheckLock::None, false) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL"
        }
        (CheckLock::Read, false) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL FOR SHARE"
        }
        (CheckLock::Write, false) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL FOR UPDATE"
        }
        (CheckLock::None, true) => "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2",
        (CheckLock::Read, true) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 FOR SHARE"
        }
        (CheckLock::Write, true) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE"
        }
    };
    sqlx::query_scalar::<_, i32>(query)
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(database_error)?
        .ok_or_else(errors::not_found)?;
    Ok(())
}

pub async fn evidence_revision(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: &str,
) -> Result<EvidenceRevision, AppError> {
    let check = checks::read(tx, Some(member), id)
        .await
        .map_err(database_error)?
        .pop()
        .ok_or_else(errors::not_found)?;
    revision_of(state, tx, &member.workspace_id, id, check).await
}

/// The current evidence revision of a check as the workspace's operators read it. A member who
/// may open the check reads the same revision, so this answers for any of them.
pub(crate) async fn workspace_evidence_revision(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: &str,
) -> Result<EvidenceRevision, AppError> {
    let check = checks::read_for_operators(tx, workspace, id)
        .await
        .map_err(database_error)?
        .pop()
        .ok_or_else(errors::not_found)?;
    revision_of(state, tx, workspace, id, check).await
}

/// The current evidence revisions of several checks of a workspace, as `workspace_evidence_revision`
/// reads each, by check ID: one read of the checks and one of their captures. A check that does not
/// exist has no entry, and a check whose evidence cannot be read has its own failure.
pub async fn workspace_evidence_revisions(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    ids: &[&str],
) -> Result<HashMap<String, Result<EvidenceRevision, AppError>>, AppError> {
    let checks = checks::read_many_for_operators(tx, workspace, ids)
        .await
        .map_err(database_error)?;
    let located: Vec<(&str, &str)> = checks
        .iter()
        .map(|check| (check.id(), check.repository()))
        .collect();
    let captures =
        github_store::review_captures(tx, state.evidence_store.as_ref(), workspace, &located)
            .await
            .map_err(|_| unavailable())?;
    Ok(checks
        .into_iter()
        .zip(captures)
        .map(|(check, capture)| {
            let id = check.id().to_owned();
            let revision = capture
                .map_err(|_| unavailable())
                .and_then(|capture| revision_from(workspace, check, capture));
            (id, revision)
        })
        .collect())
}

async fn revision_of(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: &str,
    check: checks::Check,
) -> Result<EvidenceRevision, AppError> {
    let capture = github_store::review_capture(
        tx,
        state.evidence_store.as_ref(),
        workspace,
        id,
        check.repository(),
    )
    .await
    .map_err(|_| unavailable())?;
    revision_from(workspace, check, capture)
}

fn revision_from(
    workspace: &str,
    check: checks::Check,
    capture: Option<ReviewCapture>,
) -> Result<EvidenceRevision, AppError> {
    let mut evidence = serde_json::to_value(check).map_err(|_| unavailable())?;
    evidence.sort_all_objects();
    let digest = store::revision_digest(
        workspace,
        &evidence,
        capture.as_ref().map(|capture| capture.digest.as_str()),
    )
    .map_err(|error| store_error(error.into()))?;
    Ok(EvidenceRevision {
        digest,
        evidence,
        capture,
    })
}

pub fn valid_revision(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn valid_reference(value: &str) -> bool {
    if value.contains(':') {
        return url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        });
    }
    !value.starts_with("//")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./#".contains(&byte))
}

fn unavailable() -> AppError {
    AppError::internal(ErrorCode::ReviewUnavailable)
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::database_unavailable(error, ErrorCode::ReviewUnavailable)
}

fn database_write_error(error: sqlx::Error) -> AppError {
    errors::database_write(error, ErrorCode::ReviewUnavailable)
}

fn store_error(error: store::Error) -> AppError {
    match error {
        store::Error::NotFound => errors::not_found(),
        store::Error::Tombstoned => errors::conflict(ErrorCode::EvidenceTombstoned),
        store::Error::InvalidObservation => errors::invalid_code(ErrorCode::InvalidObservation),
        store::Error::Conflict(code) => errors::conflict(code),
        store::Error::Storage(error) | store::Error::InputWrite(error) => database_error(error),
    }
}

fn store_write_error(error: store::Error) -> AppError {
    match error {
        store::Error::NotFound => errors::not_found(),
        store::Error::Tombstoned => errors::conflict(ErrorCode::EvidenceTombstoned),
        store::Error::InvalidObservation => errors::invalid_code(ErrorCode::InvalidObservation),
        store::Error::Conflict(code) => errors::conflict(code),
        store::Error::InputWrite(error) => database_write_error(error),
        store::Error::Storage(error) => database_error(error),
    }
}
