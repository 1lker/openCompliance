//! The independent approval of an emergency change, recorded after the merge.
//!
//! The approver's account and the pull request are read from GitHub first, with no transaction
//! open. The approval is stored only when it settles the change: the pull request is judged again
//! in the same transaction, and anything but an approved emergency change stores nothing.

use std::num::NonZeroU64;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{
    CaptureResult, PREPARE_TIMEOUT, Target, connection_for, may_collect, require_collecting,
    source_error, target,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, errors,
    github_approval::{EmergencyState, emergency_state},
    github_emergency::{self, EmergencyChanges, EmergencyRule},
    github_store,
    github_transport::{CaptureError, Repository, SourceError},
    validation,
};
use open_compliance_core::limits::FOLLOW_UP_TEXT_LIMIT;

const APPROVED_EVENT: &str = "github_retrospective_approved";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitHubRetrospectiveApprovalRequest)]
pub struct ApprovalRequest {
    workspace_id: String,
    /// Selected repository ID, as a decimal string.
    repository_id: String,
    pull_request: u32,
    /// The GitHub login of the person who approved the change after the merge.
    approver_login: String,
    reason: String,
    /// The `https` address of the comment or ticket where the approver gave the approval.
    #[serde(default)]
    approval_url: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/connectors/github/retrospective-approvals",
    operation_id = "listGitHubEmergencyChanges",
    responses(
        (status = 200, description = "Emergency changes that wait for an approval, and the approvals recorded", body = EmergencyChanges),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EmergencyChanges>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let changes = github_emergency::read(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Json(changes))
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/retrospective-approvals",
    operation_id = "recordGitHubRetrospectiveApproval",
    request_body = ApprovalRequest,
    responses(
        (status = 200, description = "The approval is recorded at the server's time and the pull request judged again", body = CaptureResult),
        (status = 400, description = "Invalid pull request, reason, link or approver, an approver without access to the repository, or the pull request's own author", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No connection in the workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, the repository is not selected, the pull request is not an emergency change inside its approval window, or its approval is already recorded", body = ApiError),
        (status = 429, description = "GitHub rate limited the call", body = ApiError),
        (status = 502, description = "GitHub could not supply the pull request or the account", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApprovalRequest>, JsonRejection>,
) -> Result<Json<CaptureResult>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let Json(payload) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidRetrospectiveApproval))?;
    let number = NonZeroU64::new(u64::from(payload.pull_request))
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidPullRequest))?;
    let reason = validation::text(&payload.reason, FOLLOW_UP_TEXT_LIMIT)
        .map_err(|_| errors::invalid_code(ErrorCode::InvalidRetrospectiveApprovalReason))?;
    let approval_url = validation::approval_link(payload.approval_url.as_deref())?;
    let member = access::current_member(&state, &headers).await?;
    let connection = connection_for(&state, &member, &payload.workspace_id).await?;
    let target = target(
        &state.pool,
        connection,
        &member.workspace_id,
        Some(&payload.repository_id),
    )
    .await?;
    let Target::Selected(selected) = &target else {
        return Err(errors::invalid_code(ErrorCode::RepositoryRequired));
    };
    may_collect(&state.pool, connection, &target).await?;

    let read = tokio::time::timeout(PREPARE_TIMEOUT, async {
        let source = connection.prepare_selected(selected.id).await?;
        let approver = connection
            .transport
            .repository_account(&source, payload.approver_login.trim())
            .await?;
        let capture = connection.transport.capture_from(&source, number).await?;
        Ok::<_, CaptureError>((source.full_name().to_owned(), approver, capture))
    })
    .await
    .map_err(|_| AppError::bad_gateway(ErrorCode::SourceTimeout))?;
    let (full_name, approver, mut capture) = read.map_err(|error| match error {
        CaptureError::PullRequestNotFound => AppError::bad_gateway(ErrorCode::PullRequestNotFound),
        CaptureError::Source(error) => source_error(error),
    })?;
    if let Some(error) = capture.review_failure.or(capture.dismissal_failure) {
        return Err(source_error(error));
    }
    let approver =
        approver.ok_or_else(|| errors::invalid_code(ErrorCode::InvalidRetrospectiveApprover))?;
    if capture.snapshot.author_id == Some(approver.id) {
        return Err(errors::invalid_code(ErrorCode::SelfApprovalNotAllowed));
    }
    let (owner, name) = full_name
        .split_once('/')
        .filter(|_| capture.repository_id == Some(selected.id))
        .ok_or_else(|| source_error(SourceError::InvalidResponse))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    require_collecting(&mut tx, connection, &target).await?;
    let recorded = github_emergency::record_approval(
        &mut tx,
        &member,
        selected.id,
        number,
        &approver,
        &reason,
        approval_url.as_deref(),
    )
    .await
    .map_err(errors::database_input)?;
    if !recorded {
        return Err(errors::conflict(ErrorCode::InvalidRetrospectiveApproval));
    }
    // Judged before anything is stored: an approval that settles nothing leaves no trace.
    let rule = EmergencyRule::load(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    github_store::judge_emergency(&mut tx, &rule, &member.workspace_id, number, &mut capture)
        .await
        .map_err(errors::database_unavailable)?;
    if emergency_state(&capture.snapshot) != Some(EmergencyState::Approved) {
        return Err(errors::conflict(ErrorCode::InvalidRetrospectiveApproval));
    }
    let stored = github_store::store_capture(
        &mut tx,
        state.evidence_store.as_ref(),
        &member.workspace_id,
        &Repository { owner, name },
        number,
        capture,
    )
    .await
    .map_err(|_| AppError::internal(ErrorCode::CaptureUnavailable))?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        APPROVED_EVENT,
        Some(&stored.check_id),
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(CaptureResult {
        check_id: stored.check_id,
        outcome: stored.outcome,
    }))
}
