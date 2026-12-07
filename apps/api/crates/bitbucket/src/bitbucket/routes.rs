//! Operator HTTP routes for the Bitbucket Cloud connector.
//!
//! All 8 endpoints require `Members(ADMINISTER)` at route registration, enforce private mode and
//! origin checks on mutations, and follow the external-network transaction boundary rule
//! (`access::current_member` before HTTP calls, `access::require_same_member` as the first
//! statement in the recording transaction).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    TokenSeal,
    client::{ApiToken, BitbucketClient, SourceError, validate_api_base_url},
    constants::{
        EVENT_CONNECTED, EVENT_DISCONNECTED, EVENT_MANUAL_EVIDENCE_RECORDED,
        EVENT_REPOSITORY_DECIDED, EVENT_RETROSPECTIVE_APPROVED, EVENT_SCHEDULE_CONFIGURED,
        LATEST_UTC_OFFSET_SECONDS, MANUAL_CUSTODIAN_REF_MAX, MANUAL_TITLE_MAX, MAX_REASON_CHARS,
        SCOPE_PURPOSES, normalize_id, valid_branch_name, valid_email, valid_slug, valid_uuid,
    },
    rules::{
        MANUAL_RULE_IDS, ManualEvidenceRecord, NotCoveredEntry, RepositoryDecision,
        RetrospectiveApprovalRecord, WORKSPACE_2FA_REQUIRED, compute_not_covered,
    },
    schedule::{self, RunError, TriggerContext},
    store::{self, NewConnection, NewManualEvidence, RepositoryView, RunSummary, StoredConnection},
};
use crate::{
    ApiError, ApiFailure, AppState, access, api_error,
    connector_contract::{
        Outcome, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    people::PersonRef,
};

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_bitbucket_request")
}

fn require_seal(seal: Option<Extension<Arc<TokenSeal>>>) -> Result<Arc<TokenSeal>, ApiFailure> {
    seal.map(|Extension(seal)| seal)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "encryption_secret_required"))
}

fn clean_text(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && trimmed.chars().count() <= max_chars
        && !trimmed.chars().any(char::is_control))
    .then(|| trimmed.to_owned())
}

/// One required read-only Bitbucket Cloud API scope and why the connector needs it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketScopePurpose)]
pub struct ScopePurpose {
    pub scope: &'static str,
    pub reason: &'static str,
}

/// Active or disconnected Bitbucket Cloud connection summary (never includes the token).
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketConnectionDetails)]
pub struct ConnectionDetails {
    pub bb_workspace: String,
    #[schema(required = true)]
    pub account_email: Option<String>,
    pub api_base_url: String,
    #[schema(required = true)]
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
    #[schema(required = true)]
    pub next_due_at: Option<DateTime<Utc>>,
    pub connected: bool,
    pub connected_at: DateTime<Utc>,
    pub connected_by: PersonRef,
    #[schema(required = true)]
    pub disconnected_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub disconnected_by: Option<PersonRef>,
}

impl From<StoredConnection> for ConnectionDetails {
    fn from(stored: StoredConnection) -> Self {
        Self {
            bb_workspace: stored.bb_workspace,
            account_email: stored.account_email,
            api_base_url: stored.api_base_url,
            interval_hours: stored.interval_hours,
            schedule_enabled: stored.schedule_enabled,
            next_due_at: stored.next_due_at,
            connected: stored.disconnected_at.is_none(),
            connected_at: stored.connected_at,
            connected_by: stored.connected_by,
            disconnected_at: stored.disconnected_at,
            disconnected_by: stored.disconnected_by,
        }
    }
}

/// Full Bitbucket Cloud connector state returned to operators.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketConnectionView)]
pub struct BitbucketConnectionView {
    pub encryption_configured: bool,
    pub required_scopes: Vec<ScopePurpose>,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    pub repositories: Vec<RepositoryView>,
    pub not_covered: Vec<NotCoveredEntry>,
    pub retrospective_approvals: Vec<RetrospectiveApprovalRecord>,
    pub manual_evidence: Vec<ManualEvidenceRecord>,
    #[schema(required = true)]
    pub latest_run: Option<RunSummary>,
    pub health: HealthState,
}

async fn build_view(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
    encryption_configured: bool,
) -> Result<BitbucketConnectionView, ApiFailure> {
    let stored = store::connection(conn, workspace, false)
        .await
        .map_err(access::unavailable)?;
    let repositories = store::list_repositories(conn, workspace)
        .await
        .map_err(access::unavailable)?;
    let stored_decisions: Vec<_> = repositories
        .iter()
        .map(|repo| super::rules::StoredRepositoryDecision {
            repository_uuid: repo.repository_uuid.clone(),
            slug: repo.slug.clone(),
            full_name: repo.full_name.clone(),
            main_branch: repo.main_branch.clone(),
            production_branch: repo.production_branch.clone(),
            is_private: repo.is_private,
            accessible: repo.accessible,
            decision: repo.decision,
            decided_name: repo.decided_name.clone(),
            out_of_scope_reason: repo.out_of_scope_reason.clone(),
        })
        .collect();
    let accessible_repos: Vec<_> = repositories
        .iter()
        .filter(|repo| repo.accessible)
        .map(|repo| super::client::RepositoryInfo {
            uuid: repo.repository_uuid.clone(),
            slug: repo.slug.clone(),
            full_name: repo.full_name.clone(),
            main_branch: repo.main_branch.clone(),
            is_private: Some(repo.is_private),
            updated_on: Some(repo.last_seen_at),
        })
        .collect();
    let not_covered = compute_not_covered(&accessible_repos, &stored_decisions, true);
    let retrospective_approvals = store::list_retrospective_approvals(conn, workspace)
        .await
        .map_err(access::unavailable)?;
    let manual_evidence = store::latest_manual_evidence(conn, workspace)
        .await
        .map_err(access::unavailable)?;
    let latest_run = store::latest_run(conn, workspace)
        .await
        .map_err(access::unavailable)?;
    let health = health::current(conn, workspace, Provider::Bitbucket)
        .await
        .map_err(access::unavailable)?;
    Ok(BitbucketConnectionView {
        encryption_configured,
        required_scopes: SCOPE_PURPOSES
            .iter()
            .map(|(scope, reason)| ScopePurpose { scope, reason })
            .collect(),
        connection: stored.map(ConnectionDetails::from),
        repositories,
        not_covered,
        retrospective_approvals,
        manual_evidence,
        latest_run,
        health,
    })
}

/// Request to connect a Bitbucket Cloud workspace with a scoped read-only API token.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketConnectRequest)]
pub struct ConnectRequest {
    /// Bitbucket Cloud workspace slug.
    pub bb_workspace: String,
    /// Scoped API token of a dedicated read-only service account (never an app password).
    pub api_token: String,
    /// Optional Atlassian account email for Basic authentication with the scoped API token.
    #[serde(default)]
    pub account_email: Option<String>,
    /// Optional API origin override; production only accepts `https://api.bitbucket.org`.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Optional scheduled collection cadence in hours (1..=168).
    #[serde(default)]
    pub interval_hours: Option<i32>,
    /// Whether scheduled collection starts immediately.
    #[serde(default)]
    pub schedule_enabled: bool,
}

impl std::fmt::Debug for ConnectRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectRequest")
            .field("bb_workspace", &self.bb_workspace)
            .field("schedule_enabled", &self.schedule_enabled)
            .finish_non_exhaustive()
    }
}

/// Request to configure the Bitbucket Cloud scheduled collection cadence.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketScheduleRequest)]
pub struct ScheduleRequest {
    #[serde(default)]
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
}

/// Request to mark a Bitbucket Cloud repository selected (in scope) or out of scope.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketDecideRepositoryRequest)]
pub struct DecideRepositoryRequest {
    pub decision: RepositoryDecision,
    /// Confirmed production branch name when `decision` is `selected`.
    #[serde(default)]
    pub production_branch: Option<String>,
    /// Required explanation when `decision` is `out_of_scope`.
    #[serde(default)]
    pub out_of_scope_reason: Option<String>,
}

/// Request to record an independent retrospective approval for an emergency pull request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketRetrospectiveApprovalRequest)]
pub struct RetrospectiveApprovalRequest {
    pub repository_uuid: String,
    pub pull_request_id: i64,
    /// Optional Bitbucket user UUID of the retrospective approver (checked against PR author).
    #[serde(default)]
    pub approver_bitbucket_uuid: Option<String>,
    /// When the retrospective approval was granted (defaults to current UTC time).
    #[serde(default)]
    pub approved_at: Option<DateTime<Utc>>,
    pub reason: String,
}

/// Allowed manual evidence outcomes for the three admin-only Bitbucket Cloud checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketManualEvidenceOutcome)]
pub enum ManualEvidenceOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl ManualEvidenceOutcome {
    fn into_outcome(self) -> Outcome {
        match self {
            Self::Passed => Outcome::Passed,
            Self::Failed => Outcome::Failed,
            Self::InsufficientEvidence => Outcome::InsufficientEvidence,
        }
    }
}

/// Request to record manual evidence for one of the three admin-only Bitbucket Cloud tests.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketManualEvidenceRequest)]
pub struct ManualEvidenceRequest {
    pub rule_id: String,
    /// Repository UUID (for branch restriction / required approval rules) or Bitbucket workspace
    /// slug (for `bitbucket-workspace-2fa-required`).
    pub target_id: String,
    /// Production branch covered (required for the two repository rules; omitted for workspace 2SV).
    #[serde(default)]
    pub production_branch: Option<String>,
    /// Optional ID of an uploaded PNG/JPEG/PDF screenshot in Open Compliance Evidence documents.
    #[serde(default)]
    pub evidence_document_id: Option<i64>,
    pub title: String,
    pub evidence_date: NaiveDate,
    pub custodian_ref: String,
    pub digest: String,
    pub outcome: ManualEvidenceOutcome,
    #[serde(default)]
    pub notes: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/connectors/bitbucket",
    operation_id = "readBitbucketConnection",
    responses(
        (status = 200, description = "Bitbucket Cloud connection state, repositories, manual evidence, retrospective approvals, latest run, and health", body = BitbucketConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<BitbucketConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let response = build_view(&mut tx, &member.workspace_id, seal.is_some()).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/connect",
    operation_id = "connectBitbucket",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "Connected Bitbucket Cloud workspace and synced initial repository listing", body = BitbucketConnectionView),
        (status = 400, description = "Invalid Bitbucket workspace, token, email, API origin, or schedule", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 409, description = "Encryption secret missing, token refused (401), scope denied (403), or workspace not found", body = ApiError),
        (status = 502, description = "Bitbucket Cloud rate limited or unavailable", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<BitbucketConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let seal = require_seal(seal)?;
    let Json(input) = payload.map_err(|_| invalid())?;

    if !valid_slug(&input.bb_workspace) {
        return Err(invalid());
    }
    let bb_workspace = normalize_id(&input.bb_workspace);
    let token = ApiToken::parse(&input.api_token).ok_or_else(invalid)?;
    let account_email = match input.account_email.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(email) if valid_email(email) => Some(email.to_owned()),
        Some(_) => return Err(invalid()),
    };
    let origin = validate_api_base_url(input.api_base_url.as_deref(), state.access.secure())
        .ok_or_else(invalid)?;
    if input.schedule_enabled && input.interval_hours.is_none() {
        return Err(invalid());
    }
    if let Some(hours) = input.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(invalid());
    }

    let client = BitbucketClient::new(origin.clone())
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "bitbucket_unavailable"))?;
    let deadline = Instant::now() + schedule::budget();
    let ws = client
        .workspace(&token, account_email.as_deref(), &bb_workspace, deadline)
        .await
        .map_err(|failure| match failure.error {
            SourceError::Authentication => {
                api_error(StatusCode::CONFLICT, "bitbucket_token_refused")
            }
            SourceError::ScopeDenied | SourceError::WorkspaceAdminRequired => {
                api_error(StatusCode::CONFLICT, "bitbucket_scope_denied")
            }
            SourceError::NotFound => {
                api_error(StatusCode::CONFLICT, "bitbucket_workspace_not_found")
            }
            SourceError::RateLimited => {
                api_error(StatusCode::BAD_GATEWAY, "bitbucket_rate_limited")
            }
            SourceError::PaginationGap
            | SourceError::Unavailable
            | SourceError::InvalidResponse => {
                api_error(StatusCode::BAD_GATEWAY, "bitbucket_unavailable")
            }
        })?;
    let repos = client
        .repositories(&token, account_email.as_deref(), &bb_workspace, deadline)
        .await;
    if let Some(failure) = &repos.failure {
        match failure.error {
            SourceError::Authentication => {
                return Err(api_error(StatusCode::CONFLICT, "bitbucket_token_refused"));
            }
            SourceError::ScopeDenied => {
                return Err(api_error(StatusCode::CONFLICT, "bitbucket_scope_denied"));
            }
            SourceError::RateLimited => {
                return Err(api_error(StatusCode::BAD_GATEWAY, "bitbucket_rate_limited"));
            }
            _ => {}
        }
    }

    let sealed_token = seal
        .seal(&member.workspace_id, &bb_workspace, &token)
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "bitbucket_seal_failed"))?;

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    store::upsert_connection(
        &mut tx,
        &member,
        NewConnection {
            bb_workspace: &bb_workspace,
            account_email: account_email.as_deref(),
            sealed_token: &sealed_token,
            api_base_url: origin.as_str().trim_end_matches('/'),
            interval_hours: input.interval_hours,
            schedule_enabled: input.schedule_enabled,
        },
    )
    .await
    .map_err(access::unavailable)?;
    store::sync_repositories(
        &mut tx,
        &member.workspace_id,
        &repos.items,
        repos.complete(),
    )
    .await
    .map_err(access::unavailable)?;
    health::record(
        &mut tx,
        &member.workspace_id,
        Provider::Bitbucket,
        HealthChange {
            state: HealthState::Configured,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_CONNECTED,
        Some(&ws.slug),
    )
    .await
    .map_err(access::unavailable)?;
    let response = build_view(&mut tx, &member.workspace_id, true).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/disconnect",
    operation_id = "disconnectBitbucket",
    responses(
        (status = 200, description = "Disconnected Bitbucket Cloud, wiped sealed token, and stopped scheduled collection", body = BitbucketConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Bitbucket Cloud connection in this workspace", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<BitbucketConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let disconnected = store::disconnect(&mut tx, &member)
        .await
        .map_err(access::unavailable)?;
    if !disconnected {
        return Err(hidden());
    }
    health::record(
        &mut tx,
        &member.workspace_id,
        Provider::Bitbucket,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_DISCONNECTED,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let response = build_view(&mut tx, &member.workspace_id, seal.is_some()).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/runs",
    operation_id = "runBitbucketTests",
    responses(
        (status = 200, description = "Completed on-demand Bitbucket Cloud collection run", body = BitbucketConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Bitbucket Cloud connection in this workspace", body = ApiError),
        (status = 409, description = "Encryption secret missing", body = ApiError),
        (status = 500, description = "Run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<BitbucketConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let seal = require_seal(seal)?;

    schedule::run_for_workspace(
        &state.pool,
        &seal,
        &member.workspace_id,
        state.access.secure(),
        TriggerContext::Manual {
            state: &state,
            headers: &headers,
            member: &member,
        },
    )
    .await
    .map_err(|error| match error {
        RunError::NotConnected => hidden(),
        RunError::Refused(status, code) => api_error(status, code),
        RunError::Database => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bitbucket_run_unavailable",
        ),
    })?;

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let response = build_view(&mut tx, &member.workspace_id, true).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/schedule",
    operation_id = "configureBitbucketSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "Updated Bitbucket Cloud schedule", body = BitbucketConnectionView),
        (status = 400, description = "Invalid interval or schedule state", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Bitbucket Cloud connection in this workspace", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<BitbucketConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.schedule_enabled && input.interval_hours.is_none() {
        return Err(invalid());
    }
    if let Some(hours) = input.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(invalid());
    }
    let updated = store::update_schedule(
        &mut tx,
        &member.workspace_id,
        input.interval_hours,
        input.schedule_enabled,
    )
    .await
    .map_err(access::unavailable)?;
    if !updated {
        return Err(hidden());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let response = build_view(&mut tx, &member.workspace_id, seal.is_some()).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/repositories/{repositoryUuid}",
    operation_id = "decideBitbucketRepository",
    params(("repositoryUuid" = String, Path, description = "Immutable Bitbucket repository UUID")),
    request_body = DecideRepositoryRequest,
    responses(
        (status = 200, description = "Recorded repository scope decision and production branch", body = BitbucketConnectionView),
        (status = 400, description = "Invalid repository UUID, production branch, or out-of-scope reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Repository not found in this workspace", body = ApiError)
    )
)]
pub async fn decide_repository(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    Path(repository_uuid): Path<String>,
    payload: Result<Json<DecideRepositoryRequest>, JsonRejection>,
) -> Result<Json<BitbucketConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let repository_uuid = repository_uuid.trim();
    if !valid_uuid(repository_uuid) {
        return Err(invalid());
    }
    let (production_branch, reason) = match input.decision {
        RepositoryDecision::Selected => {
            let branch = match input.production_branch.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(branch) if valid_branch_name(branch) => Some(branch.to_owned()),
                Some(_) => return Err(invalid()),
            };
            (branch, None)
        }
        RepositoryDecision::OutOfScope => {
            let reason = input
                .out_of_scope_reason
                .as_deref()
                .and_then(|value| clean_text(value, MAX_REASON_CHARS))
                .ok_or_else(invalid)?;
            (None, Some(reason))
        }
    };

    let updated = store::decide_repository(
        &mut tx,
        &member,
        repository_uuid,
        input.decision,
        production_branch.as_deref(),
        reason.as_deref(),
    )
    .await
    .map_err(access::unavailable)?;
    if !updated {
        return Err(hidden());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_REPOSITORY_DECIDED,
        Some(repository_uuid),
    )
    .await
    .map_err(access::unavailable)?;
    let response = build_view(&mut tx, &member.workspace_id, seal.is_some()).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/retrospective-approvals",
    operation_id = "recordBitbucketRetrospectiveApproval",
    request_body = RetrospectiveApprovalRequest,
    responses(
        (status = 200, description = "Recorded retrospective approval for an emergency pull request", body = RetrospectiveApprovalRecord),
        (status = 400, description = "Invalid repository UUID, pull request ID, approver UUID, or reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Repository not found in this workspace", body = ApiError)
    )
)]
pub async fn record_retrospective_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RetrospectiveApprovalRequest>, JsonRejection>,
) -> Result<Json<RetrospectiveApprovalRecord>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;

    let repository_uuid = input.repository_uuid.trim();
    if !valid_uuid(repository_uuid) || input.pull_request_id <= 0 {
        return Err(invalid());
    }
    let approver_bb_uuid = match input.approver_bitbucket_uuid.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(uuid) if valid_uuid(uuid) => Some(uuid.to_owned()),
        Some(_) => return Err(invalid()),
    };
    let reason = clean_text(&input.reason, MAX_REASON_CHARS).ok_or_else(invalid)?;
    let approved_at = input.approved_at.unwrap_or_else(Utc::now);

    if store::repository_exists(&mut tx, &member.workspace_id, repository_uuid)
        .await
        .map_err(access::unavailable)?
        .is_none()
    {
        return Err(hidden());
    }

    let record = store::upsert_retrospective_approval(
        &mut tx,
        &member,
        repository_uuid,
        input.pull_request_id,
        approver_bb_uuid.as_deref(),
        approved_at,
        &reason,
    )
    .await
    .map_err(access::unavailable)?;

    let event_ref = format!("{repository_uuid}#{}", input.pull_request_id);
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_RETROSPECTIVE_APPROVED,
        Some(&event_ref),
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(record))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/manual-evidence",
    operation_id = "recordBitbucketManualEvidence",
    request_body = ManualEvidenceRequest,
    responses(
        (status = 200, description = "Recorded manual evidence for an admin-only Bitbucket Cloud rule", body = ManualEvidenceRecord),
        (status = 400, description = "Invalid rule ID, branch, date, title, custodian reference, digest, or notes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Target repository, Bitbucket workspace, or evidence document not found in this workspace", body = ApiError)
    )
)]
pub async fn record_manual_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ManualEvidenceRequest>, JsonRejection>,
) -> Result<Json<ManualEvidenceRecord>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;

    let rule_id = input.rule_id.trim();
    if !MANUAL_RULE_IDS.contains(&rule_id) {
        return Err(invalid());
    }
    let is_workspace_rule = rule_id == WORKSPACE_2FA_REQUIRED.id;
    let title = clean_text(&input.title, MANUAL_TITLE_MAX).ok_or_else(invalid)?;
    let custodian_ref =
        clean_text(&input.custodian_ref, MANUAL_CUSTODIAN_REF_MAX).ok_or_else(invalid)?;
    let digest = input.digest.trim();
    if digest.is_empty()
        || digest.len() > 128
        || !digest.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid());
    }
    let notes = match input.notes.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(value) => Some(clean_text(value, MAX_REASON_CHARS).ok_or_else(invalid)?),
    };
    let latest_today =
        (Utc::now() + TimeDelta::seconds(i64::from(LATEST_UTC_OFFSET_SECONDS))).date_naive();
    if input.evidence_date > latest_today {
        return Err(invalid());
    }

    if let Some(doc_id) = input.evidence_document_id {
        if doc_id <= 0 {
            return Err(invalid());
        }
        if !store::evidence_document_exists(&mut tx, &member.workspace_id, doc_id)
            .await
            .map_err(access::unavailable)?
        {
            return Err(hidden());
        }
    }

    let (target_id, target_name, production_branch) = if is_workspace_rule {
        if input
            .production_branch
            .as_deref()
            .is_some_and(|branch| !branch.trim().is_empty())
        {
            return Err(invalid());
        }
        if !valid_slug(&input.target_id) {
            return Err(invalid());
        }
        let requested_slug = normalize_id(&input.target_id);
        let stored = store::connection(&mut tx, &member.workspace_id, false)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(hidden)?;
        if normalize_id(&stored.bb_workspace) != requested_slug {
            return Err(hidden());
        }
        (stored.bb_workspace.clone(), stored.bb_workspace, None)
    } else {
        let repo_uuid = input.target_id.trim();
        if !valid_uuid(repo_uuid) {
            return Err(invalid());
        }
        let branch = input
            .production_branch
            .as_deref()
            .map(str::trim)
            .filter(|branch| valid_branch_name(branch))
            .ok_or_else(invalid)?;
        let (full_name, _) = store::repository_exists(&mut tx, &member.workspace_id, repo_uuid)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(hidden)?;
        (repo_uuid.to_owned(), full_name, Some(branch.to_owned()))
    };

    let record = store::insert_manual_evidence(
        &mut tx,
        &member,
        NewManualEvidence {
            rule_id,
            target_id: &target_id,
            target_name: &target_name,
            production_branch: production_branch.as_deref(),
            evidence_document_id: input.evidence_document_id,
            title: &title,
            evidence_date: input.evidence_date,
            custodian_ref: &custodian_ref,
            digest,
            outcome: input.outcome.into_outcome(),
            notes: notes.as_deref(),
        },
    )
    .await
    .map_err(access::unavailable)?;

    let record_ref = record.id.to_string();
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_MANUAL_EVIDENCE_RECORDED,
        Some(&record_ref),
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(record))
}
