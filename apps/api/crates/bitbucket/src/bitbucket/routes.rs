//! Operator HTTP routes for the Bitbucket Cloud connector.
//!
//! All endpoints require workspace administration in private mode. Writes also require
//! direct sign-in and an origin check. Network calls follow the transaction boundary rule
//! (`access::current_member` before HTTP calls, `access::require_same_member` as the first
//! statement in the recording transaction).

use open_compliance_connectors::saved_settings::{self, Candidate, CredentialUpdate};
use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use tokio::time::Instant;
use utoipa::ToSchema;

pub use super::store::{RepositoryView, RunSummary, TestResult};
use super::{
    Config,
    client::{ApiToken, BitbucketClient, SourceError, validate_api_base_url},
    constants::{
        EVENT_CONNECTED, EVENT_DISCONNECTED, EVENT_MANUAL_EVIDENCE_RECORDED,
        EVENT_REPOSITORY_DECIDED, EVENT_RETROSPECTIVE_APPROVED, EVENT_SCHEDULE_CONFIGURED,
        LATEST_UTC_OFFSET_SECONDS, MANUAL_CUSTODIAN_REF_MAX, MANUAL_TITLE_MAX, MAX_REASON_CHARS,
        SCOPE_PURPOSES, TOKEN_FILE_ENV, normalize_id, valid_braced_uuid, valid_branch_name,
        valid_email, valid_uuid, valid_workspace_slug,
    },
    rules::{
        MANUAL_RULE_IDS, ManualEvidenceRecord, NotCoveredEntry, RepositoryDecision,
        RetrospectiveApprovalRecord, WORKSPACE_2FA_REQUIRED, compute_not_covered,
    },
    schedule::{self, RunError, TriggerContext},
    store::{self, NewConnection, NewManualEvidence, StoredConnection},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    connector_contract::{
        Outcome, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory, errors, evidence_store,
    people::{self, PersonRef},
};

/// Axum router extension carrying this deployment's Bitbucket Cloud configuration when enabled.
pub type BitbucketConfig = Option<Extension<Arc<Config>>>;

/// The Bitbucket Cloud configuration for the member's own workspace; any other workspace sees
/// none.
pub fn configured_for(bitbucket: &BitbucketConfig, workspace: &str) -> Option<Arc<Config>> {
    bitbucket
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

/// Verify the proposed credentials against the existing target. Drop the pool lease
/// before calling the provider and leave all writes to the guarded settings transaction.
pub async fn prepare_replacement(
    pool: &sqlx::PgPool,
    workspace: &str,
    ext: &Option<Extension<Arc<Config>>>,
    candidate: &Candidate<'_>,
) -> Result<Option<CredentialUpdate>, AppError> {
    let stored = {
        let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
        store::connection(&mut conn, workspace, false)
            .await
            .map_err(errors::database_unavailable)?
    };
    let Some(stored) = stored.filter(|row| row.disconnected_at.is_none()) else {
        return Ok(None);
    };
    let config = configured_for(ext, workspace)
        .ok_or_else(|| errors::conflict(ErrorCode::ConnectorUnavailable))?;
    let refused = || errors::conflict(ErrorCode::SecretReferenceUnverified);
    let field = "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE";
    if !candidate.only(&[field]) {
        return Err(errors::invalid());
    }
    let token = candidate
        .get(field)
        .and_then(ApiToken::parse)
        .ok_or_else(refused)?;
    let origin =
        validate_api_base_url(Some(&stored.api_base_url), config.secure()).ok_or_else(refused)?;
    let client = BitbucketClient::new(origin).map_err(|_| refused())?;
    let until = Instant::now() + schedule::budget();
    let email = stored.account_email.as_deref();
    let target = &stored.bb_workspace;
    let ws = client
        .workspace(&token, email, target, until)
        .await
        .map_err(|_| refused())?;
    if normalize_id(&ws.slug) != normalize_id(target)
        || client
            .repositories(&token, email, target, until)
            .await
            .failure
            .is_some()
    {
        return Err(refused());
    }
    let sealed = config
        .seal()
        .seal(workspace, target, &token)
        .ok_or_else(refused)?;
    Ok(Some(sqlx::query("UPDATE bitbucket_connections SET sealed_token = $3,
        claim_fence = claim_fence + 1 WHERE workspace_id = $1 AND claim_fence = $2 AND disconnected_at IS NULL")
        .bind(workspace.to_owned()).bind(stored.claim_fence).bind(sealed)))
}

fn bad_bitbucket_request() -> AppError {
    errors::invalid_code(ErrorCode::InvalidBitbucketRequest)
}

fn require_config(bitbucket: &BitbucketConfig, workspace: &str) -> Result<Arc<Config>, AppError> {
    configured_for(bitbucket, workspace)
        .ok_or_else(|| errors::conflict(ErrorCode::BitbucketNotConfigured))
}

fn clean_text(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && trimmed.chars().count() <= max_chars
        && !trimmed.chars().any(char::is_control))
    .then(|| trimmed.to_owned())
}

fn parse_sha256_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("sha256:")?;
    evidence_store::validate_digest(hex).ok()?;
    Some(trimmed.to_owned())
}

/// Finishes disconnecting Bitbucket Cloud in the caller's transaction after
/// `connector_inventory::store::lock` has locked the inventory row.
///
/// Called by both `POST /api/connectors/inventory/bitbucket/disconnect` and
/// `POST /api/connectors/bitbucket/disconnect` so both paths atomically mark
/// `connector_inventory.disconnected_at`, wipe `bitbucket_connections.sealed_token`, stop
/// scheduling, bump `claim_fence`, reset health to `NotConfigured`, and record
/// `bitbucket_disconnected` once while preserving all historical runs, checks, and receipts.
pub async fn finish_disconnect(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    was_inventory_connected: bool,
) -> Result<bool, sqlx::Error> {
    if was_inventory_connected {
        connector_inventory::store::set_connected(
            &mut *connection,
            workspace,
            Provider::Bitbucket,
            false,
            member_id,
        )
        .await?;
    }
    let disconnected_row = store::disconnect(&mut *connection, workspace, member_id).await?;
    let changed = disconnected_row || was_inventory_connected;
    if changed {
        health::record(
            &mut *connection,
            workspace,
            Provider::Bitbucket,
            HealthChange {
                state: HealthState::NotConfigured,
                reason: None,
            },
        )
        .await?;
        access::event(
            &mut *connection,
            workspace,
            member_id,
            EVENT_DISCONNECTED,
            None,
        )
        .await?;
    }
    Ok(changed)
}

/// Conflict response returned when an operator attempts to connect a different Bitbucket Cloud
/// workspace while another workspace is still actively connected.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketWorkspaceConflict)]
pub struct WorkspaceConflictError {
    pub error: ErrorCode,
    pub current_workspace: String,
    pub requested_workspace: String,
    pub message: String,
}

/// Possible HTTP 409 response bodies returned by `POST /api/connectors/bitbucket/connect`.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = BitbucketConnectConflict)]
pub enum ConnectConflictResponse {
    Api(ApiError),
    WorkspaceConflict(WorkspaceConflictError),
}

fn workspace_conflict(current: &str, requested: &str) -> AppError {
    AppError::with_payload(
        StatusCode::CONFLICT,
        ErrorCode::BitbucketWorkspaceAlreadyConnected,
        WorkspaceConflictError {
            error: ErrorCode::BitbucketWorkspaceAlreadyConnected,
            current_workspace: current.to_owned(),
            requested_workspace: requested.to_owned(),
            message: format!(
                "Bitbucket Cloud is currently connected to workspace `{current}`; disconnect before connecting to workspace `{requested}`."
            ),
        },
    )
}

/// Bad-request response naming the rejected Bitbucket retrospective approver ID (325-48).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketRetrospectiveApproverError)]
pub struct RetrospectiveApproverError {
    pub error: ErrorCode,
    pub approver_bitbucket_uuid: String,
    pub message: String,
}

/// Possible HTTP 400 response bodies returned by
/// `POST /api/connectors/bitbucket/retrospective-approvals`.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = BitbucketRetrospectiveApprovalBadRequest)]
pub enum RetrospectiveApprovalBadRequest {
    Api(ApiError),
    Approver(RetrospectiveApproverError),
}

fn invalid_approver(code: ErrorCode, approver_id: &str, message: String) -> AppError {
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        code,
        RetrospectiveApproverError {
            error: code,
            approver_bitbucket_uuid: approver_id.to_owned(),
            message,
        },
    )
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

impl ConnectionDetails {
    fn from_stored(stored: StoredConnection, inventory_disconnected: bool) -> Self {
        Self {
            bb_workspace: stored.bb_workspace,
            account_email: stored.account_email,
            api_base_url: stored.api_base_url,
            interval_hours: stored.interval_hours,
            schedule_enabled: stored.schedule_enabled && !inventory_disconnected,
            next_due_at: (!inventory_disconnected)
                .then_some(stored.next_due_at)
                .flatten(),
            connected: stored.disconnected_at.is_none() && !inventory_disconnected,
            connected_at: stored.connected_at,
            connected_by: stored.connected_by,
            disconnected_at: stored.disconnected_at,
            disconnected_by: stored.disconnected_by,
        }
    }
}

/// Full Bitbucket Cloud connector state returned to operators.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketConnectionView)]
pub struct BitbucketConnectionView {
    pub access: access::Member,
    pub configured: bool,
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

/// Adds the recorders' display names for the connector's page. Evidence holds their member ID alone.
async fn name_recorders(
    conn: &mut PgConnection,
    workspace: &str,
    approvals: &mut [RetrospectiveApprovalRecord],
) -> Result<(), AppError> {
    let members: Vec<String> = approvals
        .iter()
        .map(|approval| approval.approver_member_id.clone())
        .collect();
    let names = people::display_names(conn, workspace, &members)
        .await
        .map_err(errors::database_unavailable)?;
    for approval in approvals {
        approval.recorded_by_name = names.get(&approval.approver_member_id).cloned();
    }
    Ok(())
}

async fn build_view(
    conn: &mut PgConnection,
    member: access::Member,
    configured: bool,
) -> Result<BitbucketConnectionView, AppError> {
    let workspace = member.workspace_id.as_str();
    let stored = store::connection(conn, workspace, false)
        .await
        .map_err(errors::database_unavailable)?;
    let inventory_disconnected =
        connector_inventory::collection_state(conn, workspace, Provider::Bitbucket, configured)
            .await
            .map_err(errors::database_unavailable)?
            == connector_inventory::CollectionState::Disconnected;
    let repositories = store::list_repositories(conn, workspace)
        .await
        .map_err(errors::database_unavailable)?;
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
            is_private: repo.is_private,
            updated_on: Some(repo.last_seen_at),
        })
        .collect();
    let not_covered = compute_not_covered(&accessible_repos, &stored_decisions, true);
    let mut retrospective_approvals = store::list_retrospective_approvals(conn, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    name_recorders(conn, workspace, &mut retrospective_approvals).await?;
    let manual_evidence = store::latest_manual_evidence(conn, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let latest_run = store::latest_run(conn, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let health = health::current(conn, workspace, Provider::Bitbucket)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(BitbucketConnectionView {
        access: member,
        configured,
        encryption_configured: configured,
        required_scopes: SCOPE_PURPOSES
            .iter()
            .map(|(scope, reason)| ScopePurpose { scope, reason })
            .collect(),
        connection: stored.map(|row| ConnectionDetails::from_stored(row, inventory_disconnected)),
        repositories,
        not_covered,
        retrospective_approvals,
        manual_evidence,
        latest_run,
        health,
    })
}

/// Request to connect a Bitbucket Cloud workspace. The scoped read-only API token is read
/// exclusively from `OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE` on the server and is never accepted in
/// JSON request bodies.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketConnectRequest)]
pub struct ConnectRequest {
    /// Bitbucket Cloud workspace slug (lowercase letters, digits, hyphens, underscores, or braced UUID).
    pub bb_workspace: String,
    /// Optional Atlassian account email for Basic authentication with the scoped API token.
    #[serde(default)]
    pub account_email: Option<String>,
    /// Test-only loopback origin override; absent from production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[serde(default)]
    #[schema(ignore)]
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

/// Request to record or replace an independent retrospective approval for an emergency pull
/// request. `approvedAt` is always stamped server-side from database time and is never accepted
/// from clients.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketRetrospectiveApprovalRequest)]
pub struct RetrospectiveApprovalRequest {
    pub repository_uuid: String,
    pub pull_request_id: i64,
    /// Required Bitbucket braced user UUID (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`) of an
    /// identity read for this Bitbucket workspace who is not the author of the pull request.
    pub approver_bitbucket_uuid: String,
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
    /// Optional ID of an uploaded screenshot/export in Open Compliance Evidence documents. When
    /// set, the document version is pinned and `digest` is derived from (or verified against)
    /// `evidence_document_versions.content_digest`.
    #[serde(default)]
    pub evidence_document_id: Option<i64>,
    /// Optional explicit version of `evidenceDocumentId` to pin; defaults to the latest uploaded
    /// version when `evidenceDocumentId` is provided.
    #[serde(default)]
    pub evidence_document_version: Option<i32>,
    pub title: String,
    pub evidence_date: NaiveDate,
    pub custodian_ref: String,
    /// `sha256:<64 lowercase hex>` digest. Required when `evidenceDocumentId` is omitted; when
    /// `evidenceDocumentId` is linked, optional and verified against the pinned version's digest.
    #[serde(default)]
    pub digest: Option<String>,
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
    config: BitbucketConfig,
    headers: HeaderMap,
) -> Result<Json<BitbucketConnectionView>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let response = build_view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/connect",
    operation_id = "connectBitbucket",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "Connected Bitbucket Cloud workspace and synced initial repository listing", body = BitbucketConnectionView),
        (status = 400, description = "Invalid Bitbucket workspace, email, schedule, or unknown request field (such as apiToken)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 409, description = "Connector not configured, token file unreadable, token refused (401), scope denied (403), workspace not found, different workspace already connected, or concurrent disconnect", body = ConnectConflictResponse),
        (status = 502, description = "Bitbucket Cloud rate limited, unavailable, or initial repository discovery failed or truncated", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    config: BitbucketConfig,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<BitbucketConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;
    let Json(input) = payload.map_err(|_| bad_bitbucket_request())?;

    if !valid_workspace_slug(&input.bb_workspace) {
        return Err(bad_bitbucket_request());
    }
    let bb_workspace = normalize_id(&input.bb_workspace);
    let account_email = match input.account_email.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(email) if valid_email(email) => Some(email.to_owned()),
        Some(_) => return Err(bad_bitbucket_request()),
    };

    #[cfg(any(test, feature = "test-support"))]
    let requested_origin = input.api_base_url.as_deref();
    #[cfg(not(any(test, feature = "test-support")))]
    let requested_origin: Option<&str> = None;

    let origin = validate_api_base_url(requested_origin, state.access.secure())
        .ok_or_else(bad_bitbucket_request)?;
    if input.schedule_enabled && input.interval_hours.is_none() {
        return Err(bad_bitbucket_request());
    }
    if let Some(hours) = input.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(bad_bitbucket_request());
    }

    // Pre-HTTP snapshot: refuse switching to a different Bitbucket workspace while connected, and
    // record the inventory timestamp to detect any disconnect occurring while HTTP calls run.
    let (before_inventory, saved_before) = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(existing) = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            && existing.disconnected_at.is_none()
            && normalize_id(&existing.bb_workspace) != bb_workspace
        {
            return Err(workspace_conflict(&existing.bb_workspace, &bb_workspace));
        }
        let changed =
            connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::Bitbucket)
                .await
                .map_err(errors::database_unavailable)?;
        let saved = saved_settings::saved_at(&mut *conn, Provider::Bitbucket, TOKEN_FILE_ENV)
            .await
            .map_err(errors::database_unavailable)?;
        (changed, saved)
    };

    // The token comes from the server's settings, never from the request, and is read after the
    // check above: a disconnect from here on deletes it, so it must not be stored again.
    let token = config
        .read_token()
        .await
        .ok_or_else(|| errors::conflict(ErrorCode::BitbucketTokenUnreadable))?;

    let client = BitbucketClient::new(origin.clone())
        .map_err(|_| AppError::bad_gateway(ErrorCode::BitbucketUnavailable))?;
    let deadline = Instant::now() + schedule::budget();
    let ws = client
        .workspace(&token, account_email.as_deref(), &bb_workspace, deadline)
        .await
        .map_err(|failure| match failure.error {
            SourceError::Authentication => errors::conflict(ErrorCode::BitbucketTokenRefused),
            SourceError::ScopeDenied | SourceError::WorkspaceAdminRequired => {
                errors::conflict(ErrorCode::BitbucketScopeDenied)
            }
            SourceError::NotFound => errors::conflict(ErrorCode::BitbucketWorkspaceNotFound),
            SourceError::RateLimited => AppError::bad_gateway(ErrorCode::BitbucketRateLimited),
            SourceError::BranchNotFound
            | SourceError::PaginationGap
            | SourceError::Unavailable
            | SourceError::InvalidResponse
            | SourceError::ResponseTooLarge => {
                AppError::bad_gateway(ErrorCode::BitbucketUnavailable)
            }
        })?;
    let repos = client
        .repositories(&token, account_email.as_deref(), &bb_workspace, deadline)
        .await;
    if let Some(failure) = &repos.failure {
        let error = match failure.error {
            SourceError::Authentication => errors::conflict(ErrorCode::BitbucketTokenRefused),
            SourceError::ScopeDenied | SourceError::WorkspaceAdminRequired => {
                errors::conflict(ErrorCode::BitbucketScopeDenied)
            }
            SourceError::RateLimited => AppError::bad_gateway(ErrorCode::BitbucketRateLimited),
            SourceError::NotFound
            | SourceError::BranchNotFound
            | SourceError::PaginationGap
            | SourceError::Unavailable
            | SourceError::InvalidResponse
            | SourceError::ResponseTooLarge => {
                AppError::bad_gateway(ErrorCode::BitbucketUnavailable)
            }
        };
        return Err(error);
    }

    let sealed_token = config
        .seal()
        .seal(&member.workspace_id, &bb_workspace, &token)
        .ok_or_else(|| AppError::internal(ErrorCode::BitbucketSealFailed))?;
    drop(token);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    // Canonical lock order (325-56): lock `connector_inventory` `FOR UPDATE` FIRST (atomically
    // detecting any concurrent disconnect/change during upstream HTTP without a FOR SHARE upgrade),
    // THEN lock `bitbucket_connections` `FOR UPDATE`.
    let Some(inventory_row) = connector_inventory::store::lock_if_unchanged(
        &mut tx,
        &member.workspace_id,
        Provider::Bitbucket,
        std::slice::from_ref(&bb_workspace),
        &member.member_id,
        before_inventory,
    )
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    if before_inventory.is_none() && inventory_row.disconnected_at.is_some() {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    // A token can be deleted while nothing is connected, which leaves the inventory as it was.
    if saved_settings::saved_at(&mut *tx, Provider::Bitbucket, TOKEN_FILE_ENV)
        .await
        .map_err(errors::database_unavailable)?
        != saved_before
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

    // Lock any existing connection row AFTER `connector_inventory` to enforce target-switch rules
    // atomically.
    if let Some(existing) = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        && normalize_id(&existing.bb_workspace) != bb_workspace
    {
        if existing.disconnected_at.is_none() {
            return Err(workspace_conflict(&existing.bb_workspace, &bb_workspace));
        }
        // Reconnecting after disconnect to a different Bitbucket workspace purges target-scoped
        // state while preserving historical runs and check records.
        store::purge_target_data(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
    }

    if inventory_row.disconnected_at.is_some() {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Bitbucket,
            true,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }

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
    .map_err(errors::database_input)?;
    store::sync_repositories(&mut tx, &member.workspace_id, &repos.items, true)
        .await
        .map_err(errors::database_input)?;
    health::record(
        &mut tx,
        &member.workspace_id,
        Provider::Bitbucket,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_CONNECTED,
        Some(&ws.slug),
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = build_view(&mut tx, member, true).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/disconnect",
    operation_id = "disconnectBitbucket",
    responses(
        (status = 200, description = "Disconnected Bitbucket Cloud, wiped sealed token and the settings saved in the app, updated connector inventory, and stopped scheduled collection", body = BitbucketConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Bitbucket Cloud connection in this workspace", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    config: BitbucketConfig,
    headers: HeaderMap,
) -> Result<Json<BitbucketConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    // Non-locking read only to check existence and resolve bootstrap resources before taking locks
    // in canonical order (325-56: `connector_inventory` BEFORE `bitbucket_connections`).
    let Some(preview) = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::not_found());
    };
    if preview.disconnected_at.is_some() {
        return Err(errors::not_found());
    }
    let inventory_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Bitbucket,
        std::slice::from_ref(&preview.bb_workspace),
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let Some(stored) = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::not_found());
    };
    if stored.disconnected_at.is_some() {
        return Err(errors::not_found());
    }
    let changed = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        inventory_row.disconnected_at.is_none(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    if !changed {
        return Err(errors::not_found());
    }
    let forgotten = saved_settings::forget(
        &mut tx,
        Provider::Bitbucket,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let configured =
        !forgotten.unconfigured && configured_for(&config, &member.workspace_id).is_some();
    let response = build_view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    forgotten.reload();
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
        (status = 409, description = "Connector not configured or another Bitbucket Cloud run is already in progress", body = ApiError),
        (status = 500, description = "Run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: BitbucketConfig,
    headers: HeaderMap,
) -> Result<Json<BitbucketConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    schedule::run_for_workspace(
        &state.pool,
        config.seal(),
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
        RunError::NotConnected => errors::not_found(),
        RunError::Busy => errors::conflict(ErrorCode::BitbucketRunInProgress),
        RunError::Refused(status, code) => AppError::new(status, code),
        RunError::Database => AppError::internal(ErrorCode::BitbucketRunUnavailable),
        RunError::ServerBusy => errors::server_busy_error(),
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let response = build_view(&mut tx, member, true).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
    config: BitbucketConfig,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<BitbucketConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| bad_bitbucket_request())?;
    if input.schedule_enabled && input.interval_hours.is_none() {
        return Err(bad_bitbucket_request());
    }
    if let Some(hours) = input.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(bad_bitbucket_request());
    }
    let updated = store::update_schedule(
        &mut tx,
        &member.workspace_id,
        input.interval_hours,
        input.schedule_enabled,
    )
    .await
    .map_err(errors::database_input)?;
    if !updated {
        return Err(errors::not_found());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let response = build_view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
        (status = 404, description = "No active Bitbucket Cloud connection or repository not found in this workspace", body = ApiError)
    )
)]
pub async fn decide_repository(
    State(state): State<AppState>,
    config: BitbucketConfig,
    headers: HeaderMap,
    Path(repository_uuid): Path<String>,
    payload: Result<Json<DecideRepositoryRequest>, JsonRejection>,
) -> Result<Json<BitbucketConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| bad_bitbucket_request())?;
    let repository_uuid = repository_uuid.trim();
    if !valid_uuid(repository_uuid) {
        return Err(bad_bitbucket_request());
    }
    let (production_branch, reason) = match input.decision {
        RepositoryDecision::Selected => {
            let branch = match input.production_branch.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(branch) if valid_branch_name(branch) => Some(branch.to_owned()),
                Some(_) => return Err(bad_bitbucket_request()),
            };
            (branch, None)
        }
        RepositoryDecision::OutOfScope => {
            let reason = input
                .out_of_scope_reason
                .as_deref()
                .and_then(|value| clean_text(value, MAX_REASON_CHARS))
                .ok_or_else(bad_bitbucket_request)?;
            (None, Some(reason))
        }
    };

    if !store::is_actively_connected(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }

    let updated = store::decide_repository(
        &mut tx,
        &member,
        repository_uuid,
        input.decision,
        production_branch.as_deref(),
        reason.as_deref(),
    )
    .await
    .map_err(errors::database_input)?;
    if !updated {
        return Err(errors::not_found());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_REPOSITORY_DECIDED,
        Some(repository_uuid),
    )
    .await
    .map_err(errors::database_unavailable)?;
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let response = build_view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/retrospective-approvals",
    operation_id = "recordBitbucketRetrospectiveApproval",
    request_body = RetrospectiveApprovalRequest,
    responses(
        (status = 200, description = "Recorded or replaced retrospective approval stamped with server time", body = RetrospectiveApprovalRecord),
        (status = 400, description = "Invalid repository UUID, pull request ID, reason, unknown field (such as approvedAt), or missing/malformed/unknown/author approverBitbucketUuid", body = RetrospectiveApprovalBadRequest),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Bitbucket Cloud connection or repository not found in this workspace", body = ApiError)
    )
)]
pub async fn record_retrospective_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RetrospectiveApprovalRequest>, JsonRejection>,
) -> Result<Json<RetrospectiveApprovalRecord>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| bad_bitbucket_request())?;

    let repository_uuid = input.repository_uuid.trim();
    if !valid_uuid(repository_uuid) || input.pull_request_id <= 0 {
        return Err(bad_bitbucket_request());
    }
    let raw_approver = input.approver_bitbucket_uuid.trim();
    if !valid_braced_uuid(raw_approver) {
        return Err(invalid_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            raw_approver,
            format!(
                "Bitbucket retrospective approver ID `{raw_approver}` is not a valid Bitbucket braced UUID ({{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}})."
            ),
        ));
    }
    let approver_uuid = normalize_id(raw_approver);
    let reason = clean_text(&input.reason, MAX_REASON_CHARS).ok_or_else(bad_bitbucket_request)?;

    if !store::is_actively_connected(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }

    if store::repository_exists(&mut tx, &member.workspace_id, repository_uuid)
        .await
        .map_err(errors::database_unavailable)?
        .is_none()
    {
        return Err(errors::not_found());
    }

    if !store::is_known_workspace_identity(&mut tx, &member.workspace_id, &approver_uuid)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(invalid_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            raw_approver,
            format!(
                "Bitbucket retrospective approver ID `{raw_approver}` does not match any identity read for this Bitbucket workspace."
            ),
        ));
    }

    if let Some(author_uuid) = store::observed_pr_author(
        &mut tx,
        &member.workspace_id,
        repository_uuid,
        input.pull_request_id,
    )
    .await
    .map_err(errors::database_unavailable)?
        && normalize_id(&author_uuid) == approver_uuid
    {
        return Err(invalid_approver(
            ErrorCode::SelfApprovalNotAllowed,
            raw_approver,
            format!(
                "Bitbucket retrospective approver ID `{raw_approver}` is the author of pull request #{} and cannot approve their own change.",
                input.pull_request_id
            ),
        ));
    }

    let mut record = store::upsert_retrospective_approval(
        &mut tx,
        &member,
        repository_uuid,
        input.pull_request_id,
        &approver_uuid,
        &reason,
    )
    .await
    .map_err(errors::database_input)?;
    name_recorders(
        &mut tx,
        &member.workspace_id,
        std::slice::from_mut(&mut record),
    )
    .await?;

    let event_ref = format!("{repository_uuid}#{}", input.pull_request_id);
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_RETROSPECTIVE_APPROVED,
        Some(&event_ref),
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(record))
}

#[utoipa::path(
    post,
    path = "/api/connectors/bitbucket/manual-evidence",
    operation_id = "recordBitbucketManualEvidence",
    request_body = ManualEvidenceRequest,
    responses(
        (status = 200, description = "Recorded manual evidence for an admin-only Bitbucket Cloud rule", body = ManualEvidenceRecord),
        (status = 400, description = "Invalid rule ID, branch, date, title, custodian reference, digest, document version, or notes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Bitbucket Cloud connection or target repository, Bitbucket workspace, or evidence document/version not found in this workspace", body = ApiError)
    )
)]
pub async fn record_manual_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ManualEvidenceRequest>, JsonRejection>,
) -> Result<Json<ManualEvidenceRecord>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| bad_bitbucket_request())?;

    let rule_id = input.rule_id.trim();
    if !MANUAL_RULE_IDS.contains(&rule_id) {
        return Err(bad_bitbucket_request());
    }
    let is_workspace_rule = rule_id == WORKSPACE_2FA_REQUIRED.id;
    let title = clean_text(&input.title, MANUAL_TITLE_MAX).ok_or_else(bad_bitbucket_request)?;
    let custodian_ref = clean_text(&input.custodian_ref, MANUAL_CUSTODIAN_REF_MAX)
        .ok_or_else(bad_bitbucket_request)?;
    let notes = match input.notes.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(value) => Some(clean_text(value, MAX_REASON_CHARS).ok_or_else(bad_bitbucket_request)?),
    };
    let latest_today =
        (Utc::now() + TimeDelta::seconds(i64::from(LATEST_UTC_OFFSET_SECONDS))).date_naive();
    if input.evidence_date > latest_today {
        return Err(bad_bitbucket_request());
    }

    if !store::is_actively_connected(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }

    let (evidence_document_id, evidence_document_version, digest) = match input.evidence_document_id
    {
        Some(doc_id) => {
            if doc_id <= 0 || input.evidence_document_version.is_some_and(|ver| ver <= 0) {
                return Err(bad_bitbucket_request());
            }
            open_compliance_core::document_access::require_readable(&mut tx, &member, doc_id)
                .await?;
            let Some((version, content_digest)) = store::evidence_document_version(
                &mut tx,
                &member.workspace_id,
                doc_id,
                input.evidence_document_version,
            )
            .await
            .map_err(errors::database_unavailable)?
            else {
                return Err(errors::not_found());
            };
            let expected = format!("sha256:{content_digest}");
            if let Some(raw_digest) = input
                .digest
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let Some(parsed) = parse_sha256_digest(raw_digest) else {
                    return Err(bad_bitbucket_request());
                };
                if parsed != expected {
                    return Err(bad_bitbucket_request());
                }
            }
            (Some(doc_id), Some(version), expected)
        }
        None => {
            if input.evidence_document_version.is_some() {
                return Err(bad_bitbucket_request());
            }
            let digest = input
                .digest
                .as_deref()
                .and_then(parse_sha256_digest)
                .ok_or_else(bad_bitbucket_request)?;
            (None, None, digest)
        }
    };

    let (target_id, target_name, production_branch) = if is_workspace_rule {
        if input
            .production_branch
            .as_deref()
            .is_some_and(|branch| !branch.trim().is_empty())
        {
            return Err(bad_bitbucket_request());
        }
        if !valid_workspace_slug(&input.target_id) {
            return Err(bad_bitbucket_request());
        }
        let requested_slug = normalize_id(&input.target_id);
        let stored = store::connection(&mut tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
        if normalize_id(&stored.bb_workspace) != requested_slug {
            return Err(errors::not_found());
        }
        (stored.bb_workspace.clone(), stored.bb_workspace, None)
    } else {
        let repo_uuid = input.target_id.trim();
        if !valid_uuid(repo_uuid) {
            return Err(bad_bitbucket_request());
        }
        let branch = input
            .production_branch
            .as_deref()
            .map(str::trim)
            .filter(|branch| valid_branch_name(branch))
            .ok_or_else(bad_bitbucket_request)?;
        let (full_name, _) = store::repository_exists(&mut tx, &member.workspace_id, repo_uuid)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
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
            evidence_document_id,
            evidence_document_version,
            title: &title,
            evidence_date: input.evidence_date,
            custodian_ref: &custodian_ref,
            digest: &digest,
            outcome: input.outcome.into_outcome(),
            notes: notes.as_deref(),
        },
    )
    .await
    .map_err(errors::database_input)?;

    let record_ref = record.id.to_string();
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_MANUAL_EVIDENCE_RECORDED,
        Some(&record_ref),
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(record))
}
