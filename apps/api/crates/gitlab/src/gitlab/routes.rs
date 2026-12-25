//! Operator HTTP routes for the GitLab connector: inspect status, connect using the
//! operator-managed `OPEN_COMPLIANCE_GITLAB_TOKEN_FILE`, disconnect in step with Connector
//! Inventory, run collection windows, configure schedule, decide project scope, and record
//! server-stamped retrospective approvals for emergency merge requests.

use open_compliance_connectors::saved_settings::{self, Candidate, CredentialUpdate};
use std::{fmt, sync::Arc};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::PgConnection;
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    Config, TOKEN_FILE_SETTING,
    client::{
        ConfigError, DEFAULT_BASE_URL, GitLabClient, MAX_TOKEN_EXPIRY_WARNING_DAYS, REQUIRED_SCOPE,
        SourceError,
    },
    rules::{self, RetrospectiveApprovalReceipt, TokenExpiryWarning},
    store::{
        self, ConnectInput, ExplicitWindow, RunError, RunSummary, StoredProject, TargetConflict,
        Trigger,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
    errors,
    http_defaults::REQUEST_TIMEOUT,
    limits::FOLLOW_UP_TEXT_LIMIT,
    people::PersonRef,
    validation,
};

type GitlabConfig = Option<Extension<Arc<Config>>>;

/// Returns the deployment's GitLab configuration when it belongs to `workspace`.
pub fn configured_for(config: &GitlabConfig, workspace: &str) -> Option<Arc<Config>> {
    config
        .as_ref()
        .map(|Extension(cfg)| cfg.clone())
        .filter(|cfg| cfg.workspace() == workspace)
}

/// Verify the proposed credentials against the existing target. Drop the pool lease
/// before calling the provider and leave all writes to the guarded settings transaction.
pub async fn prepare_replacement(
    pool: &sqlx::PgPool,
    workspace: &str,
    ext: &Option<Extension<Arc<Config>>>,
    candidate: &Candidate<'_>,
) -> Result<Option<CredentialUpdate>, AppError> {
    let (stored, selected) = {
        let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
        let Some(stored) = store::connection(&mut conn, workspace, false)
            .await
            .map_err(errors::database_unavailable)?
            .filter(|row| row.disconnected_at.is_none())
        else {
            return Ok(None);
        };
        let selected: Vec<i64> = store::selected_projects(&mut conn, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(|project| project.project_id)
            .collect();
        (stored, selected)
    };
    let config = configured_for(ext, workspace)
        .ok_or_else(|| errors::conflict(ErrorCode::ConnectorUnavailable))?;
    let refused = || errors::conflict(ErrorCode::SecretReferenceUnverified);
    let field = "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE";
    if !candidate.only(&[field]) {
        return Err(errors::invalid());
    }
    let token = candidate
        .get(field)
        .and_then(super::client::AccessToken::parse)
        .ok_or_else(refused)?;
    let client = GitLabClient::connect_validated(
        &stored.base_url,
        stored.ca_cert_pem.as_deref(),
        config.secure(),
    )
    .await
    .map_err(|_| refused())?;
    // A token owner is not the target. The stored instance and selected immutable
    // project IDs survive token expiry and a move to another service account.
    let until = Some(Instant::now() + REQUEST_TIMEOUT);
    let meta = client
        .inspect_token(&token, until)
        .await
        .map_err(|_| refused())?;
    if !meta.has_only_read_api() {
        return Err(refused());
    }
    let projects = client.list_projects(&token, until).await;
    if projects.error.is_some() {
        return Err(refused());
    }
    let visible: std::collections::HashSet<_> = projects
        .items
        .into_iter()
        .map(|project| project.id)
        .collect();
    if selected.iter().any(|id| !visible.contains(id)) {
        return Err(refused());
    }
    let sealed = config
        .seal()
        .seal(workspace, &stored.base_url, &token)
        .ok_or_else(refused)?;
    Ok(Some(
        sqlx::query(
            "UPDATE gitlab_connections SET sealed_token = $3, token_name = $4, token_scopes = $5,
                token_expires_at = $6, claim_fence = claim_fence + 1
         WHERE workspace_id = $1 AND claim_fence = $2 AND disconnected_at IS NULL
           AND ARRAY(SELECT project_id FROM gitlab_projects
                     WHERE workspace_id = $1 AND decision = 'selected' ORDER BY project_id) = $7",
        )
        .bind(workspace.to_owned())
        .bind(stored.claim_fence)
        .bind(sealed)
        .bind(Some(meta.name).filter(|s| !s.trim().is_empty()))
        .bind(meta.scopes)
        .bind(meta.expires_at)
        .bind(selected),
    ))
}

/// Finishes disconnecting GitLab inside the caller's transaction (called by BOTH
/// `POST /api/connectors/inventory/gitlab/disconnect` and `POST /api/connectors/gitlab/disconnect`):
/// wipes `sealed_token`, disables schedules, bumps `claim_fence`, records
/// `HealthState::NotConfigured`, logs `"gitlab_disconnected"` once, and marks `connector_inventory`
/// disconnected when `was_inventory_connected` is `true`.
pub async fn finish_disconnect(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    was_inventory_connected: bool,
    config: &GitlabConfig,
) -> Result<bool, sqlx::Error> {
    let digests = match (
        configured_for(config, workspace),
        store::connection(connection, workspace, true).await?,
    ) {
        (Some(config), Some(stored)) => {
            config
                .digests_at_disconnect(&stored.base_url, stored.sealed_token.as_deref())
                .await
        }
        _ => None,
    };
    let disconnected_conn =
        store::disconnect_by_ids(connection, workspace, member_id, digests.as_deref()).await?;
    if was_inventory_connected {
        connector_inventory::store::set_connected(
            connection,
            workspace,
            Provider::Gitlab,
            false,
            member_id,
        )
        .await?;
    }
    let changed = disconnected_conn || was_inventory_connected;
    if changed {
        health::record_change(
            connection,
            workspace,
            Provider::Gitlab,
            HealthChange {
                state: HealthState::NotConfigured,
                reason: None,
            },
        )
        .await?;
        access::event(
            connection,
            workspace,
            member_id,
            "gitlab_disconnected",
            None,
        )
        .await?;
    }
    Ok(changed)
}

fn require_config(config: &GitlabConfig, workspace: &str) -> Result<Arc<Config>, AppError> {
    configured_for(config, workspace).ok_or_else(errors::not_found)
}

pub(crate) fn map_source_error(error: SourceError) -> AppError {
    match error {
        SourceError::Authentication => errors::conflict(ErrorCode::GitlabTokenRefused),
        SourceError::ScopeDenied => errors::conflict(ErrorCode::GitlabScopeDenied),
        SourceError::ProjectUnreachable => errors::conflict(ErrorCode::GitlabProjectUnreachable),
        SourceError::PlanUnavailable => errors::conflict(ErrorCode::GitlabPlanUnavailable),
        SourceError::RateLimited => AppError::too_many_requests(ErrorCode::GitlabRateLimited),
        SourceError::PaginationGap
        | SourceError::BranchNotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => AppError::bad_gateway(ErrorCode::GitlabUnavailable),
    }
}

/// Returned with HTTP `409 Conflict` when attempting to connect a different GitLab `baseUrl`
/// while already connected, naming both the active and requested targets.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabTargetConflictError)]
pub struct TargetConflictError {
    pub error: ErrorCode,
    pub current_base_url: String,
    pub requested_base_url: String,
    pub message: String,
}

/// OpenAPI union for `409 Conflict` responses from `POST /api/connectors/gitlab/connect`.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = GitlabConnectConflictError)]
pub enum ConnectConflictResponse {
    TargetConflict(TargetConflictError),
    Error(ApiError),
}

fn target_conflict_error(conflict: TargetConflict) -> AppError {
    let message = format!(
        "Workspace is already connected to {}; disconnect before connecting to {}",
        conflict.current_base_url, conflict.requested_base_url
    );
    AppError::with_payload(
        StatusCode::CONFLICT,
        ErrorCode::GitlabTargetConflict,
        TargetConflictError {
            error: ErrorCode::GitlabTargetConflict,
            current_base_url: conflict.current_base_url,
            requested_base_url: conflict.requested_base_url,
            message,
        },
    )
}

/// Returned with HTTP `400 Bad Request` when `POST /api/connectors/gitlab/retrospective-approvals`
/// rejects an omitted, malformed, unknown-project-identity, or self-approving GitLab username,
/// naming the rejected approver identifier.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabRetrospectiveApproverError)]
pub struct RetrospectiveApproverError {
    pub error: ErrorCode,
    pub approver_gitlab_username: String,
    pub message: String,
}

/// OpenAPI union for `400 Bad Request` responses from
/// `POST /api/connectors/gitlab/retrospective-approvals`.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = GitlabRetrospectiveApprovalBadRequest)]
pub enum RetrospectiveApprovalBadRequestResponse {
    Approver(RetrospectiveApproverError),
    Error(ApiError),
}

fn reject_retro_approver(code: ErrorCode, approver: &str, message: String) -> AppError {
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        code,
        RetrospectiveApproverError {
            error: code,
            approver_gitlab_username: approver.to_owned(),
            message,
        },
    )
}

/// Public connection metadata returned by `GET /api/connectors/gitlab`. Never includes secret bytes
/// or raw private CA PEM contents.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabConnectionDetails)]
pub struct ConnectionDetails {
    pub base_url: String,
    pub has_private_ca: bool,
    #[schema(required = true)]
    pub token_name: Option<String>,
    pub token_scopes: Vec<String>,
    #[schema(required = true)]
    pub token_expires_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub token_expiry_warning_days: Option<i32>,
    #[schema(required = true)]
    pub token_expiry_warning: Option<TokenExpiryWarning>,
    #[schema(required = true)]
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub connected_at: DateTime<Utc>,
    #[schema(required = true)]
    pub disconnected_at: Option<DateTime<Utc>>,
    pub connected_by: PersonRef,
}

/// Top-level status payload for the GitLab connector.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabConnectionStatus)]
pub struct GitlabConnectionStatus {
    pub access: Member,
    pub configured: bool,
    pub connected: bool,
    pub required_scopes: Vec<String>,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    pub projects: Vec<StoredProject>,
    #[schema(required = true)]
    pub latest_run: Option<RunSummary>,
    pub health: HealthState,
    #[schema(required = true)]
    pub health_reason: Option<CoverageReason>,
}

/// Request body for `POST /api/connectors/gitlab/connect`. The GitLab access token is read solely
/// from the operator-managed `OPEN_COMPLIANCE_GITLAB_TOKEN_FILE` on the server; unknown fields
/// (including any raw `token`) are refused.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabConnectRequest)]
pub struct ConnectRequest {
    /// GitLab base URL (`https://gitlab.com` when omitted, or self-managed HTTPS origin).
    pub base_url: Option<String>,
    /// Optional PEM-encoded private CA certificate bundle for self-managed GitLab TLS trust.
    pub ca_cert_pem: Option<String>,
    /// Optional days before token expiry (`0..=400`) to surface a health warning without affecting
    /// check outcomes.
    pub token_expiry_warning_days: Option<i32>,
    /// Optional schedule interval in hours (1..=168). Required when `scheduleEnabled` is true.
    pub interval_hours: Option<i32>,
    #[serde(default)]
    pub schedule_enabled: bool,
}

impl fmt::Debug for ConnectRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectRequest")
            .field("base_url", &self.base_url)
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .field("token_expiry_warning_days", &self.token_expiry_warning_days)
            .field("interval_hours", &self.interval_hours)
            .field("schedule_enabled", &self.schedule_enabled)
            .finish_non_exhaustive()
    }
}

/// Optional request body for `POST /api/connectors/gitlab/runs`.
#[derive(Clone, Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabRunRequest)]
pub struct RunRequest {
    pub window_from: Option<DateTime<Utc>>,
    pub window_until: Option<DateTime<Utc>>,
}

/// Deserializes a JSON field that distinguishes omitted (`None`), explicit `null` (`Some(None)`),
/// and an explicit value (`Some(Some(v))`).
fn deserialize_optional_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Request body for `POST /api/connectors/gitlab/schedule`.
/// Omitting `tokenExpiryWarningDays` preserves the existing stored threshold; passing `null`
/// clears it; passing an integer in `0..=400` updates it.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: Option<i32>,
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<i32>)]
    pub token_expiry_warning_days: Option<Option<i32>>,
}

/// Request body for `POST /api/connectors/gitlab/projects/{projectId}`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabDecideProjectRequest)]
pub struct DecideProjectRequest {
    /// Either `"selected"` or `"out_of_scope"`.
    pub decision: String,
    /// Optional override for the production branch name (defaults to GitLab `default_branch`).
    pub production_branch: Option<String>,
    /// Required when `decision` is `"out_of_scope"`.
    pub out_of_scope_reason: Option<String>,
}

/// Response body for `POST /api/connectors/gitlab/projects/{projectId}`.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabProjectDecisionResponse)]
pub struct ProjectDecisionResponse {
    pub project: StoredProject,
    pub reachable: bool,
    #[schema(required = true)]
    pub unreachable_reason: Option<String>,
}

/// Request body for `POST /api/connectors/gitlab/retrospective-approvals`.
/// `approvedAt` is stamped server-side from database UTC time and cannot be supplied by callers.
/// `approverGitlabUsername` is required, must be a well-formed GitLab username read by the
/// connector for that project, and must not be the merge request author (325-48).
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabRetrospectiveApprovalRequest)]
pub struct RetrospectiveApprovalRequest {
    pub project_id: i64,
    pub merge_request_iid: i64,
    #[serde(default)]
    #[schema(value_type = String, required = true)]
    pub approver_gitlab_username: Option<String>,
    pub reason: String,
    /// The `https` address of the comment or ticket where the approver gave the approval.
    #[serde(default)]
    pub approval_url: Option<String>,
}

async fn view(
    conn: &mut PgConnection,
    member: Member,
    configured: bool,
) -> Result<GitlabConnectionStatus, AppError> {
    let workspace = member.workspace_id.clone();
    let stored = store::connection(conn, &workspace, false)
        .await
        .map_err(errors::database_unavailable)?;
    let projects = store::projects(conn, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let health_latest = health::latest(conn, &workspace, Provider::Gitlab)
        .await
        .map_err(errors::database_unavailable)?;
    let inv_state =
        connector_inventory::collection_state(conn, &workspace, Provider::Gitlab, configured)
            .await
            .map_err(errors::database_unavailable)?;
    let now = Utc::now();
    let connected = inv_state == CollectionState::Connected
        && stored
            .as_ref()
            .is_some_and(|row| row.disconnected_at.is_none());
    let expiry_warning = stored.as_ref().and_then(|row| {
        if !connected {
            return None;
        }
        rules::token_expiry_warning(
            row.token_expires_at,
            row.token_expiry_warning_days,
            row.schedule_enabled.then_some(row.next_due_at).flatten(),
            now,
        )
    });
    let latest_run = store::latest_run(conn, &workspace, expiry_warning.clone())
        .await
        .map_err(errors::database_unavailable)?;
    let details = stored.map(|row| ConnectionDetails {
        base_url: row.base_url,
        has_private_ca: row.ca_cert_pem.is_some(),
        token_name: row.token_name,
        token_scopes: row.token_scopes,
        token_expires_at: row.token_expires_at,
        token_expiry_warning_days: row.token_expiry_warning_days,
        token_expiry_warning: expiry_warning,
        interval_hours: row.interval_hours,
        schedule_enabled: row.schedule_enabled,
        next_run_at: row
            .next_due_at
            .filter(|_| connected && row.schedule_enabled),
        connected_at: row.connected_at,
        disconnected_at: row.disconnected_at,
        connected_by: row.connected_by.0,
    });
    Ok(GitlabConnectionStatus {
        access: member,
        configured,
        connected,
        required_scopes: vec![REQUIRED_SCOPE.to_owned()],
        connection: details,
        projects,
        latest_run,
        health: health_latest.state,
        health_reason: health_latest.reason,
    })
}

fn validate_schedule_fields(
    interval_hours: Option<i32>,
    enabled: bool,
    token_expiry_warning_days: Option<i32>,
) -> Result<(), AppError> {
    if let Some(days) = token_expiry_warning_days
        && !(0..=MAX_TOKEN_EXPIRY_WARNING_DAYS).contains(&days)
    {
        return Err(errors::invalid_code(ErrorCode::InvalidExpiryWarningDays));
    }
    if enabled && interval_hours.is_none() {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if let Some(hours) = interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    Ok(())
}

/// Validates a GitLab username per GitLab's documented namespace/username syntax
/// (`https://docs.gitlab.com/user/reserved_names/#limitations-on-project-and-group-names`):
/// 1..=255 ASCII characters from `[A-Za-z0-9_.-]`, starting and ending with an alphanumeric
/// character, with no consecutive dots (`..`) and no `.git` / `.atom` suffix.
pub(crate) fn valid_gitlab_username(username: &str) -> bool {
    let bytes = username.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    let lower = username.to_ascii_lowercase();
    !lower.contains("..") && !lower.ends_with(".git") && !lower.ends_with(".atom")
}

#[utoipa::path(
    get,
    path = "/api/connectors/gitlab",
    operation_id = "readGitlabConnection",
    responses(
        (status = 200, description = "GitLab connection status, selected projects, latest run and health", body = GitlabConnectionStatus),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
) -> Result<Json<GitlabConnectionStatus>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let status = view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

/// Records the file's token as one of the address left, so that the next one is recognised as new.
async fn record_left_token(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
    digest: &[u8],
) -> Result<(), AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    store::record_left_token(&mut tx, &member.workspace_id, digest)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/connect",
    operation_id = "connectGitlab",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "GitLab connection verified using OPEN_COMPLIANCE_GITLAB_TOKEN_FILE and saved", body = GitlabConnectionStatus),
        (status = 400, description = "Invalid GitLab URL, forbidden address, private CA PEM, scope, or unexpected credential field, or a new address with the token kept from the previous one", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 409, description = "Connector not configured, token file unreadable, already connected to a different GitLab base URL, disconnected mid-flight, or GitLab refused token/scope", body = ConnectConflictResponse),
        (status = 429, description = "GitLab rate limited requests", body = ApiError),
        (status = 502, description = "GitLab unreachable, DNS lookup failed/timed out, project listing failed, or TLS verification failed", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<GitlabConnectionStatus>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    let Json(request) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidGitlabConnection))?;
    validate_schedule_fields(
        request.interval_hours,
        request.schedule_enabled,
        request.token_expiry_warning_days,
    )?;

    let raw_base = request
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_BASE_URL);
    let ca_pem = request
        .ca_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let client = GitLabClient::connect_validated(raw_base, ca_pem, config.secure())
        .await
        .map_err(|err| match err {
            ConfigError::ForbiddenAddress => {
                errors::invalid_code(ErrorCode::GitlabBaseUrlForbidden)
            }
            ConfigError::DnsResolutionFailed => AppError::bad_gateway(ErrorCode::GitlabUnavailable),
            ConfigError::InvalidBaseUrl
            | ConfigError::InvalidCaCertificate
            | ConfigError::ClientBuild => errors::invalid_code(ErrorCode::InvalidGitlabConnection),
        })?;

    // Pre-flight check with no transaction held across HTTP: fail fast on active target switch
    // and capture inventory change timestamp to detect mid-flight disconnects.
    let (inv_changed_before, saved_before) = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(existing) = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            && existing.base_url != client.base_url()
        {
            let Some(disconnected_at) = existing.disconnected_at else {
                return Err(target_conflict_error(TargetConflict {
                    current_base_url: existing.base_url,
                    requested_base_url: client.base_url().to_owned(),
                }));
            };
            // A kept token goes only to the address it was connected to, and one changed while
            // connected belongs to that address too: another address needs a token entered after
            // the disconnect.
            if !config
                .token_replaced_since(
                    &mut conn,
                    disconnected_at,
                    existing.disconnected_token_digests.as_deref(),
                )
                .await
                .map_err(errors::database_unavailable)?
            {
                drop(conn);
                if existing.disconnected_token_digests.is_none()
                    && let Some(digest) = config.digest_in_file().await
                {
                    record_left_token(&state, &headers, &member, &digest).await?;
                }
                return Err(errors::invalid_code(ErrorCode::ConnectorSecretRequired));
            }
        }
        let changed =
            connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::Gitlab)
                .await
                .map_err(errors::database_unavailable)?;
        let saved = saved_settings::saved_at(&mut *conn, Provider::Gitlab, TOKEN_FILE_SETTING)
            .await
            .map_err(errors::database_unavailable)?;
        (changed, saved)
    };

    // The token comes from the server's settings, never from the request, and is read after the
    // address check above, so it is never an older token than the one that check accepted.
    let token = config
        .read_token()
        .await
        .ok_or_else(|| errors::conflict(ErrorCode::GitlabTokenFileUnreadable))?;

    // External GitLab calls run under a hard deadline with no DB transaction open.
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let token_metadata = client
        .inspect_token(&token, Some(deadline))
        .await
        .map_err(map_source_error)?;
    if !token_metadata.has_only_read_api() {
        return Err(errors::invalid_code(
            ErrorCode::GitlabTokenScopeMustBeReadApiOnly,
        ));
    }
    let discovered = client.list_projects(&token, Some(deadline)).await;
    if let Some(error) = discovered.error {
        return Err(map_source_error(error));
    }
    let sealed_token = config
        .seal()
        .seal(&member.workspace_id, client.base_url(), &token)
        .ok_or_else(|| AppError::internal(ErrorCode::TokenSealFailed))?;
    drop(token);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    // Acquire `connector_inventory` `FOR UPDATE` directly FIRST (canonical lock order, 325-56),
    // rejecting mid-flight inventory changes without a `FOR SHARE` -> `FOR UPDATE` upgrade.
    let bootstrap_resources =
        store::inventory_resources(&mut tx, &member.workspace_id, client.base_url())
            .await
            .map_err(errors::database_unavailable)?;
    let Some(inv_row) = connector_inventory::store::lock_if_unchanged(
        &mut tx,
        &member.workspace_id,
        Provider::Gitlab,
        &bootstrap_resources,
        &member.member_id,
        inv_changed_before,
    )
    .await
    .map_err(errors::database_unavailable)?
    else {
        let _ = tx.rollback().await;
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    // A token can be deleted while nothing is connected, which leaves the inventory as it was.
    if saved_settings::saved_at(&mut *tx, Provider::Gitlab, TOKEN_FILE_SETTING)
        .await
        .map_err(errors::database_unavailable)?
        != saved_before
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

    match store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client.base_url(),
            ca_cert_pem: ca_pem,
            sealed_token: &sealed_token,
            token_metadata: &token_metadata,
            token_expiry_warning_days: request.token_expiry_warning_days,
            interval_hours: request.interval_hours,
            schedule_enabled: request.schedule_enabled,
        },
    )
    .await
    .map_err(errors::database_input)?
    {
        Ok(()) => {}
        Err(conflict) => {
            let _ = tx.rollback().await;
            return Err(target_conflict_error(conflict));
        }
    }

    if !discovered.items.is_empty() {
        store::upsert_discovered_projects(&mut tx, &member.workspace_id, &discovered.items)
            .await
            .map_err(errors::database_unavailable)?;
    }

    // Keep central `connector_inventory` synchronized (already locked `FOR UPDATE`).
    let refreshed_resources =
        store::inventory_resources(&mut tx, &member.workspace_id, client.base_url())
            .await
            .map_err(errors::database_unavailable)?;
    connector_inventory::store::set_resources(
        &mut tx,
        &member.workspace_id,
        Provider::Gitlab,
        &refreshed_resources,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if inv_row.disconnected_at.is_some() {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Gitlab,
            true,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }

    let status = view(&mut tx, member, true).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/disconnect",
    operation_id = "disconnectGitlab",
    responses(
        (status = 200, description = "GitLab disconnected, sealed token and the settings saved in the app wiped, and collection stopped", body = GitlabConnectionStatus),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "GitLab is not connected", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
) -> Result<Json<GitlabConnectionStatus>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    // Non-locking read to discover bootstrap resources, then lock `connector_inventory` BEFORE
    // locking `gitlab_connections` (`FOR UPDATE`), preserving canonical lock order (325-56).
    let Some(existing) = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::not_found());
    };
    if existing.disconnected_at.is_some() {
        return Err(errors::not_found());
    }
    let resources = store::inventory_resources(&mut tx, &member.workspace_id, &existing.base_url)
        .await
        .map_err(errors::database_unavailable)?;
    let inv_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Gitlab,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let Some(locked) = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::not_found());
    };
    if locked.disconnected_at.is_some() {
        return Err(errors::not_found());
    }
    let removed = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        inv_row.disconnected_at.is_none(),
        &config,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if !removed {
        return Err(errors::not_found());
    }
    let forgotten = saved_settings::forget(
        &mut tx,
        Provider::Gitlab,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let configured =
        !forgotten.unconfigured && configured_for(&config, &member.workspace_id).is_some();
    let status = view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    forgotten.reload();
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/runs",
    operation_id = "runGitlabCollection",
    request_body = RunRequest,
    responses(
        (status = 200, description = "GitLab collection run completed", body = RunSummary),
        (status = 400, description = "Invalid collection window (including future windowUntil)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "GitLab is not connected", body = ApiError),
        (status = 409, description = "GitLab not configured, connector disconnected, or run already in progress", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RunSummary>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    let req: RunRequest = if body.iter().all(u8::is_ascii_whitespace) {
        RunRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| errors::invalid_code(ErrorCode::InvalidWindow))?
    };
    let now = Utc::now();
    let explicit_window = match (req.window_from, req.window_until) {
        (None, None) => None,
        (Some(from), Some(until)) if from < until && until <= now => {
            Some(ExplicitWindow { from, until })
        }
        _ => return Err(errors::invalid_code(ErrorCode::InvalidWindow)),
    };

    let summary = store::collect_workspace(
        &state.pool,
        &config,
        &member.workspace_id,
        Trigger::Manual {
            state: &state,
            headers: &headers,
            member: &member,
        },
        explicit_window,
    )
    .await
    .map_err(|error| match error {
        RunError::NotConnected => errors::not_found(),
        RunError::Disconnected => errors::conflict(ErrorCode::ConnectorDisconnected),
        RunError::RunInProgress => errors::conflict(ErrorCode::GitlabRunInProgress),
        RunError::InvalidWindow => errors::invalid_code(ErrorCode::InvalidWindow),
        RunError::Database => AppError::internal(ErrorCode::GitlabRunFailed),
        RunError::ServerBusy => errors::server_busy_error(),
        RunError::Refused(status, code) => AppError::new(status, code),
    })?;
    Ok(Json(summary))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/schedule",
    operation_id = "configureGitlabSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "GitLab schedule updated", body = GitlabConnectionStatus),
        (status = 400, description = "Invalid schedule interval or expiry warning days", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "GitLab is not connected", body = ApiError),
        (status = 409, description = "Connector is disconnected in Connector Inventory", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<GitlabConnectionStatus>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(request) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidGitlabSchedule))?;
    validate_schedule_fields(
        request.interval_hours,
        request.enabled,
        request.token_expiry_warning_days.flatten(),
    )?;
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Gitlab).await?;
    let updated = store::configure_schedule(
        &mut tx,
        &member,
        request.interval_hours,
        request.enabled,
        request.token_expiry_warning_days,
    )
    .await
    .map_err(errors::database_input)?;
    if !updated {
        return Err(errors::not_found());
    }
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let status = view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/projects/{projectId}",
    operation_id = "decideGitlabProject",
    params(
        ("projectId" = i64, Path, description = "Immutable numeric GitLab project ID")
    ),
    request_body = DecideProjectRequest,
    responses(
        (status = 200, description = "GitLab project selection updated with live reachability", body = ProjectDecisionResponse),
        (status = 400, description = "Invalid project ID or decision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "GitLab is not connected", body = ApiError),
        (status = 409, description = "GitLab not configured, disconnected, or token unreadable", body = ApiError)
    )
)]
pub async fn decide_project(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    Path(project_id): Path<i64>,
    payload: Result<Json<DecideProjectRequest>, JsonRejection>,
) -> Result<Json<ProjectDecisionResponse>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    if project_id <= 0 {
        return Err(errors::invalid_code(ErrorCode::InvalidGitlabProject));
    }
    let Json(request) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidGitlabProject))?;
    let decision = request.decision.trim();
    if decision != "selected" && decision != "out_of_scope" {
        return Err(errors::invalid_code(
            ErrorCode::InvalidGitlabProjectDecision,
        ));
    }
    let production_branch = request
        .production_branch
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let out_of_scope_reason = request
        .out_of_scope_reason
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if decision == "out_of_scope" && out_of_scope_reason.is_none() {
        return Err(errors::invalid_code(ErrorCode::OutOfScopeReasonRequired));
    }

    let stored = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if connector_inventory::disconnected_held(&mut conn, &member.workspace_id, Provider::Gitlab)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
    }
    .filter(|row| row.disconnected_at.is_none())
    .ok_or_else(errors::not_found)?;
    // Detect disconnect or target reconnection mid-probe without failing when a concurrent
    // scheduled or manual run legitimately bumps `claim_fence` (325-62).
    let expected_base_url = stored.base_url.clone();
    let expected_connected_at = stored.connected_at;
    let token = stored
        .sealed_token
        .as_deref()
        .and_then(|bytes| {
            config
                .seal()
                .open(&member.workspace_id, &stored.base_url, bytes)
        })
        .ok_or_else(|| errors::conflict(ErrorCode::GitlabTokenUnreadable))?;
    let client = GitLabClient::connect_validated(
        &stored.base_url,
        stored.ca_cert_pem.as_deref(),
        config.secure(),
    )
    .await
    .map_err(|_| AppError::bad_gateway(ErrorCode::GitlabUnavailable))?;

    // Live probe with no DB transaction open: detects scope isolation immediately when a token
    // scoped to project A cannot read selected project B, and reads project members for 325-48.
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let probe = client.get_project(&token, project_id, Some(deadline)).await;
    let discovered_members = if probe.is_ok() && decision == "selected" {
        client
            .list_project_members(&token, project_id, Some(deadline))
            .await
            .items
    } else {
        Vec::new()
    };
    drop(token);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    // Canonical lock order (325-56): `connector_inventory` (`FOR SHARE`) BEFORE `gitlab_connections`.
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Gitlab).await?;
    let current = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?;
    if current.is_none_or(|row| {
        row.disconnected_at.is_some()
            || row.base_url != expected_base_url
            || row.connected_at != expected_connected_at
    }) {
        return Err(errors::not_found());
    }
    // Canonical evidence-retention lock order (`audit::evidence_retention::engine`): upsert
    // `gitlab_project_identities` (`L3(S, PR)` + `PR.7`) BEFORE `store::decide_project` writes
    // `"gitlab_project_decided"` to `access_events` (`L3(S, AL)`). `gitlab_project_identities`
    // has no foreign key to `gitlab_projects` and rolls back atomically if `decide_project` fails.
    if !discovered_members.is_empty() {
        store::upsert_project_identities(
            &mut tx,
            &member.workspace_id,
            project_id,
            &discovered_members,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let project = store::decide_project(
        &mut tx,
        &member,
        project_id,
        decision,
        production_branch,
        out_of_scope_reason,
        probe.as_ref().map_err(|err| *err),
    )
    .await
    .map_err(errors::database_input)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let (reachable, unreachable_reason) = match probe {
        Ok(_) => (true, None),
        Err(error) => (false, Some(format!("{error}"))),
    };
    Ok(Json(ProjectDecisionResponse {
        project,
        reachable,
        unreachable_reason,
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/retrospective-approvals",
    operation_id = "recordGitlabRetrospectiveApproval",
    request_body = RetrospectiveApprovalRequest,
    responses(
        (status = 200, description = "Server-stamped retrospective approval recorded or replaced for emergency merge request", body = RetrospectiveApprovalReceipt),
        (status = 400, description = "Invalid project ID, merge request IID, reason, link, disallowed approvedAt field, or omitted/malformed/unknown/self-approving GitLab username", body = RetrospectiveApprovalBadRequestResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "GitLab is not connected", body = ApiError),
        (status = 409, description = "Connector disconnected", body = ApiError)
    )
)]
pub async fn record_retrospective_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RetrospectiveApprovalRequest>, JsonRejection>,
) -> Result<Json<RetrospectiveApprovalReceipt>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(request) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidRetrospectiveApproval))?;
    let trimmed_reason = request.reason.trim();
    if request.project_id <= 0
        || request.merge_request_iid <= 0
        || trimmed_reason.is_empty()
        || trimmed_reason.chars().count() > FOLLOW_UP_TEXT_LIMIT
    {
        return Err(errors::invalid_code(
            ErrorCode::InvalidRetrospectiveApproval,
        ));
    }

    let approval_url = validation::approval_link(request.approval_url.as_deref())?;

    // 325-48: Provider approver ID is required and must be a well-formed GitLab username.
    let raw_approver = request
        .approver_gitlab_username
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    if raw_approver.is_empty() {
        return Err(reject_retro_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            "",
            "approverGitlabUsername is required for retrospective approval".to_owned(),
        ));
    }
    if !valid_gitlab_username(raw_approver) {
        return Err(reject_retro_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            raw_approver,
            format!(
                "GitLab approver username '{raw_approver}' is not a well-formed GitLab username"
            ),
        ));
    }

    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Gitlab).await?;
    let active = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
        .is_some_and(|row| row.disconnected_at.is_none());
    if !active {
        return Err(errors::not_found());
    }

    // 325-48: Must name an identity the connector has read for this project, and must NOT be the
    // author of the merge request. Refuse any other ID with 400 naming it and store nothing.
    let Some((matched_user_id, canonical_username)) = store::find_project_identity(
        &mut tx,
        &member.workspace_id,
        request.project_id,
        raw_approver,
    )
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Err(reject_retro_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            raw_approver,
            format!(
                "GitLab approver username '{raw_approver}' is not a known identity read for project {}",
                request.project_id
            ),
        ));
    };

    if let Some((author_user_id, author_username)) = store::known_mr_author(
        &mut tx,
        &member.workspace_id,
        request.project_id,
        request.merge_request_iid,
    )
    .await
    .map_err(errors::database_unavailable)?
    {
        let same_username = author_username.eq_ignore_ascii_case(&canonical_username);
        let same_user_id = author_user_id
            .zip(matched_user_id)
            .is_some_and(|(a, b)| a == b);
        if same_username || same_user_id {
            return Err(reject_retro_approver(
                ErrorCode::SelfApprovalNotAllowed,
                raw_approver,
                format!(
                    "GitLab approver username '{raw_approver}' is the author of merge request !{} and cannot retrospectively approve it",
                    request.merge_request_iid
                ),
            ));
        }
    }

    let receipt = store::record_retrospective_approval(
        &mut tx,
        &member,
        request.project_id,
        request.merge_request_iid,
        &canonical_username,
        trimmed_reason,
        approval_url.as_deref(),
    )
    .await
    .map_err(errors::database_input)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(receipt))
}
