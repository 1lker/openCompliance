//! Operator HTTP routes for the GitLab connector: inspect status, connect using the
//! operator-managed `OPEN_COMPLIANCE_GITLAB_TOKEN_FILE`, disconnect in step with Connector
//! Inventory, run collection windows, configure schedule, decide project scope, and record
//! server-stamped retrospective approvals for emergency merge requests.

use std::{fmt, sync::Arc};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::PgConnection;
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    Config,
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
    ApiFailure, AppState,
    access::{self, Member},
    api_error,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
    limits::FOLLOW_UP_TEXT_LIMIT,
    oidc_provider::REQUEST_TIMEOUT,
    people::PersonRef,
};

type GitlabConfig = Option<Extension<Arc<Config>>>;

/// Returns the deployment's GitLab configuration when it belongs to `workspace`.
pub fn configured_for(config: &GitlabConfig, workspace: &str) -> Option<Arc<Config>> {
    config
        .as_ref()
        .map(|Extension(cfg)| cfg.clone())
        .filter(|cfg| cfg.workspace() == workspace)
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
) -> Result<bool, sqlx::Error> {
    let disconnected_conn = store::disconnect_by_ids(connection, workspace, member_id).await?;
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

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn require_config(config: &GitlabConfig, workspace: &str) -> Result<Arc<Config>, ApiFailure> {
    configured_for(config, workspace).ok_or_else(hidden)
}

fn invalid(code: &'static str) -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, code)
}

pub(crate) fn map_source_error(error: SourceError) -> ApiFailure {
    match error {
        SourceError::Authentication => api_error(StatusCode::CONFLICT, "gitlab_token_refused"),
        SourceError::ScopeDenied => api_error(StatusCode::CONFLICT, "gitlab_scope_denied"),
        SourceError::ProjectUnreachable => {
            api_error(StatusCode::CONFLICT, "gitlab_project_unreachable")
        }
        SourceError::PlanUnavailable => api_error(StatusCode::CONFLICT, "gitlab_plan_unavailable"),
        SourceError::RateLimited => api_error(StatusCode::TOO_MANY_REQUESTS, "gitlab_rate_limited"),
        SourceError::PaginationGap | SourceError::Unavailable | SourceError::InvalidResponse => {
            api_error(StatusCode::BAD_GATEWAY, "gitlab_unavailable")
        }
    }
}

/// Returned with HTTP `409 Conflict` when attempting to connect a different GitLab `baseUrl`
/// while already connected, naming both the active and requested targets.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabTargetConflictError)]
pub struct TargetConflictError {
    pub error: &'static str,
    pub current_base_url: String,
    pub requested_base_url: String,
    pub message: String,
}

fn target_conflict_response(conflict: TargetConflict) -> Response {
    let message = format!(
        "Workspace is already connected to {}; disconnect before connecting to {}",
        conflict.current_base_url, conflict.requested_base_url
    );
    (
        StatusCode::CONFLICT,
        Json(TargetConflictError {
            error: "gitlab_target_conflict",
            current_base_url: conflict.current_base_url,
            requested_base_url: conflict.requested_base_url,
            message,
        }),
    )
        .into_response()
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
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabRetrospectiveApprovalRequest)]
pub struct RetrospectiveApprovalRequest {
    pub project_id: i64,
    pub merge_request_iid: i64,
    pub approver_gitlab_username: Option<String>,
    pub reason: String,
}

async fn view(
    conn: &mut PgConnection,
    member: Member,
    configured: bool,
) -> Result<GitlabConnectionStatus, ApiFailure> {
    let workspace = member.workspace_id.clone();
    let stored = store::connection(conn, &workspace, false)
        .await
        .map_err(access::unavailable)?;
    let projects = store::projects(conn, &workspace)
        .await
        .map_err(access::unavailable)?;
    let health_latest = health::latest(conn, &workspace, Provider::Gitlab)
        .await
        .map_err(access::unavailable)?;
    let inv_state =
        connector_inventory::collection_state(conn, &workspace, Provider::Gitlab, configured)
            .await
            .map_err(access::unavailable)?;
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
        .map_err(access::unavailable)?;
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
) -> Result<(), ApiFailure> {
    if let Some(days) = token_expiry_warning_days
        && !(0..=MAX_TOKEN_EXPIRY_WARNING_DAYS).contains(&days)
    {
        return Err(invalid("invalid_expiry_warning_days"));
    }
    if enabled && interval_hours.is_none() {
        return Err(invalid("invalid_schedule_interval"));
    }
    if let Some(hours) = interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(invalid("invalid_schedule_interval"));
    }
    Ok(())
}

fn valid_gitlab_username(username: &str) -> bool {
    !username.is_empty()
        && username.len() <= 255
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[utoipa::path(
    get,
    path = "/api/connectors/gitlab",
    operation_id = "readGitlabConnection",
    responses(
        (status = 200, description = "GitLab connection status, selected projects, latest run and health", body = GitlabConnectionStatus),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "Unavailable in the public demo")
    )
)]
pub async fn read(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
) -> Result<Json<GitlabConnectionStatus>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let status = view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/connect",
    operation_id = "connectGitlab",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "GitLab connection verified using OPEN_COMPLIANCE_GITLAB_TOKEN_FILE and saved", body = GitlabConnectionStatus),
        (status = 400, description = "Invalid GitLab URL, forbidden address, private CA PEM, scope, or unexpected credential field"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 409, description = "Connector not configured, token file unreadable, already connected to a different GitLab base URL, disconnected mid-flight, or GitLab refused token/scope"),
        (status = 429, description = "GitLab rate limited requests"),
        (status = 502, description = "GitLab unreachable, project listing failed, or TLS verification failed")
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<GitlabConnectionStatus>, Response> {
    state
        .access
        .require_private_mode()
        .map_err(IntoResponse::into_response)?;
    state
        .access
        .require_origin(&headers)
        .map_err(IntoResponse::into_response)?;
    let member = access::current_member(&state, &headers)
        .await
        .map_err(IntoResponse::into_response)?;
    let config =
        require_config(&config, &member.workspace_id).map_err(IntoResponse::into_response)?;

    let Json(request) =
        payload.map_err(|_| invalid("invalid_gitlab_connection").into_response())?;
    validate_schedule_fields(
        request.interval_hours,
        request.schedule_enabled,
        request.token_expiry_warning_days,
    )
    .map_err(IntoResponse::into_response)?;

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
            ConfigError::ForbiddenAddress => invalid("gitlab_base_url_forbidden").into_response(),
            _ => invalid("invalid_gitlab_connection").into_response(),
        })?;

    // Pre-flight check with no transaction held across HTTP: fail fast on active target switch
    // and capture inventory change timestamp to detect mid-flight disconnects.
    let inv_changed_before = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(|e| access::unavailable(e).into_response())?;
        if let Some(existing) = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(|e| access::unavailable(e).into_response())?
            && existing.disconnected_at.is_none()
            && existing.base_url != client.base_url()
        {
            return Err(target_conflict_response(TargetConflict {
                current_base_url: existing.base_url,
                requested_base_url: client.base_url().to_owned(),
            }));
        }
        connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::Gitlab)
            .await
            .map_err(|e| access::unavailable(e).into_response())?
    };

    // Read the GitLab token exclusively from the operator-managed regular secret file.
    let token = config.read_token_file().await.map_err(|_| {
        api_error(StatusCode::CONFLICT, "gitlab_token_file_unreadable").into_response()
    })?;

    // External GitLab calls run under a hard deadline with no DB transaction open.
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let token_metadata = client
        .inspect_token(&token, Some(deadline))
        .await
        .map_err(|err| map_source_error(err).into_response())?;
    if !token_metadata.has_only_read_api() {
        return Err(invalid("gitlab_token_scope_must_be_read_api_only").into_response());
    }
    let discovered = client.list_projects(&token, Some(deadline)).await;
    if let Some(error) = discovered.error {
        return Err(map_source_error(error).into_response());
    }
    let sealed_token = config
        .seal()
        .seal(&member.workspace_id, client.base_url(), &token)
        .ok_or_else(|| {
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "token_seal_failed").into_response()
        })?;
    drop(token);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| access::unavailable(e).into_response())?;
    access::require_same_member(&mut tx, &state, &headers, &member)
        .await
        .map_err(IntoResponse::into_response)?;

    let inv_changed_after =
        connector_inventory::changed_at(&mut tx, &member.workspace_id, Provider::Gitlab)
            .await
            .map_err(|e| access::unavailable(e).into_response())?;
    if inv_changed_after != inv_changed_before {
        let _ = tx.rollback().await;
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected").into_response());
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
    .map_err(|e| access::unavailable(e).into_response())?
    {
        Ok(()) => {}
        Err(conflict) => {
            let _ = tx.rollback().await;
            return Err(target_conflict_response(conflict));
        }
    }

    if !discovered.items.is_empty() {
        store::upsert_discovered_projects(&mut tx, &member.workspace_id, &discovered.items)
            .await
            .map_err(|e| access::unavailable(e).into_response())?;
    }

    // Keep central `connector_inventory` synchronized: clear `disconnected_at` on reconnect.
    let resources = store::inventory_resources(&mut tx, &member.workspace_id, client.base_url())
        .await
        .map_err(|e| access::unavailable(e).into_response())?;
    let inv_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Gitlab,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(|e| access::unavailable(e).into_response())?;
    if inv_row.disconnected_at.is_some() {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Gitlab,
            true,
            &member.member_id,
        )
        .await
        .map_err(|e| access::unavailable(e).into_response())?;
    }

    let status = view(&mut tx, member, true)
        .await
        .map_err(IntoResponse::into_response)?;
    tx.commit()
        .await
        .map_err(|e| access::unavailable(e).into_response())?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/disconnect",
    operation_id = "disconnectGitlab",
    responses(
        (status = 200, description = "GitLab disconnected, sealed token wiped, and collection stopped", body = GitlabConnectionStatus),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected")
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
) -> Result<Json<GitlabConnectionStatus>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Some(existing) = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
    else {
        return Err(hidden());
    };
    if existing.disconnected_at.is_some() {
        return Err(hidden());
    }
    let resources = store::inventory_resources(&mut tx, &member.workspace_id, &existing.base_url)
        .await
        .map_err(access::unavailable)?;
    let inv_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Gitlab,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;
    let removed = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        inv_row.disconnected_at.is_none(),
    )
    .await
    .map_err(access::unavailable)?;
    if !removed {
        return Err(hidden());
    }
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let status = view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/runs",
    operation_id = "runGitlabCollection",
    request_body = RunRequest,
    responses(
        (status = 200, description = "GitLab collection run completed", body = RunSummary),
        (status = 400, description = "Invalid collection window (including future windowUntil)"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected"),
        (status = 409, description = "GitLab not configured, connector disconnected, or run already in progress")
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RunSummary>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    let req: RunRequest = if body.iter().all(u8::is_ascii_whitespace) {
        RunRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| invalid("invalid_window"))?
    };
    let now = Utc::now();
    let explicit_window = match (req.window_from, req.window_until) {
        (None, None) => None,
        (Some(from), Some(until)) if from < until && until <= now => {
            Some(ExplicitWindow { from, until })
        }
        _ => return Err(invalid("invalid_window")),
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
        RunError::NotConnected => hidden(),
        RunError::Disconnected => api_error(StatusCode::CONFLICT, "connector_disconnected"),
        RunError::RunInProgress => api_error(StatusCode::CONFLICT, "gitlab_run_in_progress"),
        RunError::InvalidWindow => invalid("invalid_window"),
        RunError::Database => api_error(StatusCode::INTERNAL_SERVER_ERROR, "gitlab_run_failed"),
        RunError::Refused(status, code) => api_error(status, code),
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
        (status = 400, description = "Invalid schedule interval or expiry warning days"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected"),
        (status = 409, description = "Connector is disconnected in Connector Inventory")
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<GitlabConnectionStatus>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(request) = payload.map_err(|_| invalid("invalid_gitlab_schedule"))?;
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
    .map_err(access::unavailable)?;
    if !updated {
        return Err(hidden());
    }
    let configured = configured_for(&config, &member.workspace_id).is_some();
    let status = view(&mut tx, member, configured).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
        (status = 400, description = "Invalid project ID or decision"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected"),
        (status = 409, description = "GitLab not configured, disconnected, or token unreadable")
    )
)]
pub async fn decide_project(
    State(state): State<AppState>,
    config: GitlabConfig,
    headers: HeaderMap,
    Path(project_id): Path<i64>,
    payload: Result<Json<DecideProjectRequest>, JsonRejection>,
) -> Result<Json<ProjectDecisionResponse>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    if project_id <= 0 {
        return Err(invalid("invalid_gitlab_project"));
    }
    let Json(request) = payload.map_err(|_| invalid("invalid_gitlab_project"))?;
    let decision = request.decision.trim();
    if decision != "selected" && decision != "out_of_scope" {
        return Err(invalid("invalid_gitlab_project_decision"));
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
        return Err(invalid("out_of_scope_reason_required"));
    }

    let stored = {
        let mut conn = state.pool.acquire().await.map_err(access::unavailable)?;
        if connector_inventory::disconnected_held(&mut conn, &member.workspace_id, Provider::Gitlab)
            .await
            .map_err(access::unavailable)?
        {
            return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
        }
        store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(access::unavailable)?
    }
    .filter(|row| row.disconnected_at.is_none())
    .ok_or_else(hidden)?;
    let expected_fence = stored.claim_fence;
    let token = stored
        .sealed_token
        .as_deref()
        .and_then(|bytes| {
            config
                .seal()
                .open(&member.workspace_id, &stored.base_url, bytes)
        })
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "gitlab_token_unreadable"))?;
    let client = GitLabClient::connect_validated(
        &stored.base_url,
        stored.ca_cert_pem.as_deref(),
        config.secure(),
    )
    .await
    .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "gitlab_unavailable"))?;

    // Live probe with no DB transaction open: detects scope isolation immediately when a token
    // scoped to project A cannot read selected project B.
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let probe = client.get_project(&token, project_id, Some(deadline)).await;
    drop(token);

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    if connector_inventory::disconnected_held(&mut tx, &member.workspace_id, Provider::Gitlab)
        .await
        .map_err(access::unavailable)?
    {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    let current = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?;
    if current.is_none_or(|row| row.disconnected_at.is_some() || row.claim_fence != expected_fence)
    {
        return Err(hidden());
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
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;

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
        (status = 200, description = "Server-stamped retrospective approval recorded for emergency merge request", body = RetrospectiveApprovalReceipt),
        (status = 400, description = "Invalid project ID, merge request IID, GitLab username, reason, or disallowed approvedAt field"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected"),
        (status = 409, description = "Connector disconnected or retrospective approval already recorded")
    )
)]
pub async fn record_retrospective_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RetrospectiveApprovalRequest>, JsonRejection>,
) -> Result<Json<RetrospectiveApprovalReceipt>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(request) = payload.map_err(|_| invalid("invalid_retrospective_approval"))?;
    let trimmed_reason = request.reason.trim();
    if request.project_id <= 0
        || request.merge_request_iid <= 0
        || trimmed_reason.is_empty()
        || trimmed_reason.chars().count() > FOLLOW_UP_TEXT_LIMIT
    {
        return Err(invalid("invalid_retrospective_approval"));
    }
    let approver_username = match request.approver_gitlab_username.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(name) if valid_gitlab_username(name) => Some(name),
        Some(_) => return Err(invalid("invalid_retrospective_approval")),
    };

    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Gitlab).await?;
    let active = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(access::unavailable)?
        .is_some_and(|row| row.disconnected_at.is_none());
    if !active {
        return Err(hidden());
    }
    let Some(receipt) = store::record_retrospective_approval(
        &mut tx,
        &member,
        request.project_id,
        request.merge_request_iid,
        approver_username,
        trimmed_reason,
    )
    .await
    .map_err(access::unavailable)?
    else {
        return Err(api_error(
            StatusCode::CONFLICT,
            "retrospective_approval_already_recorded",
        ));
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(receipt))
}
