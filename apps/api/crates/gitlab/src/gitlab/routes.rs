//! Operator HTTP routes for the GitLab connector: inspect status, connect, disconnect, run
//! collection windows, configure schedule, decide project scope, and record retrospective
//! approvals for emergency merge requests.

use std::{fmt, sync::Arc};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    TokenSeal,
    client::{AccessToken, DEFAULT_BASE_URL, GitLabClient, REQUIRED_SCOPE, SourceError},
    rules::{self, RetrospectiveApprovalReceipt, TokenExpiryWarning},
    store::{
        self, ConnectInput, ExplicitWindow, RunError, RunSummary, StoredProject, Trigger,
    },
};
use crate::{
    ApiFailure, AppState, access, api_error,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
};

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn require_seal(seal: Option<Extension<Arc<TokenSeal>>>) -> Result<Arc<TokenSeal>, ApiFailure> {
    seal.map(|Extension(seal)| seal)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "encryption_secret_required"))
}

fn invalid(code: &'static str) -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, code)
}

fn map_source_error(error: SourceError) -> ApiFailure {
    match error {
        SourceError::Authentication => api_error(StatusCode::UNAUTHORIZED, "gitlab_token_refused"),
        SourceError::ScopeDenied => api_error(StatusCode::FORBIDDEN, "gitlab_scope_denied"),
        SourceError::ProjectUnreachable => {
            api_error(StatusCode::FORBIDDEN, "gitlab_project_unreachable")
        }
        SourceError::PlanUnavailable => {
            api_error(StatusCode::FORBIDDEN, "gitlab_plan_unavailable")
        }
        SourceError::RateLimited => {
            api_error(StatusCode::TOO_MANY_REQUESTS, "gitlab_rate_limited")
        }
        SourceError::PaginationGap
        | SourceError::Unavailable
        | SourceError::InvalidResponse => api_error(StatusCode::BAD_GATEWAY, "gitlab_unavailable"),
    }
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
    pub connected_by_member_id: String,
}

/// Top-level status payload for the GitLab connector.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabConnectionStatus)]
pub struct GitlabConnectionStatus {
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

/// Request body for `POST /api/connectors/gitlab/connect`. Custom `Debug` redacts secret fields.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabConnectRequest)]
pub struct ConnectRequest {
    /// GitLab base URL (`https://gitlab.com` when omitted, or self-managed HTTPS origin).
    pub base_url: Option<String>,
    /// Project or group access token holding exclusively the `read_api` scope.
    pub token: String,
    /// Optional PEM-encoded private CA certificate bundle for self-managed GitLab TLS trust.
    pub ca_cert_pem: Option<String>,
    /// Optional days before token expiry to surface a health warning without affecting checks.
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

/// Request body for `POST /api/connectors/gitlab/schedule`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: Option<i32>,
    pub enabled: bool,
    pub token_expiry_warning_days: Option<i32>,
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
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabRetrospectiveApprovalRequest)]
pub struct RetrospectiveApprovalRequest {
    pub project_id: i64,
    pub merge_request_iid: i64,
    pub approver_gitlab_username: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub reason: String,
}

async fn view(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
    configured: bool,
) -> Result<GitlabConnectionStatus, ApiFailure> {
    let stored = store::connection(conn, workspace, false)
        .await
        .map_err(access::unavailable)?;
    let projects = store::projects(conn, workspace)
        .await
        .map_err(access::unavailable)?;
    let health_latest = health::latest(conn, workspace, Provider::Gitlab)
        .await
        .map_err(access::unavailable)?;
    let now = Utc::now();
    let expiry_warning = stored.as_ref().and_then(|row| {
        if row.disconnected_at.is_some() {
            return None;
        }
        rules::token_expiry_warning(row.token_expires_at, row.token_expiry_warning_days, now)
    });
    let latest_run = store::latest_run(conn, workspace, expiry_warning.clone())
        .await
        .map_err(access::unavailable)?;
    let connected = stored
        .as_ref()
        .is_some_and(|row| row.disconnected_at.is_none());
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
        next_run_at: row.next_due_at,
        connected_at: row.connected_at,
        disconnected_at: row.disconnected_at,
        connected_by_member_id: row.connected_by_member_id,
    });
    Ok(GitlabConnectionStatus {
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
        && days < 0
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
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<GitlabConnectionStatus>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let status = view(&mut tx, &member.workspace_id, seal.is_some()).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/connect",
    operation_id = "connectGitlab",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "GitLab connection verified and saved", body = GitlabConnectionStatus),
        (status = 400, description = "Invalid GitLab URL, private CA PEM, token, or scope"),
        (status = 401, description = "Sign-in required or GitLab refused token"),
        (status = 403, description = "Operator access required or missing read_api scope"),
        (status = 409, description = "Server encryption secret required"),
        (status = 429, description = "GitLab rate limited requests"),
        (status = 502, description = "GitLab unreachable or TLS verification failed")
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<GitlabConnectionStatus>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let seal = require_seal(seal)?;
    let member = access::current_member(&state, &headers).await?;

    let Json(request) = payload.map_err(|_| invalid("invalid_gitlab_connection"))?;
    validate_schedule_fields(
        request.interval_hours,
        request.schedule_enabled,
        request.token_expiry_warning_days,
    )?;
    let token = AccessToken::parse(&request.token).ok_or_else(|| invalid("invalid_gitlab_token"))?;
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
    let client = GitLabClient::for_connection(raw_base, ca_pem)
        .map_err(|_| invalid("invalid_gitlab_connection"))?;

    // External GitLab calls run with no DB transaction open.
    let token_metadata = client
        .inspect_token(&token)
        .await
        .map_err(map_source_error)?;
    if !token_metadata.has_only_read_api() {
        return Err(invalid("gitlab_token_scope_must_be_read_api_only"));
    }
    let discovered = client.list_projects(&token, None).await;
    let sealed_token = seal
        .seal(&member.workspace_id, client.base_url(), &token)
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "token_seal_failed"))?;

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    store::save_connection(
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
    .map_err(access::unavailable)?;
    if !discovered.items.is_empty() {
        store::upsert_discovered_projects(&mut tx, &member.workspace_id, &discovered.items)
            .await
            .map_err(access::unavailable)?;
    }
    let status = view(&mut tx, &member.workspace_id, true).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/gitlab/disconnect",
    operation_id = "disconnectGitlab",
    responses(
        (status = 200, description = "GitLab disconnected and collection stopped", body = GitlabConnectionStatus),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected")
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<GitlabConnectionStatus>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let removed = store::disconnect(&mut tx, &member)
        .await
        .map_err(access::unavailable)?;
    if !removed {
        return Err(hidden());
    }
    let status = view(&mut tx, &member.workspace_id, seal.is_some()).await?;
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
        (status = 400, description = "Invalid collection window"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected"),
        (status = 409, description = "Server encryption secret required")
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RunSummary>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let seal = require_seal(seal)?;
    let member = access::current_member(&state, &headers).await?;

    let req: RunRequest = if body.iter().all(u8::is_ascii_whitespace) {
        RunRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| invalid("invalid_window"))?
    };
    let explicit_window = match (req.window_from, req.window_until) {
        (None, None) => None,
        (Some(from), Some(until)) if from < until => Some(ExplicitWindow { from, until }),
        _ => return Err(invalid("invalid_window")),
    };

    let summary = store::collect_workspace(
        &state.pool,
        &seal,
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
        (status = 404, description = "GitLab is not connected")
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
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
        request.token_expiry_warning_days,
    )?;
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
    let status = view(&mut tx, &member.workspace_id, seal.is_some()).await?;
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
        (status = 409, description = "Server encryption secret required")
    )
)]
pub async fn decide_project(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    Path(project_id): Path<i64>,
    payload: Result<Json<DecideProjectRequest>, JsonRejection>,
) -> Result<Json<ProjectDecisionResponse>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let seal = require_seal(seal)?;
    let member = access::current_member(&state, &headers).await?;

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
        .and_then(|bytes| seal.open(&member.workspace_id, &stored.base_url, bytes))
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "gitlab_token_unreadable"))?;
    let client = GitLabClient::for_connection(&stored.base_url, stored.ca_cert_pem.as_deref())
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "gitlab_unavailable"))?;

    // Live probe with no DB transaction open: detects scope isolation immediately when a token
    // scoped to project A cannot read selected project B.
    let probe = client.get_project(&token, project_id, None).await;

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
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
        (status = 200, description = "Retrospective approval recorded for emergency merge request", body = RetrospectiveApprovalReceipt),
        (status = 400, description = "Invalid project ID, merge request IID, or reason"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "GitLab is not connected")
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
    if request.project_id <= 0
        || request.merge_request_iid <= 0
        || request.reason.trim().is_empty()
    {
        return Err(invalid("invalid_retrospective_approval"));
    }
    let exists = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(access::unavailable)?
        .is_some();
    if !exists {
        return Err(hidden());
    }
    let approved_at = request.approved_at.unwrap_or_else(Utc::now);
    let receipt = store::record_retrospective_approval(
        &mut tx,
        &member,
        request.project_id,
        request.merge_request_iid,
        request.approver_gitlab_username.as_deref(),
        approved_at,
        &request.reason,
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(receipt))
}
