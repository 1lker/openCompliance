//! Operator HTTP routes for the Azure DevOps Services connector:
//! - `GET /api/connectors/azure-devops`
//! - `POST /api/connectors/azure-devops/connect`
//! - `POST /api/connectors/azure-devops/disconnect`
//! - `POST /api/connectors/azure-devops/runs`
//! - `POST /api/connectors/azure-devops/schedule`
//! - `POST /api/connectors/azure-devops/repositories/{repositoryId}`
//! - `POST /api/connectors/azure-devops/retrospective-approvals`
//!
//! All mutating routes require private mode and same-origin headers, and every handler calling
//! external Azure DevOps endpoints runs `access::current_member` before HTTP and
//! `access::require_same_member` as the first statement of the write transaction.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    TokenSeal, Trigger,
    auth::{AuthError, AuthKind, Credentials, SecretMaterial},
    client::{AdoClient, Hosts, SourceError, parse_base_url, valid_organization},
    constants::SCOPE_PURPOSES,
    rules::{normalize_ref_name, pr_approval::RetrospectiveApproval},
    store::{
        self, NotCoveredRepository, RepositoryDecision, RepositoryDecisionUpdate, StoredRepository,
        StoredRun,
    },
};
use crate::{
    ApiError, ApiFailure, AppState, access, api_error,
    connector_contract::{
        Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory,
    limits::FOLLOW_UP_TEXT_LIMIT,
    people::PersonRef,
};

fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid(code: &'static str) -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, code)
}

fn require_seal(seal: Option<Extension<Arc<TokenSeal>>>) -> Result<Arc<TokenSeal>, ApiFailure> {
    seal.map(|Extension(seal)| seal)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "encryption_secret_required"))
}

// =============================================================================
// Response DTOs (never carry secrets, keys, tokens, or sealed bytes)
// =============================================================================

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsScopePurpose)]
pub struct ScopePurpose {
    pub scope: &'static str,
    pub purpose: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsConnectionDetails)]
pub struct ConnectionDetails {
    pub organization: String,
    pub auth_kind: AuthKind,
    #[schema(required = true)]
    pub tenant_id: Option<String>,
    #[schema(required = true)]
    pub client_id: Option<String>,
    #[schema(required = true)]
    pub auditing_policy_confirmed: Option<String>,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    pub disconnected: bool,
    #[schema(required = true)]
    pub disconnected_at: Option<DateTime<Utc>>,
    pub connected_at: DateTime<Utc>,
    pub connected_by: PersonRef,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsConnectionView)]
pub struct ConnectionView {
    pub encryption_configured: bool,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    pub health: HealthState,
    pub scopes: Vec<ScopePurpose>,
    pub repositories: Vec<StoredRepository>,
    pub not_covered: Vec<NotCoveredRepository>,
    #[schema(required = true)]
    pub latest_run: Option<StoredRun>,
}

async fn build_view(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    encryption_configured: bool,
) -> Result<ConnectionView, sqlx::Error> {
    let stored = store::connection(tx, workspace, false).await?;
    let repositories = store::list_repositories(tx, workspace).await?;
    let not_covered = store::not_covered_repositories(&repositories);
    let latest_run = store::latest_run(tx, workspace).await?;
    let health = health::current(tx, workspace, Provider::AzureDevops).await?;

    let connection = stored.map(|row| {
        let auth_kind = row
            .parsed_auth_kind()
            .unwrap_or(AuthKind::EntraClientSecret);
        let schedule = row.interval_hours.map(|interval_hours| Schedule {
            enabled: row.schedule_enabled,
            interval_hours,
        });
        let next_run_at = row
            .next_due_at
            .filter(|_| row.schedule_enabled && !row.is_disconnected());
        ConnectionDetails {
            organization: row.organization,
            auth_kind,
            tenant_id: row.tenant_id,
            client_id: row.client_id,
            auditing_policy_confirmed: row.auditing_policy_confirmed,
            schedule,
            next_run_at,
            running: row.running,
            disconnected: row.disconnected_at.is_some(),
            disconnected_at: row.disconnected_at,
            connected_at: row.connected_at,
            connected_by: row.connected_by.0,
        }
    });

    let scopes = SCOPE_PURPOSES
        .iter()
        .map(|(scope, purpose)| ScopePurpose { scope, purpose })
        .collect();

    Ok(ConnectionView {
        encryption_configured,
        connection,
        health,
        scopes,
        repositories,
        not_covered,
        latest_run,
    })
}

// =============================================================================
// Request DTOs (custom Debug redacts credentials!)
// =============================================================================

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureDevopsConnectRequest)]
pub struct ConnectRequest {
    pub organization: String,
    pub auth_kind: AuthKind,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    /// Client secret, PEM certificate+private key, PAT, or delegated bearer token.
    /// Omit for `entra_managed_identity`. Sealed at rest via `server_secret`.
    #[serde(default)]
    pub secret: Option<String>,
    /// Loopback test override only (refused in production HTTPS mode).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Loopback test override only (refused in production HTTPS mode).
    #[serde(default)]
    pub token_endpoint_url: Option<String>,
    /// Optional operator confirmation of organisation auditing policy (`"on"` or `"off"`).
    #[serde(default)]
    pub auditing_policy_confirmed: Option<String>,
    #[serde(default)]
    pub interval_hours: Option<i32>,
    #[serde(default)]
    pub schedule_enabled: bool,
}

impl std::fmt::Debug for ConnectRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectRequest")
            .field("organization", &self.organization)
            .field("auth_kind", &self.auth_kind)
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureDevopsScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
    /// Optional update to operator confirmation of organisation auditing (`"on"`, `"off"`, or null).
    #[serde(default)]
    pub auditing_policy_confirmed: Option<Option<String>>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureDevopsRepositoryDecisionRequest)]
pub struct RepositoryDecisionRequest {
    pub decision: RepositoryDecision,
    /// Production branch ref or short branch name (e.g. `"main"` or `"refs/heads/main"`).
    #[serde(default)]
    pub production_branch: Option<String>,
    /// Required when `decision` is `out_of_scope`.
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureDevopsRetrospectiveApprovalRequest)]
pub struct RetrospectiveApprovalRequest {
    pub repository_id: String,
    pub pull_request_id: i64,
    /// Optional Azure DevOps user ID or uniqueName of the approver for creator-exclusion checks.
    #[serde(default)]
    pub approver_ado_id: Option<String>,
    #[serde(default)]
    pub approved_at: Option<DateTime<Utc>>,
    pub reason: String,
}

fn clean_opt(raw: Option<String>, max_len: usize) -> Result<Option<String>, ApiFailure> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_len || trimmed.chars().any(char::is_control) {
        return Err(invalid("invalid_azure_devops_request"));
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_auditing_confirmed(raw: Option<&str>) -> Result<Option<&'static str>, ApiFailure> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("on") => Ok(Some("on")),
        Some(v) if v.eq_ignore_ascii_case("off") => Ok(Some("off")),
        Some(_) => Err(invalid("invalid_auditing_policy_confirmed")),
    }
}

fn parse_loopback_override(
    raw: Option<&str>,
    allow_loopback_override: bool,
) -> Result<Option<url::Url>, ApiFailure> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !allow_loopback_override {
        return Err(invalid("custom_endpoint_not_allowed"));
    }
    let url = parse_base_url(raw, true).ok_or_else(|| invalid("invalid_endpoint_url"))?;
    match url.host_str() {
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]") => Ok(Some(url)),
        _ => Err(invalid("custom_endpoint_not_allowed")),
    }
}

// =============================================================================
// Route Handlers (all registered under Members(ADMINISTER) by @shared)
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/connectors/azure-devops",
    operation_id = "readAzureDevopsConnection",
    responses(
        (status = 200, description = "Azure DevOps connection, repositories, not-covered list, latest run and health", body = ConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let view = build_view(&mut tx, &member.workspace_id, seal.is_some())
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/connect",
    operation_id = "connectAzureDevops",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "Azure DevOps connected and verified", body = ConnectionView),
        (status = 400, description = "Invalid request or credential refused", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "Server encryption secret required or Azure DevOps permission missing", body = ApiError),
        (status = 429, description = "Azure DevOps rate limited the verification request", body = ApiError),
        (status = 502, description = "Azure DevOps could not be reached", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let seal = require_seal(seal)?;
    let Json(req) = payload.map_err(|_| invalid("invalid_azure_devops_request"))?;

    let organization = req.organization.trim().to_owned();
    if !valid_organization(&organization) {
        return Err(invalid("invalid_organization"));
    }
    let tenant_id = clean_opt(req.tenant_id, 128)?;
    let client_id = clean_opt(req.client_id, 128)?;
    if req.auth_kind.requires_tenant_and_client() && (tenant_id.is_none() || client_id.is_none()) {
        return Err(invalid("tenant_and_client_required"));
    }

    let secret = if req.auth_kind.requires_secret() {
        let raw = req
            .secret
            .as_deref()
            .ok_or_else(|| invalid("credential_secret_required"))?;
        Some(SecretMaterial::parse(raw).ok_or_else(|| invalid("invalid_credential_secret"))?)
    } else {
        None
    };

    if let Some(hours) = req.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(invalid("invalid_schedule_interval"));
    }
    if req.schedule_enabled && req.interval_hours.is_none() {
        return Err(invalid("invalid_schedule_interval"));
    }
    let auditing_confirmed = validate_auditing_confirmed(req.auditing_policy_confirmed.as_deref())?;

    let allow_loopback = !state.access.secure();
    let api_base = parse_loopback_override(req.api_base_url.as_deref(), allow_loopback)?;
    let token_endpoint =
        parse_loopback_override(req.token_endpoint_url.as_deref(), allow_loopback)?;

    let hosts = match &api_base {
        Some(url) => Hosts::from_single_base(url.clone()),
        None => Hosts::production(),
    };
    let credentials = Credentials {
        auth_kind: req.auth_kind,
        tenant_id: tenant_id.clone(),
        client_id: client_id.clone(),
        secret: secret.clone(),
        token_endpoint_url: token_endpoint.clone(),
    };

    // External Azure DevOps verification happens with NO database transaction open.
    let client = AdoClient::connect(hosts, organization.clone(), &credentials)
        .await
        .map_err(|err| match err {
            AuthError::Unreadable => invalid("invalid_credential_secret"),
            AuthError::Refused => invalid("credential_refused"),
            AuthError::Unavailable => {
                api_error(StatusCode::BAD_GATEWAY, "azure_devops_unavailable")
            }
        })?;

    let projects = client.projects().await.map_err(|err| match err {
        SourceError::Authentication => invalid("credential_refused"),
        SourceError::MissingPermission { .. } => {
            api_error(StatusCode::CONFLICT, "missing_permission")
        }
        SourceError::RateLimited { .. } => {
            api_error(StatusCode::TOO_MANY_REQUESTS, "azure_devops_rate_limited")
        }
        _ => api_error(StatusCode::BAD_GATEWAY, "azure_devops_unavailable"),
    })?;

    // Best-effort initial repository discovery so operators can select repositories right away.
    let mut discovered_repos = Vec::new();
    let mut discovery_complete = true;
    for project in &projects {
        match client.repositories(&project.id, &project.name).await {
            Ok(mut repos) => discovered_repos.append(&mut repos),
            Err(_) => {
                discovery_complete = false;
                break;
            }
        }
    }

    let sealed_secret = match secret.as_ref() {
        Some(material) => Some(
            seal.seal(&member.workspace_id, &organization, material)
                .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "seal_failed"))?,
        ),
        None => None,
    };

    // Re-verify the same admitted member as the first statement of the write transaction.
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    store::connect(
        &mut tx,
        &member,
        store::NewConnection {
            organization: &organization,
            auth_kind: req.auth_kind,
            tenant_id: tenant_id.as_deref(),
            client_id: client_id.as_deref(),
            sealed_secret: sealed_secret.as_deref(),
            api_base_url: api_base.as_ref().map(url::Url::as_str),
            token_endpoint_url: token_endpoint.as_ref().map(url::Url::as_str),
            auditing_policy_confirmed: auditing_confirmed,
            interval_hours: req.interval_hours,
            schedule_enabled: req.schedule_enabled,
        },
    )
    .await
    .map_err(access::unavailable)?;

    if discovery_complete {
        store::record_discovered_repositories(&mut tx, &member.workspace_id, &discovered_repos)
            .await
            .map_err(access::unavailable)?;
    }

    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_CONNECTED,
    )
    .await
    .map_err(access::unavailable)?;

    let view = build_view(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/disconnect",
    operation_id = "disconnectAzureDevops",
    responses(
        (status = 200, description = "Azure DevOps disconnected; sealed credential wiped and schedule stopped", body = ConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Azure DevOps connection for this workspace", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;

    let disconnected = store::disconnect(&mut tx, &member)
        .await
        .map_err(access::unavailable)?;
    if !disconnected {
        return Err(not_found());
    }

    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_DISCONNECTED,
    )
    .await
    .map_err(access::unavailable)?;

    let view = build_view(&mut tx, &member.workspace_id, seal.is_some())
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/runs",
    operation_id = "runAzureDevopsNow",
    responses(
        (status = 202, description = "Azure DevOps collection run started", body = ConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No Azure DevOps connection for this workspace", body = ApiError),
        (status = 409, description = "Run already in progress, connector disconnected, or encryption secret missing", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<ConnectionView>), ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let seal = require_seal(seal)?;

    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?;
    if stored.is_disconnected() {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;

    let claim = store::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "azure_devops_run_in_progress"))?;

    let requested_by = member.member_id.clone();
    let view = build_view(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;

    let pool = state.pool.clone();
    tokio::spawn(async move {
        super::run_logged(
            &pool,
            &seal,
            &claim,
            Trigger::Manual,
            Some(requested_by.as_str()),
        )
        .await;
    });

    Ok((StatusCode::ACCEPTED, Json(view)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/schedule",
    operation_id = "configureAzureDevopsSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "Azure DevOps schedule updated", body = ConnectionView),
        (status = 400, description = "Invalid schedule interval or auditing confirmation", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Azure DevOps connection for this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<TokenSeal>>>,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(req) = payload.map_err(|_| invalid("invalid_azure_devops_request"))?;

    if !INTERVAL_HOURS.contains(&req.interval_hours) {
        return Err(invalid("invalid_schedule_interval"));
    }
    let auditing_update = match &req.auditing_policy_confirmed {
        None => None,
        Some(inner) => Some(validate_auditing_confirmed(inner.as_deref())?),
    };

    if req.enabled {
        connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::AzureDevops,
        )
        .await?;
    }

    let updated = store::configure_schedule(
        &mut tx,
        &member.workspace_id,
        req.interval_hours,
        req.enabled,
        auditing_update,
    )
    .await
    .map_err(access::unavailable)?;
    if !updated {
        return Err(not_found());
    }

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_SCHEDULE_CONFIGURED,
    )
    .await
    .map_err(access::unavailable)?;

    let view = build_view(&mut tx, &member.workspace_id, seal.is_some())
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/repositories/{repositoryId}",
    operation_id = "decideAzureDevopsRepository",
    params(
        ("repositoryId" = String, Path, description = "Azure DevOps repository GUID")
    ),
    request_body = RepositoryDecisionRequest,
    responses(
        (status = 200, description = "Repository scope decision recorded", body = StoredRepository),
        (status = 400, description = "Invalid decision, branch, or missing out-of-scope reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Repository not found in this workspace", body = ApiError)
    )
)]
pub async fn decide_repository(
    State(state): State<AppState>,
    Path(repository_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RepositoryDecisionRequest>, JsonRejection>,
) -> Result<Json<StoredRepository>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(req) = payload.map_err(|_| invalid("invalid_azure_devops_request"))?;

    let repo_id = repository_id.trim();
    if repo_id.is_empty() || repo_id.len() > 128 {
        return Err(not_found());
    }

    let production_branch = match (req.decision, req.production_branch) {
        (RepositoryDecision::Selected, Some(branch)) => {
            Some(normalize_ref_name(&branch).ok_or_else(|| invalid("invalid_production_branch"))?)
        }
        (RepositoryDecision::Selected, None) => None,
        (RepositoryDecision::OutOfScope, _) => None,
    };

    let reason = match req.decision {
        RepositoryDecision::OutOfScope => {
            let trimmed = req
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .ok_or_else(|| invalid("out_of_scope_reason_required"))?;
            if trimmed.chars().count() > FOLLOW_UP_TEXT_LIMIT {
                return Err(invalid("out_of_scope_reason_too_long"));
            }
            Some(trimmed.to_owned())
        }
        RepositoryDecision::Selected => None,
    };

    let updated = store::decide_repository(
        &mut tx,
        &member,
        repo_id,
        RepositoryDecisionUpdate {
            decision: req.decision,
            production_branch: production_branch.as_deref(),
            out_of_scope_reason: reason.as_deref(),
        },
    )
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_REPOSITORY_DECIDED,
    )
    .await
    .map_err(access::unavailable)?;

    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(updated))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/retrospective-approvals",
    operation_id = "recordAzureDevopsRetrospectiveApproval",
    request_body = RetrospectiveApprovalRequest,
    responses(
        (status = 201, description = "Retrospective approval recorded for an emergency pull request", body = RetrospectiveApproval),
        (status = 400, description = "Invalid pull request ID or reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Repository not found in this workspace", body = ApiError)
    )
)]
pub async fn record_retrospective_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RetrospectiveApprovalRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RetrospectiveApproval>), ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(req) = payload.map_err(|_| invalid("invalid_azure_devops_request"))?;

    let repo_id = req.repository_id.trim();
    if repo_id.is_empty() || req.pull_request_id <= 0 {
        return Err(invalid("invalid_retrospective_approval"));
    }
    let reason = req.reason.trim();
    if reason.is_empty() || reason.chars().count() > FOLLOW_UP_TEXT_LIMIT {
        return Err(invalid("invalid_retrospective_approval_reason"));
    }
    let approver_ado_id = clean_opt(req.approver_ado_id, 256)?;

    // Ensure the target repository belongs to this workspace (cross-workspace gets 404 not_found).
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM azure_devops_repositories
             WHERE workspace_id = $1 AND repository_id = $2
         )",
    )
    .bind(&member.workspace_id)
    .bind(repo_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    if !exists {
        return Err(not_found());
    }

    let approved_at = req.approved_at.unwrap_or_else(Utc::now);
    let recorded = store::record_retrospective_approval(
        &mut tx,
        &member,
        repo_id,
        req.pull_request_id,
        approver_ado_id.as_deref(),
        approved_at,
        reason,
    )
    .await
    .map_err(access::unavailable)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_RETROSPECTIVE_APPROVED,
    )
    .await
    .map_err(access::unavailable)?;

    tx.commit().await.map_err(access::unavailable)?;
    Ok((StatusCode::CREATED, Json(recorded)))
}
