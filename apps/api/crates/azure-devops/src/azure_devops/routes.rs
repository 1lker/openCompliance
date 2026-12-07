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

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    Config, Trigger,
    auth::{self, AuthError, AuthKind, Credentials, SecretMaterial},
    client::{AdoClient, Hosts, RetryBudget, SourceError, valid_organization},
    constants::{MAX_ENTRA_DOMAIN_LEN, MAX_REF_NAME_LEN, MAX_RETRY_AFTER_SECONDS, SCOPE_PURPOSES},
    rules::{normalize_ref_name, pr_approval::RetrospectiveApproval},
    store::{
        self, NotCoveredRepository, RepositoryDecision, RepositoryDecisionUpdate, StoredRepository,
        StoredRun,
    },
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    connector_contract::{
        Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory,
    limits::FOLLOW_UP_TEXT_LIMIT,
    people::PersonRef,
    secret_file,
};

/// Upper bound for synchronous verification HTTP calls during `POST /connect`, reusing Microsoft's
/// documented maximum Azure DevOps rate-limit delay (`MAX_RETRY_AFTER_SECONDS`).
const CONNECT_HTTP_DEADLINE: Duration = Duration::from_secs(MAX_RETRY_AFTER_SECONDS);

fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid(code: &'static str) -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, code)
}

/// Returns the deployment Azure DevOps [`Config`] when it serves `workspace`.
pub fn configured_for(
    config: &Option<Extension<Arc<Config>>>,
    workspace: &str,
) -> Option<Arc<Config>> {
    config
        .as_ref()
        .map(|Extension(cfg)| Arc::clone(cfg))
        .filter(|cfg| cfg.workspace() == workspace)
}

fn require_config(
    config: &Option<Extension<Arc<Config>>>,
    workspace: &str,
) -> Result<Arc<Config>, ApiFailure> {
    configured_for(config, workspace)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "azure_devops_not_configured"))
}

/// Unified disconnect completion called by both `POST /api/connectors/azure-devops/disconnect`
/// and `POST /api/connectors/inventory/azure_devops/disconnect` after locking the inventory row.
pub async fn finish_disconnect(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    was_inventory_connected: bool,
) -> Result<bool, sqlx::Error> {
    let ado_disconnected = store::disconnect(&mut *connection, workspace, member_id).await?;
    if was_inventory_connected {
        connector_inventory::store::set_connected(
            &mut *connection,
            workspace,
            Provider::AzureDevops,
            false,
            member_id,
        )
        .await?;
    }
    let changed = ado_disconnected || was_inventory_connected;
    if changed {
        health::record_change(
            &mut *connection,
            workspace,
            Provider::AzureDevops,
            HealthChange {
                state: HealthState::NotConfigured,
                reason: None,
            },
        )
        .await?;
        store::record_activity(
            &mut *connection,
            workspace,
            member_id,
            store::EVENT_DISCONNECTED,
        )
        .await?;
    }
    Ok(changed)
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
    pub access: Member,
    pub configured: bool,
    #[schema(required = true)]
    pub configured_auth_kind: Option<AuthKind>,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    pub health: HealthState,
    pub scopes: Vec<ScopePurpose>,
    pub repositories: Vec<StoredRepository>,
    pub not_covered: Vec<NotCoveredRepository>,
    #[schema(required = true)]
    pub latest_run: Option<StoredRun>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsOrganizationConflictError)]
pub struct OrganizationConflictError {
    pub error: &'static str,
    pub message: String,
    pub connected_organization: String,
    pub requested_organization: String,
}

pub enum ConnectFailure {
    Api(ApiFailure),
    OrganizationConflict(OrganizationConflictError),
}

impl From<ApiFailure> for ConnectFailure {
    fn from(failure: ApiFailure) -> Self {
        Self::Api(failure)
    }
}

impl From<open_compliance_core::AppError> for ConnectFailure {
    fn from(error: open_compliance_core::AppError) -> Self {
        Self::from(ApiFailure::from(error))
    }
}

impl IntoResponse for ConnectFailure {
    fn into_response(self) -> Response {
        match self {
            Self::Api(failure) => failure.into_response(),
            Self::OrganizationConflict(body) => (StatusCode::CONFLICT, Json(body)).into_response(),
        }
    }
}

fn different_org_conflict(connected: &str, requested: &str) -> ConnectFailure {
    ConnectFailure::OrganizationConflict(OrganizationConflictError {
        error: "different_organization_connected",
        message: format!(
            "Workspace is already connected to Azure DevOps organisation '{connected}'; disconnect it before connecting '{requested}'."
        ),
        connected_organization: connected.to_owned(),
        requested_organization: requested.to_owned(),
    })
}

async fn build_view(
    tx: &mut Transaction<'_, Postgres>,
    member: Member,
    configured: Option<&Config>,
) -> Result<ConnectionView, sqlx::Error> {
    let workspace = member.workspace_id.clone();
    let stored = store::connection(tx, &workspace, false).await?;
    let inventory_disconnected =
        connector_inventory::disconnected_held(tx, &workspace, Provider::AzureDevops).await?;
    let repositories = store::list_repositories(tx, &workspace).await?;
    let not_covered = store::not_covered_repositories(&repositories);
    let latest_run = store::latest_run(tx, &workspace).await?;
    let health = health::current(tx, &workspace, Provider::AzureDevops).await?;

    let connection = stored.map(|row| {
        let auth_kind = row
            .parsed_auth_kind()
            .unwrap_or(AuthKind::EntraClientSecret);
        let disconnected = row.is_disconnected() || inventory_disconnected;
        let schedule = row.interval_hours.map(|interval_hours| Schedule {
            enabled: row.schedule_enabled,
            interval_hours,
        });
        let next_run_at = row
            .next_due_at
            .filter(|_| row.schedule_enabled && !disconnected);
        ConnectionDetails {
            organization: row.organization,
            auth_kind,
            tenant_id: row.tenant_id,
            client_id: row.client_id,
            auditing_policy_confirmed: row.auditing_policy_confirmed,
            schedule,
            next_run_at,
            running: row.running,
            disconnected,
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
        access: member,
        configured: configured.is_some(),
        configured_auth_kind: configured.map(Config::auth_kind),
        connection,
        health,
        scopes,
        repositories,
        not_covered,
        latest_run,
    })
}

// =============================================================================
// Request DTOs (credentials are NEVER accepted in HTTP bodies)
// =============================================================================

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureDevopsConnectRequest)]
pub struct ConnectRequest {
    pub organization: String,
    /// Required for deployment-configured Entra service principal authentication (GUID or
    /// verified Entra domain).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Required for deployment-configured Entra service principal authentication (GUID).
    /// Refused when deployment uses managed identity (operator sets `OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID`).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Test-only loopback override; absent in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Test-only loopback override; absent in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[serde(default)]
    pub token_endpoint_url: Option<String>,
    /// Optional operator confirmation that organisation auditing policy is turned `"off"`.
    #[serde(default)]
    pub auditing_policy_confirmed: Option<String>,
    #[serde(default)]
    pub interval_hours: Option<i32>,
    #[serde(default)]
    pub schedule_enabled: bool,
}

fn deserialize_optional_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureDevopsScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
    /// Optional update to operator confirmation of organisation auditing: omitted preserves the
    /// current value, `null` clears it, and `"off"` sets it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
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
    /// Azure DevOps identity GUID or email/UPN of the approver used to verify independence from
    /// the pull request creator.
    #[serde(default)]
    pub approver_ado_id: Option<String>,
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
        Some(v) if v.eq_ignore_ascii_case("off") => Ok(Some("off")),
        Some(_) => Err(invalid("invalid_auditing_policy_confirmed")),
    }
}

#[cfg(any(test, feature = "test-support"))]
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
    let url =
        super::client::parse_base_url(raw, true).ok_or_else(|| invalid("invalid_endpoint_url"))?;
    match url.host_str() {
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]") => Ok(Some(url)),
        _ => Err(invalid("custom_endpoint_not_allowed")),
    }
}

// =============================================================================
// Route Handlers (all registered under Members(ADMINISTER) in apps/api/src/lib.rs)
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
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cfg = configured_for(&config, &member.workspace_id);
    let view = build_view(&mut tx, member, cfg.as_deref())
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
        (status = 409, description = "Connector not configured, different organisation connected, or Azure DevOps permission missing", body = OrganizationConflictError),
        (status = 429, description = "Azure DevOps rate limited the verification request", body = ApiError),
        (status = 502, description = "Azure DevOps could not be reached", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<ConnectionView>, ConnectFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;
    let Json(req) = payload.map_err(|_| invalid("invalid_azure_devops_request"))?;

    let organization = req.organization.trim().to_owned();
    if !valid_organization(&organization) {
        return Err(invalid("invalid_organization").into());
    }

    let auth_kind = config.auth_kind();
    let req_tenant_id = clean_opt(req.tenant_id, MAX_ENTRA_DOMAIN_LEN)?;
    let req_client_id = clean_opt(req.client_id, MAX_ENTRA_DOMAIN_LEN)?;

    let (tenant_id, client_id) = match auth_kind {
        AuthKind::EntraClientSecret | AuthKind::EntraClientCertificate => {
            let Some(tid) = req_tenant_id else {
                return Err(invalid("tenant_and_client_required").into());
            };
            let Some(cid) = req_client_id else {
                return Err(invalid("tenant_and_client_required").into());
            };
            if !auth::valid_tenant_id(&tid) {
                return Err(invalid("invalid_tenant_id").into());
            }
            if !auth::valid_guid(&cid) {
                return Err(invalid("invalid_client_id").into());
            }
            (Some(tid), Some(cid))
        }
        AuthKind::EntraManagedIdentity => {
            if req_tenant_id.is_some() || req_client_id.is_some() {
                return Err(invalid("managed_identity_config_is_operator_only").into());
            }
            (None, config.managed_identity_client_id().map(str::to_owned))
        }
        AuthKind::Pat | AuthKind::DelegatedToken => {
            if let Some(ref tid) = req_tenant_id
                && !auth::valid_tenant_id(tid)
            {
                return Err(invalid("invalid_tenant_id").into());
            }
            if let Some(ref cid) = req_client_id
                && !auth::valid_guid(cid)
            {
                return Err(invalid("invalid_client_id").into());
            }
            (req_tenant_id, req_client_id)
        }
    };

    if let Some(hours) = req.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(invalid("invalid_schedule_interval").into());
    }
    if req.schedule_enabled && req.interval_hours.is_none() {
        return Err(invalid("invalid_schedule_interval").into());
    }
    let auditing_confirmed = validate_auditing_confirmed(req.auditing_policy_confirmed.as_deref())?;

    // Read credential material from the operator-configured regular secret file (or none for MI).
    let secret = if auth_kind.requires_secret() {
        let path = config
            .secret_file()
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "credential_unreadable"))?;
        let buffer = secret_file::read(path)
            .await
            .map_err(|_| api_error(StatusCode::CONFLICT, "credential_unreadable"))?;
        let material = SecretMaterial::parse(buffer.as_str())
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "credential_unreadable"))?;
        if auth_kind == AuthKind::EntraClientCertificate
            && auth::validate_certificate_pem(buffer.as_str()).is_err()
        {
            drop(material);
            return Err(api_error(StatusCode::CONFLICT, "credential_unreadable").into());
        }
        drop(buffer);
        Some(material)
    } else {
        None
    };

    #[cfg(any(test, feature = "test-support"))]
    let (api_base, token_endpoint) = {
        let allow_loopback = !state.access.secure();
        (
            parse_loopback_override(req.api_base_url.as_deref(), allow_loopback)?,
            parse_loopback_override(req.token_endpoint_url.as_deref(), allow_loopback)?,
        )
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (api_base, token_endpoint): (Option<url::Url>, Option<url::Url>) = (None, None);

    // Pre-HTTP read-only check: fail fast if already connected to a different org, and capture
    // `connector_inventory::changed_at` to detect concurrent disconnect/reconnect mid-flight.
    let inventory_changed_before = {
        let mut conn = state.pool.acquire().await.map_err(access::unavailable)?;
        if let Some(existing) = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(access::unavailable)?
            && !existing.is_disconnected()
            && !existing.organization.eq_ignore_ascii_case(&organization)
        {
            return Err(different_org_conflict(
                &existing.organization,
                &organization,
            ));
        }
        connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::AzureDevops)
            .await
            .map_err(access::unavailable)?
    };

    #[cfg(any(test, feature = "test-support"))]
    let hosts = match &api_base {
        Some(url) => Hosts::from_single_base(url.clone()),
        None => Hosts::production(),
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let hosts = Hosts::production();

    let credentials = Credentials {
        auth_kind,
        tenant_id: tenant_id.clone(),
        client_id: client_id.clone(),
        secret: secret.clone(),
        token_endpoint_url: token_endpoint.clone(),
    };

    let deadline = Instant::now() + CONNECT_HTTP_DEADLINE;

    // External Azure DevOps verification happens with NO database transaction open.
    let client = AdoClient::connect(hosts, organization.clone(), &credentials, deadline)
        .await
        .map_err(|err| match err {
            AuthError::Unreadable | AuthError::InvalidConfig => {
                invalid("invalid_credential_secret")
            }
            AuthError::Refused => invalid("credential_refused"),
            AuthError::Unavailable => {
                api_error(StatusCode::BAD_GATEWAY, "azure_devops_unavailable")
            }
        })?
        .with_retry_budget(RetryBudget::connect());
    drop(credentials);

    let projects = client.projects(deadline).await.map_err(|err| match err {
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
        match client
            .repositories(&project.id, &project.name, deadline)
            .await
        {
            Ok(mut repos) => discovered_repos.append(&mut repos),
            Err(_) => {
                discovery_complete = false;
                break;
            }
        }
    }

    let sealed_secret = match secret.as_ref() {
        Some(material) => {
            let seal = config
                .seal()
                .ok_or_else(|| api_error(StatusCode::CONFLICT, "encryption_secret_required"))?;
            Some(
                seal.seal(&member.workspace_id, &organization, material)
                    .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "seal_failed"))?,
            )
        }
        None => None,
    };
    drop(secret);

    // Re-verify the same admitted member as the first statement of the write transaction.
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let inventory_changed_now =
        connector_inventory::changed_at(&mut tx, &member.workspace_id, Provider::AzureDevops)
            .await
            .map_err(access::unavailable)?;
    if inventory_changed_now != inventory_changed_before {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected").into());
    }

    if let Some(existing) = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        && !existing.organization.eq_ignore_ascii_case(&organization)
    {
        if !existing.is_disconnected() {
            return Err(different_org_conflict(
                &existing.organization,
                &organization,
            ));
        }
        // Reconnecting after disconnect to a different org purges old org's operational tables
        // while preserving historical checks and runs.
        store::purge_org_data(&mut tx, &member.workspace_id)
            .await
            .map_err(access::unavailable)?;
    }

    store::connect(
        &mut tx,
        &member,
        store::NewConnection {
            organization: &organization,
            auth_kind,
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

    store::record_discovered_projects(&mut tx, &member.workspace_id, &projects)
        .await
        .map_err(access::unavailable)?;
    if discovery_complete {
        store::record_discovered_repositories(&mut tx, &member.workspace_id, &discovered_repos)
            .await
            .map_err(access::unavailable)?;
    }

    // Clear any inventory-level disconnect state atomically on connect.
    let inv_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
        std::slice::from_ref(&organization),
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;
    if inv_row.disconnected_at.is_some() {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            Provider::AzureDevops,
            true,
            &member.member_id,
        )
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

    let view = build_view(&mut tx, member, Some(config.as_ref()))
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
        (status = 200, description = "Azure DevOps disconnected; sealed credential wiped, inventory disconnected, and schedule stopped", body = ConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Azure DevOps connection for this workspace", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cfg = configured_for(&config, &member.workspace_id);

    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?;
    let inv_disconnected = connector_inventory::disconnected_held(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
    )
    .await
    .map_err(access::unavailable)?;
    if stored.is_disconnected() && inv_disconnected {
        return Err(not_found());
    }

    let inv_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
        std::slice::from_ref(&stored.organization),
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;

    let changed = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        inv_row.disconnected_at.is_none(),
    )
    .await
    .map_err(access::unavailable)?;
    if !changed {
        return Err(not_found());
    }

    let view = build_view(&mut tx, member, cfg.as_deref())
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
        (status = 409, description = "Run already in progress, connector disconnected, or connector not configured", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<ConnectionView>), ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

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
    let view = build_view(&mut tx, member, Some(config.as_ref()))
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;

    let pool = state.pool.clone();
    tokio::spawn(async move {
        super::run_logged(
            &pool,
            &config,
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
        (status = 404, description = "No Azure DevOps connection for this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<ConnectionView>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cfg = configured_for(&config, &member.workspace_id);
    let Json(req) = payload.map_err(|_| invalid("invalid_azure_devops_request"))?;

    if !INTERVAL_HOURS.contains(&req.interval_hours) {
        return Err(invalid("invalid_schedule_interval"));
    }
    let auditing_update = match &req.auditing_policy_confirmed {
        None => None,
        Some(inner) => Some(validate_auditing_confirmed(inner.as_deref())?),
    };

    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?;
    if stored.is_disconnected() {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;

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
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_SCHEDULE_CONFIGURED,
    )
    .await
    .map_err(access::unavailable)?;

    let view = build_view(&mut tx, member, cfg.as_deref())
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
    if repo_id.is_empty() || repo_id.len() > MAX_REF_NAME_LEN {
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
        (status = 201, description = "Retrospective approval recorded with server timestamp for an emergency pull request", body = RetrospectiveApproval),
        (status = 400, description = "Invalid pull request ID, reason, or unknown field", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Connection or repository not found in this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected or retrospective approval was already recorded", body = ApiError)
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
    let approver_ado_id = clean_opt(req.approver_ado_id, MAX_REF_NAME_LEN)?;

    // Require an active (non-disconnected) Azure DevOps connection.
    let stored = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?;
    if stored.is_disconnected() {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;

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

    let Some(recorded) = store::record_retrospective_approval(
        &mut tx,
        &member,
        repo_id,
        req.pull_request_id,
        approver_ado_id.as_deref(),
        reason,
    )
    .await
    .map_err(access::unavailable)?
    else {
        return Err(api_error(
            StatusCode::CONFLICT,
            "retrospective_approval_already_recorded",
        ));
    };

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
