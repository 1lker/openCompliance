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

use open_compliance_connectors::saved_settings::{self, Candidate, CredentialUpdate};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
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
    rules::{RULES, normalize_ref_name, pr_approval::RetrospectiveApproval},
    store::{
        self, NotCoveredRepository, RepositoryDecision, RepositoryDecisionUpdate, StoredRepository,
        StoredRun,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory, errors,
    limits::FOLLOW_UP_TEXT_LIMIT,
    people::{self, PersonRef},
};

/// Upper bound for synchronous verification HTTP calls during `POST /connect`, reusing Microsoft's
/// documented maximum Azure DevOps rate-limit delay (`MAX_RETRY_AFTER_SECONDS`).
const CONNECT_HTTP_DEADLINE: Duration = Duration::from_secs(MAX_RETRY_AFTER_SECONDS);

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
    let field = match config.auth_kind() {
        AuthKind::Pat => super::ENV_PAT_FILE,
        AuthKind::EntraClientSecret => super::ENV_CLIENT_SECRET_FILE,
        AuthKind::EntraClientCertificate => super::ENV_CLIENT_CERTIFICATE_FILE,
        _ => return Err(refused()),
    };
    if !candidate.only(&[field]) {
        return Err(errors::invalid());
    }
    let material = SecretMaterial::parse_for(
        config.auth_kind(),
        candidate.get(field).ok_or_else(refused)?,
    )
    .ok_or_else(refused)?;
    let (hosts, credentials) =
        super::build_run_target(&stored, &config, Some(material)).map_err(|_| refused())?;
    let until = Instant::now() + CONNECT_HTTP_DEADLINE;
    let client = AdoClient::connect(hosts, stored.organization.clone(), &credentials, until)
        .await
        .map_err(|_| refused())?
        .with_retry_budget(RetryBudget::connect());
    client.projects(until).await.map_err(|_| refused())?;
    let sealed = config
        .seal()
        .ok_or_else(refused)?
        .seal(
            workspace,
            &stored.organization,
            credentials.secret.as_ref().ok_or_else(refused)?,
        )
        .ok_or_else(refused)?;
    Ok(Some(sqlx::query("UPDATE azure_devops_connections SET sealed_secret = $3,
        claim_fence = claim_fence + 1 WHERE workspace_id = $1 AND claim_fence = $2 AND disconnected_at IS NULL")
        .bind(workspace.to_owned()).bind(stored.claim_fence).bind(sealed)))
}

fn require_config(
    config: &Option<Extension<Arc<Config>>>,
    workspace: &str,
) -> Result<Arc<Config>, AppError> {
    configured_for(config, workspace)
        .ok_or_else(|| errors::conflict(ErrorCode::AzureDevopsNotConfigured))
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

/// One check the connector runs, listed from the rules the collector itself runs.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsTest)]
pub struct TestSummary {
    pub rule_id: &'static str,
    pub title: &'static str,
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
    pub tests: Vec<TestSummary>,
    pub repositories: Vec<StoredRepository>,
    pub not_covered: Vec<NotCoveredRepository>,
    #[schema(required = true)]
    pub latest_run: Option<StoredRun>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsOrganizationConflictError)]
pub struct OrganizationConflictError {
    pub error: ErrorCode,
    pub message: String,
    pub connected_organization: String,
    pub requested_organization: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = AzureDevopsConnectConflictError)]
pub enum ConnectConflictError {
    OrganizationConflict(OrganizationConflictError),
    Api(ApiError),
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRetrospectiveApproverError)]
pub struct RetrospectiveApproverError {
    pub error: ErrorCode,
    pub approver_id: String,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = AzureDevopsRetrospectiveApprovalBadRequest)]
pub enum RetrospectiveApprovalBadRequest {
    Approver(RetrospectiveApproverError),
    Api(ApiError),
}

fn different_org_conflict(connected: &str, requested: &str) -> AppError {
    AppError::with_payload(
        StatusCode::CONFLICT,
        ErrorCode::DifferentOrganizationConnected,
        OrganizationConflictError {
            error: ErrorCode::DifferentOrganizationConnected,
            message: format!(
                "Workspace is already connected to Azure DevOps organisation '{connected}'; disconnect it before connecting '{requested}'."
            ),
            connected_organization: connected.to_owned(),
            requested_organization: requested.to_owned(),
        },
    )
}

fn rejected_retro_approver(code: ErrorCode, approver_id: &str, message: String) -> AppError {
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        code,
        RetrospectiveApproverError {
            error: code,
            approver_id: approver_id.to_owned(),
            message,
        },
    )
}

/// Adds the recorders' display names for the connector's page. Evidence holds their member ID alone.
async fn name_recorders(
    conn: &mut PgConnection,
    workspace: &str,
    approvals: Vec<&mut RetrospectiveApproval>,
) -> Result<(), sqlx::Error> {
    let members: Vec<String> = approvals
        .iter()
        .map(|approval| approval.approver_member_id.clone())
        .collect();
    let names = people::display_names(conn, workspace, &members).await?;
    for approval in approvals {
        approval.recorded_by_name = names.get(&approval.approver_member_id).cloned();
    }
    Ok(())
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
    let mut latest_run = store::latest_run(tx, &workspace).await?;
    if let Some(run) = &mut latest_run {
        name_recorders(
            tx,
            &workspace,
            run.receipt
                .pr_receipts
                .iter_mut()
                .filter_map(|receipt| receipt.retrospective_approval.as_mut())
                .collect(),
        )
        .await?;
    }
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
    let tests = test_summaries();

    Ok(ConnectionView {
        access: member,
        configured: configured.is_some(),
        configured_auth_kind: configured.map(Config::auth_kind),
        connection,
        health,
        scopes,
        tests,
        repositories,
        not_covered,
        latest_run,
    })
}

/// Every check the connector runs, in the order the collector runs them.
pub(crate) fn test_summaries() -> Vec<TestSummary> {
    RULES
        .iter()
        .map(|rule| TestSummary {
            rule_id: rule.id,
            title: rule.title,
        })
        .collect()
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
    #[schema(ignore)]
    pub api_base_url: Option<String>,
    /// Test-only loopback override; absent in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[serde(default)]
    #[schema(ignore)]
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
    /// Required Azure DevOps identity GUID or email/UPN of an identity read by the connector for
    /// this organisation, distinct from the pull request author.
    pub approver_ado_id: String,
    pub reason: String,
}

fn clean_opt(raw: Option<String>, max_len: usize) -> Result<Option<String>, AppError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_len || trimmed.chars().any(char::is_control) {
        return Err(errors::invalid_code(ErrorCode::InvalidAzureDevopsRequest));
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_auditing_confirmed(raw: Option<&str>) -> Result<Option<&'static str>, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("off") => Ok(Some("off")),
        Some(_) => Err(errors::invalid_code(
            ErrorCode::InvalidAuditingPolicyConfirmed,
        )),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn parse_loopback_override(
    raw: Option<&str>,
    allow_loopback_override: bool,
) -> Result<Option<url::Url>, AppError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !allow_loopback_override {
        return Err(errors::invalid_code(ErrorCode::CustomEndpointNotAllowed));
    }
    let url = super::client::parse_base_url(raw, true)
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidEndpointUrl))?;
    match url.host_str() {
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]") => Ok(Some(url)),
        _ => Err(errors::invalid_code(ErrorCode::CustomEndpointNotAllowed)),
    }
}

// =============================================================================
// Routes require workspace administration. Writes also require direct sign-in.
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
) -> Result<Json<ConnectionView>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cfg = configured_for(&config, &member.workspace_id);
    let view = build_view(&mut tx, member, cfg.as_deref())
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
        (status = 409, description = "Connector not configured, different organisation connected, credential unreadable, or Azure DevOps permission missing", body = ConnectConflictError),
        (status = 429, description = "Azure DevOps rate limited the verification request", body = ApiError),
        (status = 502, description = "Azure DevOps could not be reached", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<ConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;
    let Json(req) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidAzureDevopsRequest))?;

    let organization = req.organization.trim().to_owned();
    if !valid_organization(&organization) {
        return Err(errors::invalid_code(ErrorCode::InvalidOrganization));
    }

    let auth_kind = config.auth_kind();
    let req_tenant_id = clean_opt(req.tenant_id, MAX_ENTRA_DOMAIN_LEN)?;
    let req_client_id = clean_opt(req.client_id, MAX_ENTRA_DOMAIN_LEN)?;

    let (tenant_id, client_id) = match auth_kind {
        AuthKind::EntraClientSecret | AuthKind::EntraClientCertificate => {
            let Some(tid) = req_tenant_id else {
                return Err(errors::invalid_code(ErrorCode::TenantAndClientRequired));
            };
            let Some(cid) = req_client_id else {
                return Err(errors::invalid_code(ErrorCode::TenantAndClientRequired));
            };
            if !auth::valid_tenant_id(&tid) {
                return Err(errors::invalid_code(ErrorCode::InvalidTenantId));
            }
            if !auth::valid_guid(&cid) {
                return Err(errors::invalid_code(ErrorCode::InvalidClientId));
            }
            (Some(tid), Some(cid))
        }
        AuthKind::EntraManagedIdentity => {
            if req_tenant_id.is_some() || req_client_id.is_some() {
                return Err(errors::invalid_code(
                    ErrorCode::ManagedIdentityConfigIsOperatorOnly,
                ));
            }
            (None, config.managed_identity_client_id().map(str::to_owned))
        }
        AuthKind::Pat | AuthKind::DelegatedToken => {
            if let Some(ref tid) = req_tenant_id
                && !auth::valid_tenant_id(tid)
            {
                return Err(errors::invalid_code(ErrorCode::InvalidTenantId));
            }
            if let Some(ref cid) = req_client_id
                && !auth::valid_guid(cid)
            {
                return Err(errors::invalid_code(ErrorCode::InvalidClientId));
            }
            (req_tenant_id, req_client_id)
        }
    };

    if let Some(hours) = req.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if req.schedule_enabled && req.interval_hours.is_none() {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    let auditing_confirmed = validate_auditing_confirmed(req.auditing_policy_confirmed.as_deref())?;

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
    let (inventory_changed_before, saved_before) = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(existing) = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            && !existing.is_disconnected()
            && !existing.organization.eq_ignore_ascii_case(&organization)
        {
            return Err(different_org_conflict(
                &existing.organization,
                &organization,
            ));
        }
        let changed =
            connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::AzureDevops)
                .await
                .map_err(errors::database_unavailable)?;
        let saved = config
            .secret_saved_at(&mut conn)
            .await
            .map_err(errors::database_unavailable)?;
        (changed, saved)
    };

    // Read after the check above: a disconnect from here on deletes the secret, so it must not be
    // stored again.
    let secret = if auth_kind.requires_secret() {
        let secret = config.read_secret().await;
        Some(secret.ok_or_else(|| errors::conflict(ErrorCode::CredentialUnreadable))?)
    } else {
        None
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
                errors::invalid_code(ErrorCode::InvalidCredentialSecret)
            }
            AuthError::Refused => errors::invalid_code(ErrorCode::CredentialRefused),
            AuthError::Unavailable | AuthError::ResponseTooLarge => {
                AppError::bad_gateway(ErrorCode::AzureDevopsUnavailable)
            }
        })?
        .with_retry_budget(RetryBudget::connect());
    drop(credentials);

    let projects = client.projects(deadline).await.map_err(|err| match err {
        SourceError::Authentication => errors::invalid_code(ErrorCode::CredentialRefused),
        SourceError::MissingPermission { .. } => errors::conflict(ErrorCode::MissingPermission),
        SourceError::RateLimited { .. } => {
            AppError::too_many_requests(ErrorCode::AzureDevopsRateLimited)
        }
        _ => AppError::bad_gateway(ErrorCode::AzureDevopsUnavailable),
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
                .ok_or_else(|| errors::conflict(ErrorCode::EncryptionSecretRequired))?;
            Some(
                seal.seal(&member.workspace_id, &organization, material)
                    .ok_or_else(|| AppError::internal(ErrorCode::SealFailed))?,
            )
        }
        None => None,
    };
    drop(secret);

    // Re-verify the same admitted member as the first statement of the write transaction.
    // Canonical lock order (325-56): lock `connector_inventory` FOR UPDATE FIRST (checking
    // unchanged `updated_at` without an intermediate FOR SHARE upgrade), THEN lock
    // `azure_devops_connections` FOR UPDATE.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let Some(inv_row) = connector_inventory::store::lock_if_unchanged(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
        std::slice::from_ref(&organization),
        &member.member_id,
        inventory_changed_before,
    )
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    // A secret can be deleted while nothing is connected, which leaves the inventory as it was.
    if config
        .secret_saved_at(&mut tx)
        .await
        .map_err(errors::database_unavailable)?
        != saved_before
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

    if let Some(existing) = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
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
            .map_err(errors::database_unavailable)?;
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
    .map_err(errors::database_input)?;

    store::record_discovered_projects(&mut tx, &member.workspace_id, &projects)
        .await
        .map_err(errors::database_unavailable)?;
    if discovery_complete {
        store::record_discovered_repositories(&mut tx, &member.workspace_id, &discovered_repos)
            .await
            .map_err(errors::database_unavailable)?;
    }

    if inv_row.disconnected_at.is_some() {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            Provider::AzureDevops,
            true,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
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
    .map_err(errors::database_unavailable)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_CONNECTED,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let view = build_view(&mut tx, member, Some(config.as_ref()))
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/disconnect",
    operation_id = "disconnectAzureDevops",
    responses(
        (status = 200, description = "Azure DevOps disconnected; sealed credential and the settings saved in the app wiped, inventory disconnected, and schedule stopped", body = ConnectionView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No active Azure DevOps connection for this workspace", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<ConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cfg = configured_for(&config, &member.workspace_id);

    // Non-locking read only to fetch bootstrap resource name before locking `connector_inventory`.
    let preview = store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;

    // Canonical lock order (325-56): lock `connector_inventory` FOR UPDATE FIRST, THEN
    // `azure_devops_connections` FOR UPDATE.
    let inv_row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::AzureDevops,
        std::slice::from_ref(&preview.organization),
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if stored.is_disconnected() && inv_row.disconnected_at.is_some() {
        return Err(errors::not_found());
    }

    let changed = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        inv_row.disconnected_at.is_none(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    if !changed {
        return Err(errors::not_found());
    }
    let forgotten = saved_settings::forget(
        &mut tx,
        Provider::AzureDevops,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let cfg = cfg.filter(|_| !forgotten.unconfigured);
    let view = build_view(&mut tx, member, cfg.as_deref())
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    forgotten.reload();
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
) -> Result<(StatusCode, Json<ConnectionView>), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = require_config(&config, &member.workspace_id)?;

    // Canonical lock order (325-56): hold `connector_inventory` FOR SHARE before locking
    // `azure_devops_connections` FOR UPDATE.
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if stored.is_disconnected() {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

    let claim = store::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::AzureDevopsRunInProgress))?;

    let requested_by = member.member_id.clone();
    let view = build_view(&mut tx, member, Some(config.as_ref()))
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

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
) -> Result<Json<ConnectionView>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cfg = configured_for(&config, &member.workspace_id);
    let Json(req) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidAzureDevopsRequest))?;

    if !INTERVAL_HOURS.contains(&req.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    let auditing_update = match &req.auditing_policy_confirmed {
        None => None,
        Some(inner) => Some(validate_auditing_confirmed(inner.as_deref())?),
    };

    // Canonical lock order (325-56): hold `connector_inventory` FOR SHARE before locking
    // `azure_devops_connections` FOR UPDATE.
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if stored.is_disconnected() {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

    let updated = store::configure_schedule(
        &mut tx,
        &member.workspace_id,
        req.interval_hours,
        req.enabled,
        auditing_update,
    )
    .await
    .map_err(errors::database_input)?;
    if !updated {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_SCHEDULE_CONFIGURED,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let view = build_view(&mut tx, member, cfg.as_deref())
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
        (status = 404, description = "Connection or repository not found in this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected", body = ApiError)
    )
)]
pub async fn decide_repository(
    State(state): State<AppState>,
    Path(repository_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RepositoryDecisionRequest>, JsonRejection>,
) -> Result<Json<StoredRepository>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(req) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidAzureDevopsRequest))?;

    let repo_id = repository_id.trim();
    if repo_id.is_empty() || repo_id.len() > MAX_REF_NAME_LEN {
        return Err(errors::not_found());
    }

    let production_branch = match (req.decision, req.production_branch) {
        (RepositoryDecision::Selected, Some(branch)) => Some(
            normalize_ref_name(&branch)
                .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidProductionBranch))?,
        ),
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
                .ok_or_else(|| errors::invalid_code(ErrorCode::OutOfScopeReasonRequired))?;
            if trimmed.chars().count() > FOLLOW_UP_TEXT_LIMIT {
                return Err(errors::invalid_code(ErrorCode::OutOfScopeReasonTooLong));
            }
            Some(trimmed.to_owned())
        }
        RepositoryDecision::Selected => None,
    };

    // 325-55 + 325-56: Require an active connection in canonical lock order (`connector_inventory`
    // FOR SHARE -> `azure_devops_connections` FOR UPDATE -> `azure_devops_repositories` FOR UPDATE).
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if stored.is_disconnected() {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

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
    .map_err(errors::database_input)?
    .ok_or_else(errors::not_found)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_REPOSITORY_DECIDED,
    )
    .await
    .map_err(errors::database_unavailable)?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(updated))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure-devops/retrospective-approvals",
    operation_id = "recordAzureDevopsRetrospectiveApproval",
    request_body = RetrospectiveApprovalRequest,
    responses(
        (status = 201, description = "Retrospective approval recorded (or replaced by a later valid one) with server timestamp", body = RetrospectiveApproval),
        (status = 400, description = "Invalid pull request ID, reason, unknown field, or rejected provider approver ID (names the ID)", body = RetrospectiveApprovalBadRequest),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "Connection or repository not found in this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected", body = ApiError)
    )
)]
pub async fn record_retrospective_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RetrospectiveApprovalRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RetrospectiveApproval>), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(req) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidAzureDevopsRequest))?;

    let repo_id = req.repository_id.trim();
    if repo_id.is_empty() || repo_id.len() > MAX_REF_NAME_LEN || req.pull_request_id <= 0 {
        return Err(errors::invalid_code(
            ErrorCode::InvalidRetrospectiveApproval,
        ));
    }
    let reason = req.reason.trim();
    if reason.is_empty() || reason.chars().count() > FOLLOW_UP_TEXT_LIMIT {
        return Err(errors::invalid_code(
            ErrorCode::InvalidRetrospectiveApprovalReason,
        ));
    }

    // 325-48: Provider approver ID is required and must be well-formed (GUID or email/UPN).
    let approver_ado_id = req.approver_ado_id.trim();
    if approver_ado_id.is_empty()
        || approver_ado_id.chars().count() > MAX_REF_NAME_LEN
        || approver_ado_id.chars().any(char::is_control)
        || !auth::valid_ado_approver_id(approver_ado_id)
    {
        return Err(rejected_retro_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            approver_ado_id,
            format!(
                "Retrospective approver ID '{approver_ado_id}' is not a well-formed Azure DevOps identity GUID or email address."
            ),
        ));
    }

    // Canonical lock order (325-56): hold `connector_inventory` FOR SHARE before locking
    // `azure_devops_connections` FOR UPDATE.
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::AzureDevops)
        .await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if stored.is_disconnected() {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }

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
    .map_err(errors::database_unavailable)?;
    if !exists {
        return Err(errors::not_found());
    }

    // 325-48: Approver ID must name an identity the connector has read for this organisation.
    let known_rows = store::find_known_identities(&mut tx, &member.workspace_id, approver_ado_id)
        .await
        .map_err(errors::database_unavailable)?;
    if known_rows.is_empty() {
        return Err(rejected_retro_approver(
            ErrorCode::InvalidRetrospectiveApprover,
            approver_ado_id,
            format!(
                "Retrospective approver ID '{approver_ado_id}' was not read by the connector for Azure DevOps organisation '{}'.",
                stored.organization
            ),
        ));
    }

    let mut approver_aliases: BTreeSet<String> = BTreeSet::new();
    approver_aliases.insert(approver_ado_id.to_ascii_lowercase());
    let mut resolved_guids: BTreeSet<String> = BTreeSet::new();
    for row in &known_rows {
        if let Some(ref id) = row.identity_id {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                approver_aliases.insert(trimmed.to_ascii_lowercase());
                if auth::valid_guid(trimmed) {
                    resolved_guids.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
        if let Some(ref upn) = row.principal_name {
            let trimmed = upn.trim();
            if !trimmed.is_empty() {
                approver_aliases.insert(trimmed.to_ascii_lowercase());
            }
        }
        if let Some(ref mail) = row.mail_address {
            let trimmed = mail.trim();
            if !trimmed.is_empty() {
                approver_aliases.insert(trimmed.to_ascii_lowercase());
            }
        }
    }
    let approver_resolved_id = if auth::valid_guid(approver_ado_id) {
        None
    } else if resolved_guids.len() == 1 {
        resolved_guids.into_iter().next()
    } else {
        None
    };

    // 325-48: Approver must not be the author of the pull request (checking all aliases known
    // for both the approver and the author).
    if let Some((creator_id, creator_unique)) =
        store::pr_author(&mut tx, &member.workspace_id, repo_id, req.pull_request_id)
            .await
            .map_err(errors::database_unavailable)?
    {
        let mut author_aliases: BTreeSet<String> = BTreeSet::new();
        for raw in [creator_id.as_deref(), creator_unique.as_deref()]
            .into_iter()
            .flatten()
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                author_aliases.insert(trimmed.to_ascii_lowercase());
                for author_row in
                    store::find_known_identities(&mut tx, &member.workspace_id, trimmed)
                        .await
                        .map_err(errors::database_unavailable)?
                {
                    for alias in [
                        author_row.identity_id.as_deref(),
                        author_row.principal_name.as_deref(),
                        author_row.mail_address.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        let a = alias.trim();
                        if !a.is_empty() {
                            author_aliases.insert(a.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
        if author_aliases.is_empty() {
            return Err(rejected_retro_approver(
                ErrorCode::InvalidRetrospectiveApprover,
                approver_ado_id,
                format!(
                    "Retrospective approver ID '{approver_ado_id}' cannot be verified as independent because pull request #{} has no recorded author identity.",
                    req.pull_request_id
                ),
            ));
        }
        let approver_is_author = !approver_aliases.is_disjoint(&author_aliases)
            || author_aliases.contains(&member.member_id.trim().to_ascii_lowercase());
        if approver_is_author {
            return Err(rejected_retro_approver(
                ErrorCode::SelfApprovalNotAllowed,
                approver_ado_id,
                format!(
                    "Retrospective approver ID '{approver_ado_id}' cannot approve pull request #{} because it matches the pull request author.",
                    req.pull_request_id
                ),
            ));
        }
    }

    let mut recorded = store::record_retrospective_approval(
        &mut tx,
        &member,
        repo_id,
        req.pull_request_id,
        approver_ado_id,
        approver_resolved_id.as_deref(),
        reason,
    )
    .await
    .map_err(errors::database_input)?;
    name_recorders(&mut tx, &member.workspace_id, vec![&mut recorded])
        .await
        .map_err(errors::database_unavailable)?;

    store::record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        store::EVENT_RETROSPECTIVE_APPROVED,
    )
    .await
    .map_err(errors::database_unavailable)?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(recorded)))
}
