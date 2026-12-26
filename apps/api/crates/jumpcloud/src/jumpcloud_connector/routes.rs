//! Operator-only routes of the JumpCloud connection: read its state, connect with the API key on
//! the server, verify the connection, run all five tests now, configure the schedule, and
//! disconnect.
//!
//! Every route that calls JumpCloud calls `access::current_member` before the network call with no
//! transaction open, then opens its write transaction and calls `access::require_same_member` as
//! its first statement. No handler compares roles or looks up sessions directly, and no API key
//! ever passes through an HTTP request body, response, log, check or receipt.

use open_compliance_connectors::saved_settings::{self, Candidate, CredentialUpdate};
use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    API_KEY_FILE, CONNECTED, Config, DISCONNECTED, Failure, REGION, Region, SCHEDULE_CONFIGURED,
    Trigger, WorkspaceConfig,
    client::{ApiKey, valid_jumpcloud_id},
    rules::{
        self, DIRECTORY_INSIGHTS_SCOPE, ORGANIZATIONS_SCOPE, PROVIDERS_SCOPE, Receipt,
        SYSTEM_INSIGHTS_SCOPE, SYSTEMS_SCOPE, SourceError, USERS_SCOPE,
    },
    schedule::{self, RunError},
    store::{self, NewConnection, TestResult},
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
    device_roster, errors,
    people::PersonRef,
};

/// Resource identifier used in `connector_inventory` for JumpCloud, matching
/// `connector_inventory_routes`.
const INVENTORY_RESOURCE: &str = "jumpcloud";

/// What each read-only JumpCloud scope lets the connector read, as documented in
/// `docs/connector-setup.md`.
const SCOPE_PURPOSES: [(&str, &str); 6] = [
    (
        ORGANIZATIONS_SCOPE,
        "Reads organisation settings including settings.requireAdminMFA and settings.features.directoryInsights.",
    ),
    (
        PROVIDERS_SCOPE,
        "Provider (MSP) tenants only: lists provider administrators with suspended and enableMultiFactor states.",
    ),
    (
        USERS_SCOPE,
        "Lists active and suspended users with MFA enrollment and per-user User Portal MFA requirements (Conditional Access Policies are not read).",
    ),
    (
        DIRECTORY_INSIGHTS_SCOPE,
        "Checks Directory Insights events over the 90-day retention window. Requires a JumpCloud plan with Directory Insights included and an administrator role with read access to Insights.",
    ),
    (
        SYSTEMS_SCOPE,
        "Lists managed systems with serial numbers, operating system, last contact, and full-disk encryption status, and supplies the shared device roster. Never reads recovery keys.",
    ),
    (
        SYSTEM_INSIGHTS_SCOPE,
        "Adds per-volume disk encryption detail for macOS, Windows, and Linux where the System Insights add-on is licensed. Without System Insights, macOS and Windows computers are still judged from the systems inventory, while Linux computers and computers without reported encryption status stay undecided. Never reads recovery keys.",
    ),
];

type JumpcloudExt = Option<Extension<Arc<Config>>>;

/// JumpCloud as the member's own workspace has it set up on this server, hiding that another
/// workspace does.
pub async fn configured_for(
    jumpcloud: &JumpcloudExt,
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<WorkspaceConfig>, sqlx::Error> {
    match jumpcloud {
        Some(Extension(config)) => config.set_up_for(connection, workspace).await,
        None => Ok(None),
    }
}

/// Verify the proposed credentials against the existing target. Drop the pool lease
/// before calling the provider and leave all writes to the guarded settings transaction.
/// The region may come with the key: the key is then checked there, and it has to open the same
/// organisation. It never comes alone, because the connected key would go to another address.
pub async fn prepare_replacement(
    pool: &sqlx::PgPool,
    workspace: &str,
    ext: &Option<Extension<Arc<Config>>>,
    candidate: &Candidate<'_>,
) -> Result<Option<CredentialUpdate>, AppError> {
    let (stored, config) = {
        let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
        let Some(stored) = store::connection(&mut conn, workspace, false)
            .await
            .map_err(errors::database_unavailable)?
        else {
            return Ok(None);
        };
        let unavailable = || errors::conflict(ErrorCode::ConnectorUnavailable);
        let Extension(config) = ext.as_ref().ok_or_else(unavailable)?;
        if candidate.get(API_KEY_FILE).is_none() {
            return Err(errors::invalid_code(ErrorCode::ConnectorSecretRequired));
        }
        if !candidate.only(&[API_KEY_FILE, REGION]) {
            return Err(errors::invalid());
        }
        let config = config
            .proposed_for(&mut conn, workspace, candidate)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(unavailable)?;
        (stored, config)
    };
    let refused = || errors::conflict(ErrorCode::SecretReferenceUnverified);
    let key = candidate
        .get(API_KEY_FILE)
        .and_then(ApiKey::parse)
        .ok_or_else(refused)?;
    let deadline = Instant::now() + schedule::budget();
    if stored.send_org_header {
        let org = config
            .jumpcloud()
            .get_organization(&key, &stored.org_id, Some(&stored.org_id), deadline)
            .await
            .map_err(|_| refused())?;
        if org.id != stored.org_id {
            return Err(refused());
        }
    } else {
        let orgs = config
            .jumpcloud()
            .list_organizations(&key, None, deadline)
            .await
            .map_err(|_| refused())?;
        if !matches!(orgs.as_slice(), [one] if one.id == stored.org_id) {
            return Err(refused());
        }
    }
    let sealed = config
        .seal()
        .seal(workspace, &stored.org_id, &key)
        .ok_or_else(refused)?;
    Ok(Some(sqlx::query("UPDATE jumpcloud_connections SET sealed_api_key = $3,
        claim_fence = nextval('jumpcloud_connection_fence') WHERE workspace_id = $1 AND claim_fence = $2")
        .bind(workspace.to_owned()).bind(stored.claim_fence).bind(sealed)))
}

/// Request body for `POST /api/connectors/jumpcloud/connect`. Contains no secret: the API key is
/// read from the server-side `OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE` or, when the server hosts
/// several workspaces, from the key this workspace saved. It is sealed at rest.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudConnectRequest)]
pub struct ConnectRequest {
    /// Optional organisation ID sent in the `x-org-id` header for multi-tenant (MSP)
    /// administrators. Omit for single-organisation administrators.
    #[serde(default)]
    pub org_id: Option<String>,
    /// Optional provider ID for provider (MSP) tenants so `jumpcloud.admin-mfa` can list
    /// administrators via `GET /api/v2/providers/{provider_id}/administrators`.
    #[serde(default)]
    pub provider_id: Option<String>,
    /// Optional schedule interval in hours (1 to 168).
    #[serde(default)]
    pub interval_hours: Option<i32>,
    /// Whether scheduled runs start enabled (requires `intervalHours`).
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JumpcloudSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JumpcloudScope)]
pub struct Scope {
    pub scope: &'static str,
    pub purpose: &'static str,
    /// Whether the latest run succeeded under this scope; null before the first run, when the
    /// scope does not apply (e.g. `providers.readonly` on a single-org tenant), when the API key
    /// was refused (HTTP 401), or when Directory Insights or System Insights returned HTTP 402.
    #[schema(required = true)]
    pub granted: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JumpcloudConnectionDetails)]
pub struct ConnectionDetails {
    pub org_id: String,
    pub org_name: String,
    pub send_org_header: bool,
    #[schema(required = true)]
    pub provider_id: Option<String>,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    pub connected_at: DateTime<Utc>,
    pub connected_by: PersonRef,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JumpcloudRun)]
pub struct Run {
    pub trigger: Trigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub checks: Vec<TestResult>,
    pub receipt: Receipt,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JumpcloudConnection)]
pub struct Connection {
    pub configured: bool,
    #[schema(required = true)]
    pub region: Option<Region>,
    pub health: HealthState,
    pub disconnected: bool,
    /// Whether a list of the computers JumpCloud manages is stored, whole or not.
    pub lists_computers: bool,
    pub scopes: Vec<Scope>,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

fn unread_scopes() -> Vec<Scope> {
    SCOPE_PURPOSES
        .iter()
        .map(|(scope, purpose)| Scope {
            scope,
            purpose,
            granted: None,
        })
        .collect()
}

async fn view(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&WorkspaceConfig>,
    workspace: &str,
) -> Result<Connection, AppError> {
    let Some(config) = config else {
        return Ok(Connection {
            configured: false,
            region: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            lists_computers: false,
            scopes: unread_scopes(),
            connection: None,
            latest_run: None,
        });
    };
    let stored = store::connection(tx, workspace, false)
        .await
        .map_err(errors::database_unavailable)?;
    let latest = store::latest_run(tx, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let health = health::current(tx, workspace, Provider::Jumpcloud)
        .await
        .map_err(errors::database_unavailable)?;
    let inventory_disconnected =
        connector_inventory::collection_state(tx, workspace, Provider::Jumpcloud, true)
            .await
            .map_err(errors::database_unavailable)?
            == CollectionState::Disconnected;

    let mut scopes = unread_scopes();
    let latest_run = latest.map(|run| {
        let trigger = run.trigger_enum();
        let failure = run.failure_enum();
        if failure.is_none() {
            let grants = rules::receipt_scope_grants(&run.receipt.0);
            for scope in &mut scopes {
                scope.granted = grants
                    .iter()
                    .find(|(name, _)| *name == scope.scope)
                    .and_then(|(_, granted)| *granted);
            }
        }
        Run {
            trigger,
            started_at: run.started_at,
            finished_at: run.finished_at,
            complete: run.complete,
            failure,
            checks: run.checks.0,
            receipt: run.receipt.0,
        }
    });

    let connection = stored.map(|stored| {
        let schedule = stored.interval_hours.map(|interval_hours| Schedule {
            enabled: stored.enabled,
            interval_hours,
        });
        let next_run_at = stored
            .next_due_at
            .filter(|_| stored.enabled && !inventory_disconnected);
        ConnectionDetails {
            org_id: stored.org_id,
            org_name: stored.org_name,
            send_org_header: stored.send_org_header,
            provider_id: stored.provider_id,
            schedule,
            next_run_at,
            running: stored.running,
            connected_at: stored.connected_at,
            connected_by: stored.connected_by.0,
        }
    });

    let lists_computers = store::has_device_roster(tx, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Connection {
        configured: true,
        region: Some(config.region()),
        health,
        disconnected: inventory_disconnected,
        lists_computers,
        scopes,
        connection,
        latest_run,
    })
}

async fn operator(
    state: &AppState,
    jumpcloud: JumpcloudExt,
    headers: &HeaderMap,
) -> Result<(Member, WorkspaceConfig), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let config = configured_for(&jumpcloud, &mut conn, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    Ok((member, config))
}

async fn write_tx(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<Transaction<'static, Postgres>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    Ok(tx)
}

fn normalized_optional_id(raw: Option<String>) -> Result<Option<String>, AppError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if !valid_jumpcloud_id(trimmed) {
                return Err(errors::invalid_code(ErrorCode::InvalidJumpcloudConnection));
            }
            Ok(Some(trimmed.to_owned()))
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/connectors/jumpcloud",
    operation_id = "readJumpcloudConnection",
    responses(
        (status = 200, description = "The workspace's JumpCloud connection, required scopes, latest run receipt and health", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jumpcloud, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let response = view(&mut tx, config.as_ref(), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/jumpcloud/connect",
    operation_id = "connectJumpcloud",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "JumpCloud connected; the API key from the server file was verified and sealed at rest", body = Connection),
        (status = 400, description = "Invalid organisation ID, provider ID or schedule", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No JumpCloud connector configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory (connector_disconnected), API key file is unreadable (jumpcloud_api_key_unreadable), API key was refused (jumpcloud_api_key_refused), organizations.readonly scope is missing without orgId (jumpcloud_missing_scope), organisation was not found (jumpcloud_organization_not_found), orgId is required for a multi-organisation administrator (jumpcloud_org_id_required), or the workspace's saved API key or region changed while JumpCloud answered (connector_scope_changed)", body = ApiError),
        (status = 500, description = "The API key could not be sealed or the connection could not be saved", body = ApiError),
        (status = 502, description = "JumpCloud was unavailable", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator(&state, jumpcloud, &headers).await?;
    let Json(payload) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidJumpcloudConnection))?;
    let requested_org_id = normalized_optional_id(payload.org_id)?;
    let provider_id = normalized_optional_id(payload.provider_id)?;
    if let Some(hours) = payload.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled && payload.interval_hours.is_none() {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }

    // Read before the key: a disconnect from here on deletes it, so it must not be stored again.
    let (connector_changed_at, saved_before) = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if connector_inventory::collection_state(
            &mut conn,
            &member.workspace_id,
            Provider::Jumpcloud,
            true,
        )
        .await
        .map_err(errors::database_unavailable)?
            == CollectionState::Disconnected
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        let changed =
            connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::Jumpcloud)
                .await
                .map_err(errors::database_unavailable)?;
        let saved = saved_settings::saved_at(&mut *conn, Provider::Jumpcloud, API_KEY_FILE)
            .await
            .map_err(errors::database_unavailable)?;
        (changed, saved)
    };

    let raw_key = config
        .read_api_key(&state.pool)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::JumpcloudApiKeyUnreadable))?;

    let deadline = Instant::now() + schedule::budget();
    let send_org_header = requested_org_id.is_some();
    let org_header = requested_org_id.as_deref();

    let (org_id, org_name, initial_health) = match requested_org_id {
        Some(ref id) => {
            match config
                .jumpcloud()
                .get_organization(&raw_key, id, org_header, deadline)
                .await
            {
                Ok(org) => (
                    org.id,
                    org.display_name,
                    HealthChange {
                        state: HealthState::Verified,
                        reason: None,
                    },
                ),
                Err(SourceError::Authentication) => {
                    return Err(errors::conflict(ErrorCode::JumpcloudApiKeyRefused));
                }
                Err(SourceError::ScopeDenied) => (
                    id.clone(),
                    id.clone(),
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::MissingPermission),
                    },
                ),
                Err(SourceError::NotFound) => {
                    return Err(errors::conflict(ErrorCode::JumpcloudOrganizationNotFound));
                }
                Err(_) => {
                    return Err(AppError::bad_gateway(ErrorCode::JumpcloudUnavailable));
                }
            }
        }
        None => {
            let orgs = config
                .jumpcloud()
                .list_organizations(&raw_key, None, deadline)
                .await
                .map_err(|error| match error {
                    SourceError::Authentication => {
                        errors::conflict(ErrorCode::JumpcloudApiKeyRefused)
                    }
                    SourceError::ScopeDenied => errors::conflict(ErrorCode::JumpcloudMissingScope),
                    _ => AppError::bad_gateway(ErrorCode::JumpcloudUnavailable),
                })?;
            match orgs.as_slice() {
                [single] => (
                    single.id.clone(),
                    single.display_name.clone(),
                    HealthChange {
                        state: HealthState::Verified,
                        reason: None,
                    },
                ),
                [] => {
                    return Err(errors::conflict(ErrorCode::JumpcloudOrganizationNotFound));
                }
                _ => {
                    // Multi-tenant (MSP) administrator must specify x-org-id (`orgId`).
                    return Err(errors::conflict(ErrorCode::JumpcloudOrgIdRequired));
                }
            }
        }
    };

    let sealed = config
        .seal()
        .seal(&member.workspace_id, &org_id, &raw_key)
        .ok_or_else(|| AppError::internal(ErrorCode::JumpcloudSealUnavailable))?;

    let mut tx = write_tx(&state, &headers, &member).await?;
    if !config
        .still_connects_with(&mut tx, &raw_key)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }
    drop(raw_key);
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Jumpcloud)
        .await?;
    if connector_inventory::changed_at(&mut tx, &member.workspace_id, Provider::Jumpcloud)
        .await
        .map_err(errors::database_unavailable)?
        != connector_changed_at
        || saved_settings::saved_at(&mut *tx, Provider::Jumpcloud, API_KEY_FILE)
            .await
            .map_err(errors::database_unavailable)?
            != saved_before
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let previous_org_id = store::connect(
        &mut tx,
        &member,
        NewConnection {
            org_id: &org_id,
            org_name: &org_name,
            send_org_header,
            provider_id: provider_id.as_deref(),
            sealed_api_key: &sealed,
            interval_hours: payload.interval_hours,
            enabled: payload.enabled,
        },
    )
    .await
    .map_err(errors::database_input)?;
    if previous_org_id.as_deref() != Some(org_id.as_str()) {
        device_roster::remove(&mut tx, &member.workspace_id, Provider::Jumpcloud)
            .await
            .map_err(errors::database_unavailable)?;
    }
    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::Jumpcloud,
        initial_health,
    )
    .await
    .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        CONNECTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/jumpcloud/verify",
    operation_id = "verifyJumpcloudConnection",
    responses(
        (status = 200, description = "JumpCloud accepted the sealed API key and returned the organisation record", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No JumpCloud connection in this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory (connector_disconnected), sealed API key could not be opened (jumpcloud_api_key_unreadable), API key was refused (jumpcloud_api_key_refused), organizations.readonly scope is missing (jumpcloud_missing_scope), or the organisation was not found (jumpcloud_organization_not_found)", body = ApiError),
        (status = 500, description = "The connection could not be verified or saved", body = ApiError),
        (status = 502, description = "JumpCloud was unavailable", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator(&state, jumpcloud, &headers).await?;
    let stored = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let stored = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
        if connector_inventory::collection_state(
            &mut conn,
            &member.workspace_id,
            Provider::Jumpcloud,
            true,
        )
        .await
        .map_err(errors::database_unavailable)?
            == CollectionState::Disconnected
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        stored
    };

    let api_key = config
        .seal()
        .open(&member.workspace_id, &stored.org_id, &stored.sealed_api_key)
        .ok_or_else(|| errors::conflict(ErrorCode::JumpcloudApiKeyUnreadable))?;
    let org_header = stored.send_org_header.then_some(stored.org_id.as_str());
    let deadline = Instant::now() + schedule::budget();
    let probe = config
        .jumpcloud()
        .get_organization(&api_key, &stored.org_id, org_header, deadline)
        .await;
    drop(api_key);

    let mut tx = write_tx(&state, &headers, &member).await?;
    if connector_inventory::disconnected_held(&mut tx, &member.workspace_id, Provider::Jumpcloud)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let still = store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(errors::database_unavailable)?;
    match probe {
        Ok(org) => {
            if still {
                store::refresh_org_name(&mut tx, &member.workspace_id, &org.id, &org.display_name)
                    .await
                    .map_err(errors::database_unavailable)?;
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Jumpcloud,
                    HealthChange {
                        state: HealthState::Verified,
                        reason: None,
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            Ok(Json(response))
        }
        Err(SourceError::Authentication) => {
            if still {
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Jumpcloud,
                    HealthChange {
                        state: HealthState::Revoked,
                        reason: None,
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(errors::conflict(ErrorCode::JumpcloudApiKeyRefused))
        }
        Err(SourceError::ScopeDenied) => {
            if still {
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Jumpcloud,
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::MissingPermission),
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(errors::conflict(ErrorCode::JumpcloudMissingScope))
        }
        Err(SourceError::NotFound) => {
            if still {
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Jumpcloud,
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::SourceUnavailable),
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(errors::conflict(ErrorCode::JumpcloudOrganizationNotFound))
        }
        Err(_) => Err(AppError::bad_gateway(ErrorCode::JumpcloudUnavailable)),
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/jumpcloud/runs",
    operation_id = "runJumpcloudTests",
    responses(
        (status = 200, description = "All five JumpCloud tests ran and recorded checks and an offline-replayable receipt", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No JumpCloud connection in this workspace, or it changed during the run", body = ApiError),
        (status = 409, description = "A run is already in progress (jumpcloud_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator(&state, jumpcloud, &headers).await?;
    schedule::run_tests(
        &state.pool,
        &config,
        schedule::Trigger::Manual {
            state: &state,
            headers: &headers,
            member: &member,
        },
    )
    .await
    .map_err(|error| match error {
        RunError::NotConnected => errors::not_found(),
        RunError::Disconnected => errors::conflict(ErrorCode::ConnectorDisconnected),
        RunError::AlreadyRunning => errors::conflict(ErrorCode::JumpcloudRunInProgress),
        RunError::Refused(status, code) => AppError::new(status, code),
        RunError::Database => AppError::internal(ErrorCode::JumpcloudRunUnavailable),
        RunError::ServerBusy => errors::server_busy_error(),
    })?;
    let mut tx = write_tx(&state, &headers, &member).await?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/jumpcloud/schedule",
    operation_id = "scheduleJumpcloudTests",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The JumpCloud schedule was saved", body = Connection),
        (status = 400, description = "Invalid schedule interval", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No JumpCloud connection in this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jumpcloud, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let Json(payload) =
        payload.map_err(|_| errors::invalid_code(ErrorCode::InvalidJumpcloudConnection))?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Jumpcloud)
            .await?;
    }
    if !store::update_schedule(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        payload.interval_hours,
        payload.enabled,
    )
    .await
    .map_err(errors::database_input)?
    {
        return Err(errors::not_found());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

/// Finishes disconnecting JumpCloud in the caller's transaction after the caller has locked the
/// workspace's `connector_inventory` row: marks the inventory disconnected when it was connected,
/// deletes the stored connection and sealed API key, records `NotConfigured` health on change when
/// a connection was deleted, and records `jumpcloud_disconnected` once if anything changed. Both
/// `POST /api/connectors/jumpcloud/disconnect` and
/// `POST /api/connectors/inventory/jumpcloud/disconnect` run through this so the two endpoints
/// leave the stored key and inventory in the same state (matching Google Workspace).
///
/// Returns whether a stored `jumpcloud_connections` row was deleted.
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
            Provider::Jumpcloud,
            false,
            member_id,
        )
        .await?;
    }
    let deleted = store::disconnect(&mut *connection, workspace).await?;
    device_roster::remove(&mut *connection, workspace, Provider::Jumpcloud).await?;
    if deleted {
        health::record_change(
            &mut *connection,
            workspace,
            Provider::Jumpcloud,
            HealthChange {
                state: HealthState::NotConfigured,
                reason: None,
            },
        )
        .await?;
    }
    if was_inventory_connected || deleted {
        access::event(&mut *connection, workspace, member_id, DISCONNECTED, None).await?;
    }
    Ok(deleted)
}

#[utoipa::path(
    post,
    path = "/api/connectors/jumpcloud/disconnect",
    operation_id = "disconnectJumpcloud",
    responses(
        (status = 200, description = "JumpCloud disconnected in the connector inventory, sealed API key and the settings saved in the app deleted and collection stopped; earlier runs and receipts remain readable", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No JumpCloud connection in this workspace", body = ApiError),
        (status = 500, description = "The connection could not be disconnected", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jumpcloud, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    // Whoever connects locks the saved settings before the inventory.
    saved_settings::lock_own(&mut *tx, &member.workspace_id, Provider::Jumpcloud)
        .await
        .map_err(errors::database_unavailable)?;
    let resources = [INVENTORY_RESOURCE.to_owned()];
    let row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Jumpcloud,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let deleted = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        row.disconnected_at.is_none(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    if !deleted {
        return Err(errors::not_found());
    }
    let forgotten = saved_settings::forget(
        &mut tx,
        Provider::Jumpcloud,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let config = (!forgotten.unconfigured).then_some(config);
    let response = view(&mut tx, config.as_ref(), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    forgotten.reload();
    Ok(Json(response))
}
