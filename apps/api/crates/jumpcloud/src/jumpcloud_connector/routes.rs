//! Operator-only routes of the JumpCloud connection: read its state, connect from the server's
//! API key file, verify the connection, run all four tests now, configure the schedule, and
//! disconnect.
//!
//! Every route that calls JumpCloud calls `access::current_member` before the network call with no
//! transaction open, then opens its write transaction and calls `access::require_same_member` as
//! its first statement. No handler compares roles or looks up sessions directly, and no API key
//! ever passes through an HTTP request body, response, log, check or receipt.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    CONNECTED, Config, DISCONNECTED, Failure, Region, SCHEDULE_CONFIGURED, Trigger,
    client::{ApiKey, valid_jumpcloud_id},
    rules::{
        self, DIRECTORY_INSIGHTS_SCOPE, ORGANIZATIONS_SCOPE, PROVIDERS_SCOPE, Receipt, SourceError,
        USERS_SCOPE,
    },
    schedule::{self, RunError},
    store::{self, NewConnection, TestResult},
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
    people::PersonRef,
};

/// Resource identifier used in `connector_inventory` for JumpCloud, matching
/// `connector_inventory_routes`.
const INVENTORY_RESOURCE: &str = "jumpcloud";

/// What each read-only JumpCloud scope lets the connector read, as documented in
/// `docs/connector-setup.md`.
pub const SCOPE_PURPOSES: [(&str, &str); 4] = [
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
        "Lists system users with activated, suspended, mfa, totp_enabled and mfaEnrollment states.",
    ),
    (
        DIRECTORY_INSIGHTS_SCOPE,
        "Probes Directory Insights events over the 90-day retention window (administrator roles only; Command Runner roles receive HTTP 403).",
    ),
];

type JumpcloudExt = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(jumpcloud: &JumpcloudExt, workspace: &str) -> Option<Arc<Config>> {
    jumpcloud
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_jumpcloud_connection")
}

/// Request body for `POST /api/connectors/jumpcloud/connect`. Contains no secret: the API key is
/// read from the server-side `OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE` and sealed at rest.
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
    /// was refused (HTTP 401), or when Directory Insights returned HTTP 402.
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
    config: Option<&Config>,
    workspace: &str,
) -> Result<Connection, ApiFailure> {
    let config = config.filter(|config| config.workspace() == workspace);
    let Some(config) = config else {
        return Ok(Connection {
            configured: false,
            region: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            scopes: unread_scopes(),
            connection: None,
            latest_run: None,
        });
    };
    let stored = store::connection(tx, workspace, false)
        .await
        .map_err(access::unavailable)?;
    let latest = store::latest_run(tx, workspace)
        .await
        .map_err(access::unavailable)?;
    let health = health::current(tx, workspace, Provider::Jumpcloud)
        .await
        .map_err(access::unavailable)?;
    let inventory_disconnected =
        connector_inventory::collection_state(tx, workspace, Provider::Jumpcloud, true)
            .await
            .map_err(access::unavailable)?
            == CollectionState::Disconnected;

    let mut scopes = unread_scopes();
    let latest_run = latest.map(|run| {
        let trigger = run.trigger_enum();
        let failure = run.failure_enum();
        if failure.is_none() {
            let grants = rules::scope_grants(&run.receipt.0.inputs);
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

    Ok(Connection {
        configured: true,
        region: Some(config.region()),
        health,
        disconnected: inventory_disconnected,
        scopes,
        connection,
        latest_run,
    })
}

async fn operator(
    state: &AppState,
    jumpcloud: JumpcloudExt,
    headers: &HeaderMap,
) -> Result<(Member, Arc<Config>), ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let config = configured_for(&jumpcloud, &member.workspace_id).ok_or_else(hidden)?;
    Ok((member, config))
}

async fn write_tx(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<Transaction<'static, Postgres>, ApiFailure> {
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    Ok(tx)
}

fn normalized_optional_id(raw: Option<String>) -> Result<Option<String>, ApiFailure> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if !valid_jumpcloud_id(trimmed) {
                return Err(invalid());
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
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jumpcloud, &member.workspace_id);
    let response = view(&mut tx, config.as_deref(), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
        (status = 409, description = "The connector is disconnected in the inventory (connector_disconnected), API key file is unreadable (jumpcloud_api_key_unreadable), API key was refused (jumpcloud_api_key_refused), organizations.readonly scope is missing without orgId (jumpcloud_missing_scope), organisation was not found (jumpcloud_organization_not_found), or orgId is required for a multi-organisation administrator (jumpcloud_org_id_required)", body = ApiError),
        (status = 500, description = "The API key could not be sealed or the connection could not be saved", body = ApiError),
        (status = 502, description = "JumpCloud was unavailable", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    jumpcloud: JumpcloudExt,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<Connection>, ApiFailure> {
    let (member, config) = operator(&state, jumpcloud, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    let requested_org_id = normalized_optional_id(payload.org_id)?;
    let provider_id = normalized_optional_id(payload.provider_id)?;
    if let Some(hours) = payload.interval_hours
        && !INTERVAL_HOURS.contains(&hours)
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_schedule_interval",
        ));
    }
    if payload.enabled && payload.interval_hours.is_none() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_schedule_interval",
        ));
    }

    let connector_changed_at = {
        let mut conn = state.pool.acquire().await.map_err(access::unavailable)?;
        if connector_inventory::collection_state(
            &mut conn,
            &member.workspace_id,
            Provider::Jumpcloud,
            true,
        )
        .await
        .map_err(access::unavailable)?
            == CollectionState::Disconnected
        {
            return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
        }
        connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::Jumpcloud)
            .await
            .map_err(access::unavailable)?
    };

    let raw_key = tokio::fs::read_to_string(config.api_key_path())
        .await
        .ok()
        .and_then(|value| ApiKey::parse(&value))
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "jumpcloud_api_key_unreadable"))?;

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
                    return Err(api_error(StatusCode::CONFLICT, "jumpcloud_api_key_refused"));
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
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "jumpcloud_organization_not_found",
                    ));
                }
                Err(_) => {
                    return Err(api_error(StatusCode::BAD_GATEWAY, "jumpcloud_unavailable"));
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
                        api_error(StatusCode::CONFLICT, "jumpcloud_api_key_refused")
                    }
                    SourceError::ScopeDenied => {
                        api_error(StatusCode::CONFLICT, "jumpcloud_missing_scope")
                    }
                    _ => api_error(StatusCode::BAD_GATEWAY, "jumpcloud_unavailable"),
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
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "jumpcloud_organization_not_found",
                    ));
                }
                _ => {
                    // Multi-tenant (MSP) administrator must specify x-org-id (`orgId`).
                    return Err(api_error(StatusCode::CONFLICT, "jumpcloud_org_id_required"));
                }
            }
        }
    };

    let sealed = config
        .seal()
        .seal(&member.workspace_id, &org_id, &raw_key)
        .ok_or_else(|| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "jumpcloud_seal_unavailable",
            )
        })?;
    drop(raw_key);

    let mut tx = write_tx(&state, &headers, &member).await?;
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Jumpcloud)
        .await?;
    if connector_inventory::changed_at(&mut tx, &member.workspace_id, Provider::Jumpcloud)
        .await
        .map_err(access::unavailable)?
        != connector_changed_at
    {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    store::connect(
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
    .map_err(access::unavailable)?;
    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::Jumpcloud,
        initial_health,
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        CONNECTED,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
) -> Result<Json<Connection>, ApiFailure> {
    let (member, config) = operator(&state, jumpcloud, &headers).await?;
    let stored = {
        let mut conn = state.pool.acquire().await.map_err(access::unavailable)?;
        let stored = store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(hidden)?;
        if connector_inventory::collection_state(
            &mut conn,
            &member.workspace_id,
            Provider::Jumpcloud,
            true,
        )
        .await
        .map_err(access::unavailable)?
            == CollectionState::Disconnected
        {
            return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
        }
        stored
    };

    let api_key = config
        .seal()
        .open(&member.workspace_id, &stored.org_id, &stored.sealed_api_key)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "jumpcloud_api_key_unreadable"))?;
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
        .map_err(access::unavailable)?
    {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    let still = store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(access::unavailable)?;
    match probe {
        Ok(org) => {
            if still {
                store::refresh_org_name(&mut tx, &member.workspace_id, &org.id, &org.display_name)
                    .await
                    .map_err(access::unavailable)?;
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
                .map_err(access::unavailable)?;
            }
            let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
            tx.commit().await.map_err(access::unavailable)?;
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
                .map_err(access::unavailable)?;
            }
            tx.commit().await.map_err(access::unavailable)?;
            Err(api_error(StatusCode::CONFLICT, "jumpcloud_api_key_refused"))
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
                .map_err(access::unavailable)?;
            }
            tx.commit().await.map_err(access::unavailable)?;
            Err(api_error(StatusCode::CONFLICT, "jumpcloud_missing_scope"))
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
                .map_err(access::unavailable)?;
            }
            tx.commit().await.map_err(access::unavailable)?;
            Err(api_error(
                StatusCode::CONFLICT,
                "jumpcloud_organization_not_found",
            ))
        }
        Err(_) => Err(api_error(StatusCode::BAD_GATEWAY, "jumpcloud_unavailable")),
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/jumpcloud/runs",
    operation_id = "runJumpcloudTests",
    responses(
        (status = 200, description = "All four JumpCloud tests ran and recorded checks and an offline-replayable receipt", body = Connection),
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
) -> Result<Json<Connection>, ApiFailure> {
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
        RunError::NotConnected => hidden(),
        RunError::Disconnected => api_error(StatusCode::CONFLICT, "connector_disconnected"),
        RunError::AlreadyRunning => api_error(StatusCode::CONFLICT, "jumpcloud_run_in_progress"),
        RunError::Refused(status, code) => api_error(status, code),
        RunError::Database => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "jumpcloud_run_unavailable",
        ),
    })?;
    let mut tx = write_tx(&state, &headers, &member).await?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jumpcloud, &member.workspace_id).ok_or_else(hidden)?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_schedule_interval",
        ));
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
    .map_err(access::unavailable)?
    {
        return Err(hidden());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
        (status = 200, description = "JumpCloud disconnected in the connector inventory, sealed API key deleted and collection stopped; earlier runs and receipts remain readable", body = Connection),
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
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jumpcloud, &member.workspace_id).ok_or_else(hidden)?;
    let resources = [INVENTORY_RESOURCE.to_owned()];
    let row = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Jumpcloud,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;
    let deleted = finish_disconnect(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        row.disconnected_at.is_none(),
    )
    .await
    .map_err(access::unavailable)?;
    if !deleted {
        return Err(hidden());
    }
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}
