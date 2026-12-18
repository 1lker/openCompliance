//! Operator routes for the Heroku read-only connector: read state, connect, verify, run now,
//! schedule, and disconnect.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub use super::store::{Failure, Plan, Run, Schedule, TestResult, Trigger};
use super::{
    Config, EVENT_CONNECTED, EVENT_SCHEDULE_CONFIGURED, StoreRunError,
    client::{AccessToken, SourceError},
    rules::{Parameters, SCOPE_PURPOSES},
    store::{self, NewConnection},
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
    errors, hr_roster,
    people::PersonRef,
};

type HerokuExtension = Option<Extension<Arc<Config>>>;

/// Returns the Heroku connector configuration for `workspace`, hiding it from other workspaces.
pub fn configured_for(ext: &HerokuExtension, workspace: &str) -> Option<Arc<Config>> {
    ext.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

async fn verify_token(
    config: &Config,
    token: &AccessToken,
    run_deadline: tokio::time::Instant,
) -> Result<super::client::Account, AppError> {
    // Verify both `identity` (`GET /account`) and `read` (`GET /apps` with `Range: id ..; max=1;`)
    // scopes before sealing and persisting the token.
    let map_verify_err = |err| match err {
        SourceError::Authentication => errors::conflict(ErrorCode::HerokuTokenRefused),
        SourceError::PermissionDenied => errors::conflict(ErrorCode::HerokuScopeMissing),
        _ => AppError::bad_gateway(ErrorCode::HerokuUnavailable),
    };
    let account = config
        .heroku()
        .account(token, run_deadline)
        .await
        .map_err(map_verify_err)?;
    config
        .heroku()
        .verify_read_scope(token, run_deadline)
        .await
        .map_err(map_verify_err)?;

    Ok(account)
}

/// Check a candidate without changing the connection or recording a health observation.
pub async fn replacement(config: &Config, target: &str, value: &str) -> Option<Vec<u8>> {
    let token = AccessToken::parse(value)?;
    let account = verify_token(config, &token, super::deadline()).await.ok()?;
    if account.id != target {
        return None;
    }
    config.seal().seal(config.workspace(), target, &token)
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuScope)]
pub struct Scope {
    pub scope: &'static str,
    pub purpose: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuConnectionDetails)]
pub struct ConnectionDetails {
    pub target_id: String,
    pub target_name: String,
    pub plan: Plan,
    pub parameters: Parameters,
    pub connected_at: DateTime<Utc>,
    pub connected_by: PersonRef,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuConnection)]
pub struct Connection {
    pub access: Member,
    pub configured: bool,
    pub has_token_file: bool,
    pub disconnected: bool,
    pub health: HealthState,
    pub scopes: Vec<Scope>,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

/// Request body for `POST /api/connectors/heroku/connect`. Credentials are loaded exclusively from
/// the server-side `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE` and never accepted in HTTP payloads.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HerokuConnectRequest)]
pub struct ConnectRequest {
    /// Optional Heroku plan tier override; inferred automatically when omitted.
    #[serde(default)]
    pub plan: Option<Plan>,
    /// Optional operator rule parameters stored in `heroku_connections.config_json`.
    #[serde(default)]
    pub parameters: Option<Parameters>,
}

/// Request body for `POST /api/connectors/heroku/schedule`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HerokuScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
    #[serde(default)]
    pub parameters: Option<Parameters>,
}

fn scope_list() -> Vec<Scope> {
    SCOPE_PURPOSES
        .iter()
        .map(|(scope, purpose)| Scope { scope, purpose })
        .collect()
}

async fn read_view(
    connection: &mut sqlx::PgConnection,
    config: Option<&Config>,
    member: &Member,
) -> Result<Connection, sqlx::Error> {
    let Some(_config) = config else {
        return Ok(Connection {
            access: member.clone(),
            configured: false,
            has_token_file: false,
            disconnected: false,
            health: HealthState::NotConfigured,
            scopes: scope_list(),
            connection: None,
            schedule: None,
            next_run_at: None,
            running: false,
            latest_run: None,
        });
    };
    let workspace = &member.workspace_id;
    let stored = store::read_connection(connection, workspace, false).await?;
    let schedule_state = store::read_schedule(connection, workspace).await?;
    let latest_run = store::latest_run(connection, workspace).await?;
    let health = health::current(connection, workspace, Provider::Heroku).await?;
    let disconnected =
        connector_inventory::collection_state(connection, workspace, Provider::Heroku, true)
            .await?
            == CollectionState::Disconnected;
    Ok(Connection {
        access: member.clone(),
        configured: true,
        has_token_file: true,
        disconnected,
        health,
        scopes: scope_list(),
        connection: stored.map(|row| ConnectionDetails {
            target_id: row.target_id,
            target_name: row.target_name,
            plan: Plan::parse(&row.plan),
            parameters: row.config_json.0,
            connected_at: row.connected_at,
            connected_by: row.connected_by.0,
        }),
        schedule: schedule_state.schedule,
        next_run_at: schedule_state.next_due_at.filter(|_| !disconnected),
        running: schedule_state.running,
        latest_run,
    })
}

/// Checks private mode, same-origin header, and signed-in operator BEFORE upstream HTTP calls
/// with no open database transaction.
async fn operator_before_http(
    state: &AppState,
    heroku: &HerokuExtension,
    headers: &HeaderMap,
) -> Result<(access::Member, Arc<Config>), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let config = configured_for(heroku, &member.workspace_id).ok_or_else(errors::not_found)?;
    Ok((member, config))
}

async fn write_tx(
    state: &AppState,
    headers: &HeaderMap,
    member: &access::Member,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    Ok(tx)
}

#[utoipa::path(
    get,
    path = "/api/connectors/heroku",
    operation_id = "readHerokuConnection",
    responses(
        (status = 200, description = "Heroku connection state, scopes, schedule, health, and latest run", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in public demo", body = ApiError),
        (status = 500, description = "Heroku connection state could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    heroku: HerokuExtension,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&heroku, &member.workspace_id);
    let response = read_view(&mut tx, config.as_deref(), &member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/heroku/connect",
    operation_id = "connectHeroku",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "Heroku token verified via GET /account, sealed, and saved", body = Connection),
        (status = 400, description = "Invalid request or out-of-range parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "Heroku connector not configured for this workspace", body = ApiError),
        (status = 409, description = "Heroku refused the token or required scope, or the token file is unreadable", body = ApiError),
        (status = 500, description = "Heroku connection could not be sealed or saved", body = ApiError),
        (status = 502, description = "Heroku API unavailable", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    heroku: HerokuExtension,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_before_http(&state, &heroku, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let parameters = payload.parameters.unwrap_or_default().normalized();
    parameters
        .validate(Utc::now())
        .map_err(errors::invalid_code)?;

    let raw = connector_inventory::secret_reference::read_path(config.token_file_path())
        .await
        .map_err(|_| errors::conflict(ErrorCode::HerokuTokenUnreadable))?;
    let token = AccessToken::parse_and_wipe(raw)
        .ok_or_else(|| errors::conflict(ErrorCode::HerokuTokenUnreadable))?;

    let run_deadline = super::deadline();
    let account = verify_token(&config, &token, run_deadline).await?;

    let plan = match payload.plan {
        Some(plan) => plan,
        None => super::infer_plan(config.heroku(), &token, run_deadline).await,
    };
    let target_name = account
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(&account.email);
    let sealed = config
        .seal()
        .seal(&member.workspace_id, &account.id, &token)
        .ok_or_else(|| AppError::internal(ErrorCode::HerokuSealUnavailable))?;

    let mut tx = write_tx(&state, &headers, &member).await?;
    // Enforce canonical lock order: `connector_inventory` before `heroku_connections`.
    let inventory = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Heroku,
        std::slice::from_ref(&account.id),
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    connector_inventory::store::set_resources(
        &mut tx,
        &member.workspace_id,
        Provider::Heroku,
        std::slice::from_ref(&account.id),
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if inventory.disconnected_at.is_some() {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Heroku,
            true,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    store::save_connection(
        &mut tx,
        NewConnection {
            workspace_id: &member.workspace_id,
            target_id: &account.id,
            target_name,
            plan,
            sealed_token: &sealed,
            parameters: &parameters,
            connected_by_member_id: &member.member_id,
        },
    )
    .await
    .map_err(errors::database_input)?;
    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::Heroku,
        HealthChange {
            state: HealthState::Configured,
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
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = read_view(&mut tx, Some(&config), &member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/heroku/verify",
    operation_id = "verifyHerokuConnection",
    responses(
        (status = 200, description = "Stored Heroku token verified against GET /account", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Heroku connection in this workspace", body = ApiError),
        (status = 409, description = "Connector disconnected, or Heroku refused the token or required scope", body = ApiError),
        (status = 500, description = "Heroku verification could not be recorded", body = ApiError),
        (status = 502, description = "Heroku API unavailable", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    heroku: HerokuExtension,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_before_http(&state, &heroku, &headers).await?;
    let stored = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(&mut conn, &member.workspace_id, Provider::Heroku)
            .await?;
        store::read_connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
    }
    .ok_or_else(errors::not_found)?;

    let token = config
        .seal()
        .open(
            &member.workspace_id,
            &stored.target_id,
            &stored.sealed_token,
        )
        .ok_or_else(|| errors::conflict(ErrorCode::HerokuTokenUnreadable))?;

    let run_deadline = super::deadline();
    // Verify both `identity` (`GET /account`) and `read` (`GET /apps` with `Range: id ..; max=1;`)
    // scopes so `identity`-only tokens record `Degraded(MissingPermission)` (`heroku_scope_missing`).
    let verified = match config.heroku().account(&token, run_deadline).await {
        Ok(account) => config
            .heroku()
            .verify_read_scope(&token, run_deadline)
            .await
            .map(|()| account),
        Err(err) => Err(err),
    };
    match verified {
        Ok(account) => {
            let plan = super::infer_plan(config.heroku(), &token, run_deadline).await;
            let name = account
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or(&account.email);
            let mut tx = write_tx(&state, &headers, &member).await?;
            if connector_inventory::disconnected_held(
                &mut tx,
                &member.workspace_id,
                Provider::Heroku,
            )
            .await
            .map_err(errors::database_unavailable)?
            {
                return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
            }
            if store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
                .await
                .map_err(errors::database_unavailable)?
            {
                let effective_plan = if plan == Plan::Unknown {
                    Plan::parse(&stored.plan)
                } else {
                    plan
                };
                store::refresh_identity(&mut tx, &member.workspace_id, name, effective_plan)
                    .await
                    .map_err(errors::database_unavailable)?;
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Heroku,
                    HealthChange {
                        state: HealthState::Verified,
                        reason: None,
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            let response = read_view(&mut tx, Some(&config), &member)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            Ok(Json(response))
        }
        Err(SourceError::Authentication) => {
            let mut tx = write_tx(&state, &headers, &member).await?;
            if connector_inventory::disconnected_held(
                &mut tx,
                &member.workspace_id,
                Provider::Heroku,
            )
            .await
            .map_err(errors::database_unavailable)?
            {
                return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
            }
            if store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
                .await
                .map_err(errors::database_unavailable)?
            {
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Heroku,
                    HealthChange {
                        state: HealthState::Revoked,
                        reason: None,
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(errors::conflict(ErrorCode::HerokuTokenRefused))
        }
        Err(SourceError::PermissionDenied) => {
            let mut tx = write_tx(&state, &headers, &member).await?;
            if connector_inventory::disconnected_held(
                &mut tx,
                &member.workspace_id,
                Provider::Heroku,
            )
            .await
            .map_err(errors::database_unavailable)?
            {
                return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
            }
            if store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
                .await
                .map_err(errors::database_unavailable)?
            {
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Heroku,
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::MissingPermission),
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(errors::conflict(ErrorCode::HerokuScopeMissing))
        }
        Err(_) => Err(AppError::bad_gateway(ErrorCode::HerokuUnavailable)),
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/heroku/runs",
    operation_id = "runHerokuTests",
    responses(
        (status = 200, description = "All 28 Heroku checks evaluated and recorded", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Heroku connection in this workspace", body = ApiError),
        (status = 409, description = "Connector disconnected, another run is already in progress, or the connection changed during the run", body = ApiError),
        (status = 500, description = "Run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    heroku: HerokuExtension,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_before_http(&state, &heroku, &headers).await?;
    let run_deadline = super::deadline();

    let (stored, hr_roster, claim) = {
        let mut lease_tx = write_tx(&state, &headers, &member).await?;
        connector_inventory::require_connected(
            &mut lease_tx,
            &member.workspace_id,
            Provider::Heroku,
        )
        .await?;
        let stored = store::read_connection(&mut lease_tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
        let hr_roster = hr_roster::latest(&mut lease_tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        let claim = store::claim_now(&mut lease_tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(|| errors::conflict(ErrorCode::HerokuRunInProgress))?;
        lease_tx
            .commit()
            .await
            .map_err(errors::database_unavailable)?;
        (stored, hr_roster, claim)
    };

    // Perform all upstream Heroku Platform API v3 reads with NO database transaction open.
    let collected = super::collect_for_stored(
        &config,
        &member.workspace_id,
        &stored,
        hr_roster,
        run_deadline,
    )
    .await;

    let recorded: Result<Connection, AppError> = async {
        let mut tx = write_tx(&state, &headers, &member).await?;
        super::persist_run(
            &mut tx,
            &member.workspace_id,
            &stored,
            &claim,
            Trigger::Manual,
            Some(&member.member_id),
            &collected,
        )
        .await
        .map_err(|err| match err {
            StoreRunError::Disconnected => errors::conflict(ErrorCode::ConnectorDisconnected),
            StoreRunError::Superseded => errors::conflict(ErrorCode::HerokuRunSuperseded),
            StoreRunError::ConnectionChanged => {
                errors::conflict(ErrorCode::HerokuConnectionChanged)
            }
            StoreRunError::NotConnected => errors::not_found(),
            StoreRunError::Database => {
                tracing::error!(
                    code = ErrorCode::HerokuRunUnavailable.as_str(),
                    "Database operation failed"
                );
                AppError::internal(ErrorCode::HerokuRunUnavailable)
            }
        })?;
        let response = read_view(&mut tx, Some(&config), &member)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        Ok(response)
    }
    .await;

    if recorded.is_err()
        && let Ok(mut conn) = state.pool.acquire().await
    {
        let _ = store::release(&mut conn, &claim).await;
    }

    recorded.map(Json)
}

#[utoipa::path(
    post,
    path = "/api/connectors/heroku/schedule",
    operation_id = "scheduleHerokuTests",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "Heroku schedule saved", body = Connection),
        (status = 400, description = "Invalid schedule interval, parameter, or request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Heroku connection in this workspace", body = ApiError),
        (status = 409, description = "Connector disconnected in inventory", body = ApiError),
        (status = 500, description = "Heroku schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    heroku: HerokuExtension,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&heroku, &member.workspace_id).ok_or_else(errors::not_found)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    let validated_params = match &payload.parameters {
        Some(params) => {
            let normalized = params.normalized();
            normalized
                .validate(Utc::now())
                .map_err(errors::invalid_code)?;
            Some(normalized)
        }
        None => None,
    };
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Heroku)
            .await?;
    }
    if store::read_connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
        .is_none()
    {
        return Err(errors::not_found());
    }
    if let Some(params) = &validated_params {
        store::update_parameters(&mut tx, &member.workspace_id, params)
            .await
            .map_err(errors::database_input)?;
    }
    store::save_schedule(
        &mut tx,
        &member.workspace_id,
        payload.interval_hours,
        payload.enabled,
        &member.member_id,
    )
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = read_view(&mut tx, Some(&config), &member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/heroku/disconnect",
    operation_id = "disconnectHeroku",
    responses(
        (status = 200, description = "Heroku connection deleted and inventory marked disconnected", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Heroku connection in this workspace", body = ApiError),
        (status = 500, description = "Heroku connection could not be disconnected", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    heroku: HerokuExtension,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&heroku, &member.workspace_id).ok_or_else(errors::not_found)?;
    // Lock `connector_inventory` before `heroku_connections` whenever an inventory row exists so
    // all Heroku write transactions follow one canonical lock order.
    if let Some(existing) =
        connector_inventory::store::read(&mut tx, &member.workspace_id, Provider::Heroku)
            .await
            .map_err(errors::database_unavailable)?
    {
        connector_inventory::store::lock(
            &mut tx,
            &member.workspace_id,
            Provider::Heroku,
            &existing.resources,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    store::read_connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    super::disconnect_from_inventory(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    let response = read_view(&mut tx, Some(&config), &member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
