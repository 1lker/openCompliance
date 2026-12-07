//! Operator HTTP routes for the DigitalOcean connector: read status, connect using the
//! server-side custom-scoped read-only PAT file, verify credentials, run all 32 tests now,
//! configure the schedule, and disconnect.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

pub use super::store::{Run, RunCheck};
use super::{
    CONNECTED_EVENT, Config, RunError, RunWrite, SCHEDULE_CONFIGURED_EVENT, Trigger, client,
    collect_for_stored, deadline, disconnect_from_inventory,
    rules::{Parameters, Plan, SCOPE_PURPOSES, SourceError},
    store::{self, NewConnection},
    store_collected_run,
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
    connector_inventory::{self, CollectionState},
    people::PersonRef,
};

type Digitalocean = Option<Extension<Arc<Config>>>;

/// Returns the DigitalOcean [`Config`] for `workspace`, hiding any other workspace's config.
pub fn configured_for(ext: &Digitalocean, workspace: &str) -> Option<Arc<Config>> {
    ext.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

/// Request body to connect or update the DigitalOcean connector parameters.
/// Credentials are NEVER accepted in the request body; the server reads the PAT strictly from
/// `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanConnectRequest)]
pub struct ConnectRequest {
    /// Optional plan tier hint (`standard`, `cspm_basic`, `unknown`). Defaults to `standard`.
    #[serde(default)]
    pub plan: Option<Plan>,
    /// Optional operator parameters for the 32 automated DigitalOcean checks.
    #[serde(default)]
    pub parameters: Option<Parameters>,
}

/// Conflict error payload returned by `verify` and `run_now`, naming both targets when a sealed
/// credential resolves to a different DigitalOcean account/team than stored.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DigitaloceanConflictError)]
pub struct ConflictError {
    pub error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub enum RouteFailure {
    Api(ApiFailure),
    TargetChanged {
        stored_target_id: String,
        observed_target_id: String,
    },
}

impl From<ApiFailure> for RouteFailure {
    fn from(err: ApiFailure) -> Self {
        Self::Api(err)
    }
}

impl IntoResponse for RouteFailure {
    fn into_response(self) -> Response {
        match self {
            Self::Api(err) => err.into_response(),
            Self::TargetChanged {
                stored_target_id,
                observed_target_id,
            } => {
                let detail = format!(
                    "DigitalOcean token now resolves to target '{observed_target_id}', expected stored target '{stored_target_id}'; reconnect to switch targets."
                );
                (
                    StatusCode::CONFLICT,
                    Json(ConflictError {
                        error: "digitalocean_target_changed",
                        stored_target_id: Some(stored_target_id),
                        observed_target_id: Some(observed_target_id),
                        detail: Some(detail),
                    }),
                )
                    .into_response()
            }
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DigitaloceanSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DigitaloceanScope)]
pub struct Scope {
    pub scope: &'static str,
    pub purpose: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DigitaloceanConnectionDetails)]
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
#[schema(as = DigitaloceanConnection)]
pub struct Connection {
    pub access: Member,
    pub configured: bool,
    pub has_token_file: bool,
    #[schema(required = true)]
    pub secret_reference: Option<String>,
    pub health: HealthState,
    pub disconnected: bool,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    pub scopes: Vec<Scope>,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

fn scope_list() -> Vec<Scope> {
    SCOPE_PURPOSES
        .iter()
        .map(|&(scope, purpose)| Scope { scope, purpose })
        .collect()
}

async fn read_connection(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&Config>,
    member: &Member,
) -> Result<Connection, sqlx::Error> {
    let workspace = &member.workspace_id;
    let Some(config) = config else {
        return Ok(Connection {
            access: member.clone(),
            configured: false,
            has_token_file: false,
            secret_reference: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            connection: None,
            schedule: None,
            next_run_at: None,
            running: false,
            scopes: scope_list(),
            latest_run: None,
        });
    };

    let stored = store::connection(tx, workspace, false).await?;
    let sched = store::read_schedule(tx, workspace).await?;
    let latest_run = store::latest_run(tx, workspace).await?;
    let health = health::current(tx, workspace, Provider::Digitalocean).await?;
    let disconnected =
        connector_inventory::collection_state(tx, workspace, Provider::Digitalocean, true).await?
            == CollectionState::Disconnected;

    let running = sched.as_ref().is_some_and(|s| s.running);
    let next_run_at = sched
        .as_ref()
        .and_then(|s| s.next_due_at.filter(|_| s.enabled && !disconnected));
    let schedule = sched.and_then(|s| {
        s.interval_hours.map(|interval_hours| Schedule {
            enabled: s.enabled,
            interval_hours,
        })
    });

    Ok(Connection {
        access: member.clone(),
        configured: true,
        has_token_file: true,
        secret_reference: Some(config.secret_reference().reference().to_owned()),
        health,
        disconnected,
        connection: stored.map(|s| ConnectionDetails {
            target_id: s.target_id,
            target_name: s.target_name,
            plan: Plan::parse(&s.plan).unwrap_or(Plan::Unknown),
            parameters: s.config_json.0,
            connected_at: s.connected_at,
            connected_by: s.connected_by.0,
        }),
        schedule,
        next_run_at,
        running,
        scopes: scope_list(),
        latest_run,
    })
}

/// Admits the caller for a handler that makes upstream DigitalOcean HTTP calls before opening its
/// write transaction. Holds NO database transaction open.
async fn admit_before_network(
    state: &AppState,
    ext: &Digitalocean,
    headers: &HeaderMap,
) -> Result<(Member, Arc<Config>), ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let config = configured_for(ext, &member.workspace_id).ok_or_else(not_found)?;
    Ok((member, config))
}

fn map_verify_error(error: SourceError) -> ApiFailure {
    match error {
        SourceError::Authentication => {
            api_error(StatusCode::CONFLICT, "digitalocean_token_refused")
        }
        SourceError::PermissionDenied => {
            api_error(StatusCode::CONFLICT, "digitalocean_missing_account_scope")
        }
        SourceError::PlanNotIncluded | SourceError::NotSupported => {
            api_error(StatusCode::CONFLICT, "digitalocean_plan_restricted")
        }
        _ => api_error(StatusCode::BAD_GATEWAY, "digitalocean_unavailable"),
    }
}

#[utoipa::path(
    get,
    path = "/api/connectors/digitalocean",
    operation_id = "readDigitaloceanConnection",
    responses(
        (status = 200, description = "DigitalOcean connection state, scopes, schedule, and latest run", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in public demo", body = ApiError),
        (status = 500, description = "Connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    ext: Digitalocean,
    headers: HeaderMap,
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&ext, &member.workspace_id);
    let response = read_connection(&mut tx, config.as_deref(), &member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/digitalocean/connect",
    operation_id = "connectDigitalocean",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "DigitalOcean PAT read from OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE, verified via GET /v2/account, sealed, and connected", body = Connection),
        (status = 400, description = "Invalid request or out-of-range check parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "DigitalOcean connector not configured for this workspace", body = ApiError),
        (status = 409, description = "Token file unreadable, DigitalOcean refused the token, or lacks account:read", body = ApiError),
        (status = 500, description = "Connection could not be saved or sealed", body = ApiError),
        (status = 502, description = "DigitalOcean API unavailable", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    ext: Digitalocean,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<Connection>, ApiFailure> {
    let (member, config) = admit_before_network(&state, &ext, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;

    let parameters = payload.parameters.unwrap_or_default().normalized();
    if let Err(code) = parameters.validate(Utc::now()) {
        return Err(api_error(StatusCode::BAD_REQUEST, code));
    }
    let plan = payload.plan.unwrap_or(Plan::Standard);

    let token = config
        .read_token_file()
        .await
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "digitalocean_token_unreadable"))?;

    // Upstream HTTP verification with NO database transaction open.
    let identity = config
        .client()
        .verify_account(&token, client::request_deadline())
        .await
        .map_err(map_verify_error)?;

    let sealed = config
        .seal()
        .seal(&member.workspace_id, &identity.target_id, &token)
        .ok_or_else(|| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "digitalocean_seal_unavailable",
            )
        })?;

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let resources = vec![identity.target_id.clone()];
    let _ = connector_inventory::store::lock(
        &mut tx,
        &member.workspace_id,
        Provider::Digitalocean,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;
    connector_inventory::store::set_resources(
        &mut tx,
        &member.workspace_id,
        Provider::Digitalocean,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;
    connector_inventory::store::set_connected(
        &mut tx,
        &member.workspace_id,
        Provider::Digitalocean,
        true,
        &member.member_id,
    )
    .await
    .map_err(access::unavailable)?;

    store::connect(
        &mut tx,
        &member,
        NewConnection {
            target_id: &identity.target_id,
            target_name: &identity.target_name,
            plan,
            sealed_token: &sealed,
            parameters: &parameters,
        },
    )
    .await
    .map_err(access::unavailable)?;

    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::Digitalocean,
        HealthChange {
            state: HealthState::Configured,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        CONNECTED_EVENT,
        None,
    )
    .await
    .map_err(access::unavailable)?;

    let response = read_connection(&mut tx, Some(&config), &member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/digitalocean/verify",
    operation_id = "verifyDigitaloceanConnection",
    responses(
        (status = 200, description = "DigitalOcean PAT verified via GET /v2/account", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No DigitalOcean connection in this workspace", body = ApiError),
        (status = 409, description = "Connector disconnected, DigitalOcean refused the sealed token, lacks account:read, or token target changed", body = ConflictError),
        (status = 500, description = "Verification state could not be saved", body = ApiError),
        (status = 502, description = "DigitalOcean API unavailable", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    ext: Digitalocean,
    headers: HeaderMap,
) -> Result<Json<Connection>, RouteFailure> {
    let (member, config) = admit_before_network(&state, &ext, &headers).await?;
    let stored = {
        let mut conn = state.pool.acquire().await.map_err(access::unavailable)?;
        connector_inventory::require_connected(
            &mut conn,
            &member.workspace_id,
            Provider::Digitalocean,
        )
        .await?;
        store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(not_found)?
    };
    let token = config
        .seal()
        .open(
            &member.workspace_id,
            &stored.target_id,
            &stored.sealed_token,
        )
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "digitalocean_token_refused"))?;

    // Upstream HTTP verification with NO database transaction open.
    let identity = match config
        .client()
        .verify_account(&token, client::request_deadline())
        .await
    {
        Ok(identity) => identity,
        Err(error) => {
            let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
            access::require_same_member(&mut tx, &state, &headers, &member).await?;
            if connector_inventory::disconnected_held(
                &mut tx,
                &member.workspace_id,
                Provider::Digitalocean,
            )
            .await
            .map_err(access::unavailable)?
            {
                return Err(api_error(StatusCode::CONFLICT, "connector_disconnected").into());
            }
            if store::connection_fence_matches(&mut tx, &member.workspace_id, stored.claim_fence)
                .await
                .map_err(access::unavailable)?
            {
                let change = match error {
                    SourceError::Authentication => HealthChange {
                        state: HealthState::Revoked,
                        reason: None,
                    },
                    other => HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(other.coverage_reason()),
                    },
                };
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::Digitalocean,
                    change,
                )
                .await
                .map_err(access::unavailable)?;
            }
            tx.commit().await.map_err(access::unavailable)?;
            return Err(map_verify_error(error).into());
        }
    };

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    if connector_inventory::disconnected_held(&mut tx, &member.workspace_id, Provider::Digitalocean)
        .await
        .map_err(access::unavailable)?
    {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected").into());
    }

    if identity.target_id != stored.target_id {
        if store::connection_fence_matches(&mut tx, &member.workspace_id, stored.claim_fence)
            .await
            .map_err(access::unavailable)?
        {
            health::record_change(
                &mut tx,
                &member.workspace_id,
                Provider::Digitalocean,
                HealthChange {
                    state: HealthState::Revoked,
                    reason: None,
                },
            )
            .await
            .map_err(access::unavailable)?;
        }
        tx.commit().await.map_err(access::unavailable)?;
        return Err(RouteFailure::TargetChanged {
            stored_target_id: stored.target_id,
            observed_target_id: identity.target_id,
        });
    }

    if store::connection_fence_matches(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(access::unavailable)?
    {
        store::refresh_target_name(
            &mut tx,
            &member.workspace_id,
            &stored.target_id,
            &identity.target_name,
            None,
        )
        .await
        .map_err(access::unavailable)?;
        health::record_change(
            &mut tx,
            &member.workspace_id,
            Provider::Digitalocean,
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
        )
        .await
        .map_err(access::unavailable)?;
    }

    let response = read_connection(&mut tx, Some(&config), &member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/digitalocean/runs",
    operation_id = "runDigitaloceanTests",
    responses(
        (status = 200, description = "All 32 DigitalOcean tests collected and recorded", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No DigitalOcean connection in this workspace", body = ApiError),
        (status = 409, description = "Connector disconnected, run already in progress, connection changed during run, or token target changed", body = ConflictError),
        (status = 500, description = "Run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    ext: Digitalocean,
    headers: HeaderMap,
) -> Result<Json<Connection>, RouteFailure> {
    let (member, config) = admit_before_network(&state, &ext, &headers).await?;
    let run_deadline = deadline();

    // Acquire lease and snapshot connection metadata in a short transaction.
    let (stored, claim) = {
        let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Digitalocean,
        )
        .await?;
        let stored = store::connection(&mut tx, &member.workspace_id, false)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(not_found)?;
        let claim = store::claim_now(&mut tx, &member.workspace_id)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "digitalocean_run_in_progress"))?;
        tx.commit().await.map_err(access::unavailable)?;
        (stored, claim)
    };

    // Perform read-only upstream HTTP collection with NO database transaction open.
    let collected = collect_for_stored(&config, &stored, run_deadline).await;

    let write_outcome: Result<Connection, RouteFailure> = async {
        let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        match store_collected_run(
            &mut tx,
            RunWrite {
                workspace: &member.workspace_id,
                claim: &claim,
                connection_fence: stored.claim_fence,
                trigger: Trigger::Manual,
                requested_by: Some(member.member_id.as_str()),
            },
            &collected,
        )
        .await
        {
            Ok(_run_id) => {
                let response = read_connection(&mut tx, Some(&config), &member)
                    .await
                    .map_err(access::unavailable)?;
                tx.commit().await.map_err(access::unavailable)?;
                Ok(response)
            }
            Err(RunError::TargetChanged { stored, observed }) => {
                tx.commit().await.map_err(access::unavailable)?;
                Err(RouteFailure::TargetChanged {
                    stored_target_id: stored,
                    observed_target_id: observed,
                })
            }
            Err(RunError::Disconnected) => {
                Err(api_error(StatusCode::CONFLICT, "connector_disconnected").into())
            }
            Err(RunError::NotConnected) => Err(not_found().into()),
            Err(RunError::Superseded) => {
                Err(api_error(StatusCode::CONFLICT, "digitalocean_run_superseded").into())
            }
            Err(RunError::ConnectionChanged) => {
                Err(api_error(StatusCode::CONFLICT, "digitalocean_connection_changed").into())
            }
            Err(RunError::Store) => Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "digitalocean_run_unavailable",
            )
            .into()),
        }
    }
    .await;

    if write_outcome.is_err()
        && let Ok(mut conn) = state.pool.acquire().await
    {
        let _ = store::release(&mut conn, &claim).await;
    }

    write_outcome.map(Json)
}

#[utoipa::path(
    post,
    path = "/api/connectors/digitalocean/schedule",
    operation_id = "scheduleDigitaloceanTests",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "Schedule saved for DigitalOcean tests", body = Connection),
        (status = 400, description = "Invalid schedule interval", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No DigitalOcean connection in this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected in inventory", body = ApiError),
        (status = 500, description = "Schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    ext: Digitalocean,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&ext, &member.workspace_id).ok_or_else(not_found)?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_schedule_interval",
        ));
    }
    if store::connection(&mut tx, &member.workspace_id, false)
        .await
        .map_err(access::unavailable)?
        .is_none()
    {
        return Err(not_found());
    }
    if payload.enabled {
        connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Digitalocean,
        )
        .await?;
    }
    store::save_schedule(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        payload.interval_hours,
        payload.enabled,
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED_EVENT,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let response = read_connection(&mut tx, Some(&config), &member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/digitalocean/disconnect",
    operation_id = "disconnectDigitalocean",
    responses(
        (status = 200, description = "DigitalOcean connection deleted and marked disconnected in inventory", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or origin refused", body = ApiError),
        (status = 404, description = "No DigitalOcean connection in this workspace", body = ApiError),
        (status = 500, description = "Disconnect failed", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    ext: Digitalocean,
    headers: HeaderMap,
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&ext, &member.workspace_id).ok_or_else(not_found)?;

    if let Some(existing) =
        connector_inventory::store::read(&mut tx, &member.workspace_id, Provider::Digitalocean)
            .await
            .map_err(access::unavailable)?
    {
        connector_inventory::store::lock(
            &mut tx,
            &member.workspace_id,
            Provider::Digitalocean,
            &existing.resources,
            &member.member_id,
        )
        .await
        .map_err(access::unavailable)?;
    }
    let _stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?;
    disconnect_from_inventory(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(access::unavailable)?;

    let response = read_connection(&mut tx, Some(&config), &member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}
