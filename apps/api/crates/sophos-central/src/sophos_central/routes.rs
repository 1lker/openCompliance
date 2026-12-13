//! Operator routes of the Sophos Central connection: read its state and latest run, trigger a
//! manual run, and configure its schedule.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Failure, PROVIDER, RunTrigger,
    rules::{
        self, Assessment, Outcome, Parameters, Receipt, SERVICE_PRINCIPAL_READ_ONLY_ROLE,
        SourceError,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState, ConnectedFence},
    errors,
};

/// Built-in Sophos Central role required by this connector.
pub const ROLE_PURPOSES: [(&str, &str); 1] = [(
    SERVICE_PRINCIPAL_READ_ONLY_ROLE,
    "Read tenant identity (/whoami/v1) and list endpoints (/endpoint/v1/endpoints) with health and lastSeenAt; narrower than Administrator roles (Service Principal Audit Log covers audit logs only).",
)];

/// Activity event recorded when an operator saves or changes the Sophos Central schedule.
pub const SCHEDULE_CONFIGURED: &str = "sophos_central_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's Sophos Central schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SophosCentralSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SophosCentralRoleScope)]
pub struct RoleScope {
    role: &'static str,
    purpose: &'static str,
    /// Whether the latest run's endpoint listing was allowed under this role; null before the
    /// first run or when token issuance failed before Sophos Central answered on roles.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SophosCentralRun)]
pub struct Run {
    trigger: RunTrigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why no token was obtained; null when a token was issued.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    assessment: Assessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SophosCentralConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Sophos Central credential configured in deployment settings.
    configured: bool,
    /// Non-secret Sophos API client ID when configured; null otherwise.
    #[schema(required = true)]
    client_id: Option<String>,
    /// Discovered Sophos Central tenant ID from the latest run's `/whoami/v1` response, if known.
    #[schema(required = true)]
    tenant_id: Option<String>,
    /// Discovered Sophos Central regional data host (such as `https://api-us03.central.sophos.com`),
    /// if known.
    #[schema(required = true)]
    data_region: Option<String>,
    health: HealthState,
    /// True when disconnected on the Connectors screen: scheduled runs stop and Run now is refused.
    disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before an operator enables
    /// it.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run currently holds the schedule lease.
    running: bool,
    roles: Vec<RoleScope>,
    /// Current operator parameters resolved from the test's settings; null where unset.
    parameters: Parameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type SophosCentralConfig = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(sophos: &SophosCentralConfig, workspace: &str) -> Option<Arc<Config>> {
    sophos
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

fn unread_roles() -> Vec<RoleScope> {
    ROLE_PURPOSES
        .iter()
        .map(|(role, purpose)| RoleScope {
            role,
            purpose,
            granted: None,
        })
        .collect()
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
) -> Result<
    Option<(
        Option<String>,
        Option<String>,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<String>,
        String,
        Stored<Receipt>,
    )>,
    sqlx::Error,
> {
    sqlx::query_as(
        "SELECT tenant_id, data_region, trigger, started_at, finished_at, failure, check_id, receipt
         FROM sophos_central_runs
         WHERE workspace_id = $1
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
}

fn role_granted(error: Option<SourceError>, observed_any: bool) -> Option<bool> {
    match error {
        Some(SourceError::RoleDenied) => Some(false),
        None => Some(true),
        Some(_) => observed_any.then_some(true),
    }
}

async fn read_connection(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            client_id: None,
            tenant_id: None,
            data_region: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            roles: unread_roles(),
            parameters: Parameters::default(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, PROVIDER).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM sophos_central_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_optional(&mut **tx)
    .await?;
    let running = row.is_some_and(|(_, _, _, running)| running);
    let next_due = row.and_then(|(_, enabled, next, _)| next.filter(|_| enabled));
    let schedule = row.and_then(|(interval_hours, enabled, _, _)| {
        interval_hours.map(|interval_hours| Schedule {
            enabled,
            interval_hours,
        })
    });
    let disconnected = connector_inventory::collection_state(tx, &workspace, PROVIDER, true)
        .await?
        == CollectionState::Disconnected;
    let settings = crate::test_settings::resolve(tx, &workspace, &rules::PARAMETERS).await?;
    let parameters = Parameters::from_settings(&settings);
    let latest = latest_receipt(tx, &workspace).await?;
    let mut roles = unread_roles();
    let mut tenant_id = None;
    let mut data_region = None;
    let latest_run = latest.map(
        |(
            run_tenant_id,
            run_data_region,
            trigger,
            started_at,
            finished_at,
            failure,
            check_id,
            Stored(receipt),
        )| {
            tenant_id = run_tenant_id.or_else(|| receipt.inputs.tenant_id.clone());
            data_region = run_data_region.or_else(|| receipt.inputs.data_region.clone());
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                roles[0].granted = role_granted(
                    receipt.inputs.endpoints_error,
                    !receipt.inputs.endpoints.is_empty(),
                );
            }
            Run {
                trigger: if trigger == "manual" {
                    RunTrigger::Manual
                } else {
                    RunTrigger::Scheduled
                },
                started_at,
                finished_at,
                outcome: receipt.assessment.outcome,
                failure,
                check_id,
                assessment: receipt.assessment,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        client_id: Some(config.client_id().to_owned()),
        tenant_id,
        data_region,
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        roles,
        parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/sophos-central",
    operation_id = "readSophosCentralConnection",
    responses(
        (status = 200, description = "The workspace's Sophos Central connection, required role, current parameters and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    sophos: SophosCentralConfig,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&sophos, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/sophos-central/runs",
    operation_id = "runSophosCentralNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Sophos Central tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (sophos_central_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    sophos: SophosCentralConfig,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&sophos, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    let ConnectedFence::Connected(inventory_fence) =
        connector_inventory::lock_connected_fence(&mut tx, &member.workspace_id, PROVIDER)
            .await
            .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    let claim = super::claim_now_with_fence(&mut tx, &member.workspace_id, inventory_fence)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::SophosCentralRunInProgress))?;
    let requested_by = member.member_id.clone();
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    tokio::spawn(async move {
        super::run_logged(
            &pool,
            &config,
            &claim,
            deadline,
            RunTrigger::Manual,
            Some(requested_by.as_str()),
        )
        .await;
    });
    Ok((StatusCode::ACCEPTED, Json(connection)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/sophos-central/schedule",
    operation_id = "configureSophosCentralSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Sophos Central tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    sophos: SophosCentralConfig,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&sophos, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::lock_provider(&mut tx, &member.workspace_id, PROVIDER)
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO sophos_central_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN sophos_central_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(sophos_central_check_schedules.next_due_at,
                            statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours))
                 ELSE statement_timestamp()
             END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(payload.interval_hours)
    .bind(payload.enabled)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}
