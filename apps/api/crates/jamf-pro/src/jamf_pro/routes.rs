//! Operator routes of the Jamf Pro connection: read its state and latest run, run the critical
//! checks now, and set its schedule.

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
    Config, Failure, Trigger,
    rules::{
        self, ANTIMALWARE_PARAMETERS, AntimalwareAssessment, AntimalwareParameters,
        FILEVAULT_PARAMETERS, FileVaultAssessment, FileVaultParameters, Outcome, Receipt,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState, ConnectedFence},
    errors, test_settings,
};

/// Each Jamf Pro API role privilege the connector requires and why, as the setup document lists.
pub(crate) const PRIVILEGE_PURPOSES: [(&str, &str); 1] = [(
    rules::READ_COMPUTERS_PRIVILEGE,
    "Read managed Mac inventory (general management and report date, boot partition FileVault state, computer group memberships, serial number, assigned user email, and installed applications) via GET /api/v4/computers-inventory.",
)];

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "jamf_pro_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JamfProSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JamfProPrivilege)]
pub struct Privilege {
    privilege: &'static str,
    purpose: &'static str,
    /// Whether the latest run was allowed under the privilege; null before the first run, or when
    /// the run failed before Jamf Pro answered on the inventory endpoint.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JamfProRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why the run read nothing; null when authentication succeeded.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    filevault: FileVaultAssessment,
    antimalware: AntimalwareAssessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JamfProConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Jamf Pro server configured in deployment settings.
    configured: bool,
    /// The Jamf Pro server hostname, such as `northwind.jamfcloud.com`.
    #[schema(required = true)]
    server_host: Option<String>,
    health: HealthState,
    /// Human-readable reason when `health` is degraded or revoked (for example a missing
    /// `Read Computers` privilege, an unreadable local secret file, or a Jamf Pro server below
    /// 11.30.0); null otherwise.
    #[schema(required = true)]
    health_reason: Option<String>,
    /// True when the connector was disconnected in the inventory: scheduled runs stop and Run now
    /// is refused until it is reconnected.
    disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before an operator
    /// enables it.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run is currently in progress.
    running: bool,
    privileges: Vec<Privilege>,
    filevault_parameters: FileVaultParameters,
    antimalware_parameters: AntimalwareParameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

type JamfPro = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(jamf_pro: &JamfPro, workspace: &str) -> Option<Arc<Config>> {
    jamf_pro
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

/// The request names the signed-in member; one naming anyone else is refused.
fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

fn unread_privileges() -> Vec<Privilege> {
    PRIVILEGE_PURPOSES
        .iter()
        .map(|(privilege, purpose)| Privilege {
            privilege,
            purpose,
            granted: None,
        })
        .collect()
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    server_host: &str,
) -> Result<
    Option<(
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
        "SELECT trigger, started_at, finished_at, failure, check_id, receipt
         FROM jamf_pro_runs WHERE workspace_id = $1 AND server_host = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(server_host)
    .fetch_optional(&mut **tx)
    .await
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
            server_host: None,
            health: HealthState::NotConfigured,
            health_reason: None,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            privileges: unread_privileges(),
            filevault_parameters: FileVaultParameters::default(),
            antimalware_parameters: AntimalwareParameters::default(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::JamfPro).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM jamf_pro_check_schedules WHERE workspace_id = $1",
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
    let disconnected =
        connector_inventory::collection_state(tx, &workspace, Provider::JamfPro, true).await?
            == CollectionState::Disconnected;
    let fv_settings = test_settings::resolve(tx, &workspace, &FILEVAULT_PARAMETERS).await?;
    let am_settings = test_settings::resolve(tx, &workspace, &ANTIMALWARE_PARAMETERS).await?;
    let filevault_parameters = FileVaultParameters::from_settings(&fv_settings);
    let antimalware_parameters = AntimalwareParameters::from_settings(&am_settings);
    let latest = latest_receipt(tx, &workspace, config.server_host()).await?;
    let mut privileges = unread_privileges();
    let mut health_reason = None;
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none()
                && let Some(privilege) = privileges.first_mut()
            {
                privilege.granted = rules::privilege_granted(&receipt.inputs);
            }
            if matches!(health, HealthState::Degraded | HealthState::Revoked) {
                health_reason = receipt
                    .inputs
                    .computers_error
                    .map(rules::source_error_reason);
            }
            let outcome = receipt.overall_outcome();
            Run {
                trigger: if trigger == "manual" {
                    Trigger::Manual
                } else {
                    Trigger::Scheduled
                },
                started_at,
                finished_at,
                outcome,
                failure,
                check_id,
                filevault: receipt.filevault,
                antimalware: receipt.antimalware,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        server_host: Some(config.server_host().to_owned()),
        health,
        health_reason,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        privileges,
        filevault_parameters,
        antimalware_parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/jamf-pro",
    operation_id = "readJamfProConnection",
    responses(
        (status = 200, description = "The workspace's Jamf Pro connection, required privileges, current check parameters, and latest run assessments", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    jamf_pro: JamfPro,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jamf_pro, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/jamf-pro/runs",
    operation_id = "runJamfProCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Jamf Pro server is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (jamf_pro_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    jamf_pro: JamfPro,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&jamf_pro, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    let ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, &member.workspace_id, Provider::JamfPro)
            .await
            .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    let claim = super::claim_now_with_fence(&mut tx, &member.workspace_id, inventory_fence)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::JamfProRunInProgress))?;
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
            Trigger::Manual,
            Some(requested_by.as_str()),
        )
        .await;
    });
    Ok((StatusCode::ACCEPTED, Json(connection)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/jamf-pro/schedule",
    operation_id = "scheduleJamfProCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Jamf Pro server is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    jamf_pro: JamfPro,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&jamf_pro, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::JamfPro)
            .await?;
    }
    sqlx::query(
        "INSERT INTO jamf_pro_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN jamf_pro_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(jamf_pro_check_schedules.next_due_at,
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
