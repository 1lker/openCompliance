//! Operator routes of the HiBob connection: read its state and latest run, run the
//! roster check now, and set its schedule.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::people::PersonRef;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Connector, Failure, Trigger,
    rules::{self, Outcome, ROSTER_PARAMETERS, Receipt, RosterAssessment, RosterParameters},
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
    token_account::{self, TokenAccount, configured_for},
};

/// Each HiBob field the connector's service user must be able to view, and why.
pub const PERMISSION_PURPOSES: [(rules::Field, &str); 4] = [
    (
        rules::Field::Email,
        "Check that every active person has a work email, and match people to their accounts.",
    ),
    (
        rules::Field::LifecycleStatus,
        "Tell who is employed, on leave, hired but not started, or has left.",
    ),
    (rules::Field::StartDate, "Know when each person joined."),
    (
        rules::Field::TerminationDate,
        "Know when each person left, so accounts they still hold are found.",
    ),
];

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "hibob_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HibobSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HibobPermission)]
pub struct Permission {
    permission: &'static str,
    purpose: &'static str,
    /// Whether the latest run could view the field; null before the first run, or when nobody
    /// the field is needed for was read.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HibobRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why the run failed before reading people; null when the service user was accepted.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    assessment: RosterAssessment,
    /// Workspace directory names for roster differences, keyed by the HiBob person ID.
    directory_people: Vec<PersonRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HibobConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a HiBob account configured: in the deployment settings or, on a
    /// server that hosts several workspaces, with the ID and token it saved.
    configured: bool,
    /// The service user's ID.
    #[schema(required = true)]
    scope_id: Option<String>,
    health: HealthState,
    /// Human-readable reason when `health` is degraded or revoked; null otherwise.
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
    permissions: Vec<Permission>,
    parameters: RosterParameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

type Hibob = Option<Extension<Arc<Connector>>>;

/// The request names the signed-in member; one naming anyone else is refused.
fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

fn unread_permissions() -> Vec<Permission> {
    PERMISSION_PURPOSES
        .iter()
        .map(|(field, purpose)| Permission {
            permission: field.id(),
            purpose,
            granted: None,
        })
        .collect()
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    scope_id: &str,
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
         FROM hibob_runs WHERE workspace_id = $1 AND scope_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(scope_id)
    .fetch_optional(&mut **tx)
    .await
}

// Resolve only the visible exceptions, within this workspace and by the exact HR reference
// used by the directory import. Names never enter the collector or the replayable receipt.
async fn directory_people(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    assessment: &RosterAssessment,
) -> Result<Vec<PersonRef>, sqlx::Error> {
    let prefix = format!("{}:", Provider::Hibob.as_str());
    let references: Vec<_> = assessment
        .people
        .iter()
        .filter(|person| {
            matches!(
                person.standing,
                rules::RosterStanding::MissingEmail
                    | rules::RosterStanding::EmailHidden
                    | rules::RosterStanding::StatusUnknown
            )
        })
        .map(|person| format!("{prefix}{}", person.person_id))
        .collect();
    if references.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT external_ref, display_name FROM policy_directory_people
         WHERE workspace_id = $1 AND external_ref = ANY($2)
         ORDER BY external_ref",
    )
    .bind(workspace)
    .bind(&references)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(reference, display_name)| {
            let id = reference.strip_prefix(&prefix)?;
            // An import without an email can have used the source ID as a placeholder.
            (display_name != id && display_name != reference).then(|| PersonRef {
                id: id.to_owned(),
                display_name,
                active: None,
                can_open: None,
            })
        })
        .collect())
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
            scope_id: None,
            health: HealthState::NotConfigured,
            health_reason: None,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            permissions: unread_permissions(),
            parameters: RosterParameters::default(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::Hibob).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM hibob_check_schedules WHERE workspace_id = $1",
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
    let disconnected = connector_inventory::collection_state(tx, &workspace, Provider::Hibob, true)
        .await?
        == CollectionState::Disconnected;
    let settings = test_settings::resolve(tx, &workspace, &ROSTER_PARAMETERS).await?;
    let parameters = RosterParameters::from_settings(&settings);
    let latest = latest_receipt(tx, &workspace, config.target()).await?;
    let mut permissions = unread_permissions();
    let mut health_reason = None;
    let mut latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                for (permission, (field, _)) in permissions.iter_mut().zip(PERMISSION_PURPOSES) {
                    permission.granted = rules::field_granted(&receipt.inputs, field);
                }
            }
            if matches!(health, HealthState::Degraded | HealthState::Revoked) {
                health_reason = rules::connection_gap(&receipt.inputs).map(|(_, reason)| reason);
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
                assessment: receipt.assessment,
                directory_people: Vec::new(),
            }
        },
    );
    if let Some(run) = &mut latest_run {
        run.directory_people = directory_people(tx, &workspace, &run.assessment).await?;
    }
    Ok(Connection {
        access: member,
        configured: true,
        scope_id: Some(config.target().to_owned()),
        health,
        health_reason,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        permissions,
        parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/hibob",
    operation_id = "readHibobConnection",
    responses(
        (status = 200, description = "The workspace's HiBob connection, required permissions, current check parameters, and latest run assessment", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    hibob: Hibob,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&hibob, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/hibob/runs",
    operation_id = "runHibobCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No HiBob account is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (hibob_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    hibob: Hibob,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&hibob, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    if connector_inventory::connected_fence(&mut tx, &member.workspace_id, Provider::Hibob)
        .await
        .map_err(errors::database_unavailable)?
        == ConnectedFence::Disconnected
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let claim = token_account::claim_now::<Config>(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::HibobRunInProgress))?;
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
    path = "/api/connectors/hibob/schedule",
    operation_id = "scheduleHibobCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No HiBob account is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    hibob: Hibob,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&hibob, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Hibob)
            .await?;
    }
    sqlx::query(
        "INSERT INTO hibob_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN hibob_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(hibob_check_schedules.next_due_at,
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
