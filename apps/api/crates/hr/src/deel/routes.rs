//! Operator routes of the Deel connection: read its state, latest run and roster, list the
//! joiners and leavers of a period, run the check now, and set its schedule.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::JsonRejection, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction, types::Json as Stored};
use utoipa::{IntoParams, ToSchema};

use super::{
    Config, Connector, Failure, PROVIDER, Trigger,
    rules::{self, Assessment, Outcome, Receipt},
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
    hr_roster::{JoinersAndLeavers, Person, Roster},
    token_account::{self, configured_for},
};

/// Every Deel Organization token Read-only preset scope documented for the connection screen and
/// setup guide, stating what is required today versus included in the Read-only preset for future
/// checks.
pub const SCOPE_PURPOSES: [(&str, &str); 4] = [
    (
        rules::PEOPLE_READ_SCOPE,
        "Required today: lists every person in the organization with status, start and completion dates, work email, manager, department, and job title (GET /rest/people).",
    ),
    (
        rules::WORKER_READ_SCOPE,
        "Included in Read-only preset: Deel's API reference lists it next to people:read for GET /rest/people, while its other pages list people:read alone. Keep it, as the preset does.",
    ),
    (
        "contracts:read",
        "Included in Read-only preset (future): signed worker and client contracts; not read by the people roster check today.",
    ),
    (
        "screenings:read",
        "Included in Read-only preset (future): identity verification (KYC) and AML screening records; not read by the people roster check today.",
    ),
];

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "deel_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DeelSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DeelScope)]
pub struct Scope {
    scope: &'static str,
    purpose: &'static str,
    /// Whether the latest run's listing was allowed under the scope; null before the first run,
    /// for preset scopes not requested today, or when the token was unreadable or refused.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DeelRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why the run read nothing; null when the token was accepted on page 1.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    assessment: Assessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DeelConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Deel organization connected: in the deployment settings or, on a
    /// server that hosts several workspaces, with the token it saved.
    configured: bool,
    health: HealthState,
    /// True when the connector was disconnected on the Connectors screen.
    disconnected: bool,
    /// Null until an operator saves a schedule.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run is currently in progress.
    running: bool,
    scopes: Vec<Scope>,
    #[schema(required = true)]
    latest_run: Option<Run>,
    /// The people roster the latest run read; null before the first run or when the token failed.
    #[schema(required = true)]
    roster: Option<Roster>,
}

/// The joiners and leavers of a period, for the member who asked.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DeelJoinersAndLeavers)]
pub struct PeriodPeople {
    access: Member,
    /// People whose start date falls in the period, earliest first.
    joiners: Vec<Person>,
    /// People whose end date falls in the period, earliest first.
    leavers: Vec<Person>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct Period {
    /// The first day of the period.
    from: NaiveDate,
    /// The last day of the period, on or after the first.
    to: NaiveDate,
}

type Deel = Option<Extension<Arc<Connector>>>;

/// The request names the signed-in member; one naming anyone else is refused.
fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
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

/// The latest run's receipt, with how it ran, for `workspace`.
#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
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
         FROM deel_runs
         WHERE workspace_id = $1
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
}

async fn read_connection(
    tx: &mut Transaction<'_, Postgres>,
    configured: bool,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    if !configured {
        return Ok(Connection {
            access: member,
            configured: false,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            scopes: unread_scopes(),
            latest_run: None,
            roster: None,
        });
    }
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, PROVIDER).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM deel_check_schedules WHERE workspace_id = $1",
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
    let latest = latest_receipt(tx, &workspace).await?;
    let mut roster = None;
    let mut scopes = unread_scopes();
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                let granted = rules::granted(&receipt.inputs);
                for scope in &mut scopes {
                    scope.granted = granted
                        .iter()
                        .find(|(name, _)| *name == scope.scope)
                        .and_then(|(_, granted)| *granted);
                }
                roster = Some(rules::roster(&receipt.inputs));
            }
            Run {
                trigger: if trigger == "manual" {
                    Trigger::Manual
                } else {
                    Trigger::Scheduled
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
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        scopes,
        latest_run,
        roster,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/deel",
    operation_id = "readDeelConnection",
    responses(
        (status = 200, description = "The workspace's Deel connection, scopes, latest run, and people roster", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    deel: Deel,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let configured = configured_for(&deel, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .is_some();
    let connection = read_connection(&mut tx, configured, member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    get,
    path = "/api/connectors/deel/joiners-and-leavers",
    operation_id = "listDeelJoinersAndLeavers",
    params(Period),
    responses(
        (status = 200, description = "The people whose start or end date falls in the period, from the roster of the latest run", body = PeriodPeople),
        (status = 400, description = "Invalid period", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "No Deel organization is connected to this workspace, or no run has read a roster yet", body = ApiError),
        (status = 409, description = "The latest run did not read a complete non-empty roster, so it lists nobody (roster_incomplete)", body = ApiError),
        (status = 500, description = "The roster could not be read", body = ApiError)
    )
)]
pub async fn joiners_and_leavers(
    State(state): State<AppState>,
    deel: Deel,
    headers: HeaderMap,
    period: Result<Query<Period>, QueryRejection>,
) -> Result<Json<PeriodPeople>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(period) = period.map_err(|_| errors::invalid())?;
    if period.to < period.from {
        return Err(errors::invalid());
    }
    let _config = configured_for(&deel, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let latest = latest_receipt(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (_, _, _, failure, _, Stored(receipt)) = latest.ok_or_else(errors::not_found)?;
    if failure.is_some() {
        return Err(errors::conflict(ErrorCode::RosterIncomplete));
    }
    let JoinersAndLeavers { joiners, leavers } = rules::roster(&receipt.inputs)
        .joiners_and_leavers(period.from, period.to)
        .ok_or_else(|| errors::conflict(ErrorCode::RosterIncomplete))?;
    Ok(Json(PeriodPeople {
        access: member,
        joiners,
        leavers,
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/deel/runs",
    operation_id = "runDeelCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Deel organization is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (deel_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    deel: Deel,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&deel, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    if connector_inventory::connected_fence(&mut tx, &member.workspace_id, PROVIDER)
        .await
        .map_err(errors::database_unavailable)?
        == ConnectedFence::Disconnected
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let claim = token_account::claim_now::<Config>(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::DeelRunInProgress))?;
    let requested_by = member.member_id.clone();
    let connection = read_connection(&mut tx, true, member)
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
    path = "/api/connectors/deel/schedule",
    operation_id = "scheduleDeelCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Deel organization is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    deel: Deel,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let _config = configured_for(&deel, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO deel_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN deel_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(deel_check_schedules.next_due_at,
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
    let connection = read_connection(&mut tx, true, member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}
