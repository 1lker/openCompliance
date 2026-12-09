//! Operator routes of the Okta connection: read its state and latest run, run the check now, set
//! its schedule, and decide who belongs in the administrator roster.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Failure, Trigger,
    collect::valid_okta_id,
    roster::{self, Decision, Entry},
    rules::{self, Outcome, Receipt},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
    errors,
    limits::FOLLOW_UP_TEXT_LIMIT,
};

/// What each scope lets the check read, as the connection screen and the setup document list it.
pub const SCOPE_PURPOSES: [(&str, &str); 4] = [
    (
        rules::USERS_SCOPE,
        "Each administrator's status, enrolled factors, authenticator enrollments and groups.",
    ),
    (
        rules::ROLES_SCOPE,
        "Who holds an admin role, and the roles each user and group holds.",
    ),
    (
        rules::GROUPS_SCOPE,
        "Every group and its members, to find roles held through a group.",
    ),
    (
        rules::POLICIES_SCOPE,
        "The Okta Admin Console authentication policy and its rules.",
    ),
];

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "okta_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OktaSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

/// A roster decision for one account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaRosterChange)]
pub enum Change {
    /// Put the account in the roster.
    Expected,
    /// Accept the account outside the roster until the expiry, with a reason.
    Excluded,
    /// Take the account out of the roster or end its exclusion.
    Removed,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaRosterRequest)]
pub struct RosterRequest {
    workspace_id: String,
    member_id: String,
    change: Change,
    /// Required for an exclusion.
    #[serde(default)]
    reason: Option<String>,
    /// The last day an exclusion covers, today or later. Required for an exclusion.
    #[serde(default)]
    expires_on: Option<NaiveDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OktaScope)]
pub struct Scope {
    scope: &'static str,
    purpose: &'static str,
    /// Whether the latest run's token held the scope; null before the first run, and when the
    /// latest run got no answer on its scopes because its key was refused or unreadable or the
    /// token endpoint could not be reached.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OktaRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    #[schema(value_type = rules::OktaOutcomeSchema)]
    outcome: Outcome,
    /// Why no token was issued; null when the run signed in.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    receipt: Receipt,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OktaConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has an Okta org connected in the deployment settings.
    configured: bool,
    /// The org's host, such as `northwind.okta.com`.
    #[schema(required = true)]
    org: Option<String>,
    health: HealthState,
    /// True when the connector was disconnected on the Connectors screen: scheduled runs are
    /// stopped and Run now is refused until it is reconnected.
    disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before an operator
    /// enables it.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run is in progress; its result replaces the latest run when it ends.
    running: bool,
    scopes: Vec<Scope>,
    #[schema(required = true)]
    latest_run: Option<Run>,
    roster: Vec<Entry>,
}

type Okta = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(okta: &Okta, workspace: &str) -> Option<Arc<Config>> {
    okta.as_ref()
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

async fn read_connection(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            org: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            scopes: SCOPE_PURPOSES
                .iter()
                .map(|(scope, purpose)| Scope {
                    scope,
                    purpose,
                    granted: None,
                })
                .collect(),
            latest_run: None,
            roster: Vec::new(),
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::Okta).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM okta_check_schedules WHERE workspace_id = $1",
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
    let disconnected = connector_inventory::collection_state(tx, &workspace, Provider::Okta, true)
        .await?
        == CollectionState::Disconnected;
    #[allow(clippy::type_complexity)]
    let latest = sqlx::query_as::<
        _,
        (
            String,
            DateTime<Utc>,
            DateTime<Utc>,
            Option<String>,
            String,
            Stored<Receipt>,
        ),
    >(
        "SELECT trigger, started_at, finished_at, failure, check_id, receipt
         FROM okta_runs WHERE workspace_id = $1 AND org = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .bind(config.org())
    .fetch_optional(&mut **tx)
    .await?;
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| Run {
            trigger: if trigger == "manual" {
                Trigger::Manual
            } else {
                Trigger::Scheduled
            },
            started_at,
            finished_at,
            outcome: receipt.assessment.outcome,
            failure: failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            }),
            check_id,
            receipt,
        },
    );
    // A run that failed before Okta answered on its scopes says nothing about them.
    let answered = latest_run.as_ref().filter(|run| {
        run.failure
            .is_none_or(|failure| failure == Failure::NoScope)
    });
    let scopes = SCOPE_PURPOSES
        .iter()
        .map(|(scope, purpose)| Scope {
            scope,
            purpose,
            granted: answered.map(|run| {
                !run.receipt
                    .inputs
                    .missing_scopes
                    .iter()
                    .any(|missing| missing == scope)
            }),
        })
        .collect();
    Ok(Connection {
        access: member,
        configured: true,
        org: Some(config.org().to_owned()),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        scopes,
        latest_run,
        roster: roster::entries(tx, &workspace).await?,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/okta",
    operation_id = "readOktaConnection",
    responses(
        (status = 200, description = "The workspace's Okta connection, the scopes the check uses, the latest run with its receipt, and the administrator roster", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    okta: Okta,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&okta, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/okta/runs",
    operation_id = "runOktaCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Okta org is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (okta_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    okta: Okta,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&okta, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Okta).await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::OktaRunInProgress))?;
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
    path = "/api/connectors/okta/schedule",
    operation_id = "scheduleOktaCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Okta org is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    okta: Okta,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&okta, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Okta)
            .await?;
    }
    sqlx::query(
        "INSERT INTO okta_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN okta_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(okta_check_schedules.next_due_at,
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

#[utoipa::path(
    post,
    path = "/api/connectors/okta/roster/{userId}",
    operation_id = "decideOktaRoster",
    params(("userId" = String, Path, description = "The Okta user ID of the account")),
    request_body = RosterRequest,
    responses(
        (status = 200, description = "The decision is recorded; the next run evaluates the roster as it now stands", body = Connection),
        (status = 400, description = "Invalid user ID, reason or expiry", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Okta org is connected to this workspace", body = ApiError),
        (status = 409, description = "The account has no roster entry to remove", body = ApiError),
        (status = 500, description = "The decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    okta: Okta,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RosterRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&okta, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !valid_okta_id(&user_id) {
        return Err(errors::invalid());
    }
    let reason = payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|reason| !reason.is_empty());
    if reason.is_some_and(|reason| reason.chars().count() > FOLLOW_UP_TEXT_LIMIT) {
        return Err(errors::invalid());
    }
    let workspace = member.workspace_id.clone();
    let decision_id = match payload.change {
        Change::Expected => {
            if payload.expires_on.is_some() {
                return Err(errors::invalid());
            }
            roster::decide(
                &mut tx,
                &workspace,
                &member.member_id,
                &user_id,
                Decision::Expected,
                reason,
                None,
            )
            .await
            .map_err(errors::database_input)?
        }
        Change::Excluded => {
            let (Some(reason), Some(expires_on)) = (reason, payload.expires_on) else {
                return Err(errors::invalid());
            };
            let today: NaiveDate =
                sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(errors::database_unavailable)?;
            if expires_on < today {
                return Err(errors::invalid());
            }
            roster::decide(
                &mut tx,
                &workspace,
                &member.member_id,
                &user_id,
                Decision::Excluded,
                Some(reason),
                Some(expires_on),
            )
            .await
            .map_err(errors::database_input)?
        }
        Change::Removed => {
            if payload.expires_on.is_some() {
                return Err(errors::invalid());
            }
            roster::remove(&mut tx, &workspace, &member.member_id, &user_id, reason)
                .await
                .map_err(errors::database_input)?
                .ok_or_else(|| errors::conflict(ErrorCode::RosterEntryNotFound))?
        }
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&workspace)
    .bind(&member.member_id)
    .bind(roster::CHANGED)
    .bind(decision_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[cfg(test)]
mod serialisation_tests;
