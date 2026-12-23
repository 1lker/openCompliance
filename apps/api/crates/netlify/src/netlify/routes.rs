//! Operator routes of the Netlify connection: read its state and latest run, start a manual run,
//! and configure its schedule.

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
    Config, Connector, Failure, Trigger,
    rules::{self, CheckSummary, Receipt},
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
    token_account::{self, TokenAccount, configured_for},
};

/// Plainly stated token-privilege warning returned on every connection read.
pub const READ_ONLY_WARNING: &str = "Netlify does not offer a read-only token, scoped OAuth permissions, or a read-only admin role; a Personal Access Token inherits the creating user's full UI privileges. This connector calls only read-only GET endpoints, but the token can do more—store it securely, set an explicit expiration date, and rotate it regularly.";

/// What each Netlify role permission unlocks, as shown on the connection screen and setup docs.
pub const PERMISSION_PURPOSES: [(&str, &str); 7] = [
    (
        rules::PERM_ACCOUNT_READ,
        "Reads the Netlify team's plan tier, metadata, and declared owner IDs.",
    ),
    (
        rules::PERM_MEMBERS_READ,
        "Lists team members and roles for Owner count, approved Owner roster, and leaver removal checks.",
    ),
    (
        rules::PERM_AUDIT_READ,
        "Samples Team Audit Log events on Pro and Enterprise plans.",
    ),
    (
        rules::PERM_SITES_READ,
        "Lists team sites, HTTPS and Force HTTPS flags, custom domains, and legacy build_settings.env key names.",
    ),
    (
        rules::PERM_TLS_READ,
        "Reads custom-domain TLS certificate state, covered domains, and expiry timestamps.",
    ),
    (
        rules::PERM_ENV_READ,
        "Reads team-level and site-level environment variable metadata (keys, is_secret flags, scopes, and contexts; never arbitrary values) and SECRETS_SCAN_* flags; confirms Team Owner status via GET /api/v1/user so silent HTTP 200 omission of shared variables never passes.",
    ),
    (
        rules::PERM_DB_SNAPSHOTS_READ,
        "Lists Netlify Database snapshots on Credit-based plans without calling endpoints that return connection strings.",
    ),
];

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "netlify_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as saved by an operator.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = NetlifySchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = NetlifyPermission)]
pub struct Permission {
    permission: &'static str,
    purpose: &'static str,
    /// Whether the latest run's reads succeeded under this permission; null before the first run,
    /// when the token was refused or unreadable, or when the endpoint was skipped (for example
    /// out of licence or no sites requiring it).
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = NetlifyRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    /// Why the run read nothing; null when the token was accepted.
    #[schema(required = true)]
    failure: Option<Failure>,
    checks: Vec<CheckSummary>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = NetlifyConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Netlify team configured: in the deployment settings or, on a
    /// server that hosts several workspaces, with the team slug and token it saved.
    configured: bool,
    /// The configured Netlify team `account_slug`, or null when unconfigured.
    #[schema(required = true)]
    target: Option<String>,
    health: HealthState,
    /// True when the connector is disconnected in the Connectors inventory.
    disconnected: bool,
    /// Null until an operator saves a schedule.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is disabled or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run currently holds the workspace lease.
    running: bool,
    /// Explicit warning explaining Netlify's lack of read-only tokens and rotation expectations.
    read_only_warning: &'static str,
    permissions: Vec<Permission>,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

type NetlifyExt = Option<Extension<Arc<Connector>>>;

fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

fn unread_permissions() -> Vec<Permission> {
    PERMISSION_PURPOSES
        .iter()
        .map(|(permission, purpose)| Permission {
            permission,
            purpose,
            granted: None,
        })
        .collect()
}

#[derive(sqlx::FromRow)]
struct LatestRunRow {
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<String>,
    checks: Stored<Vec<CheckSummary>>,
    receipt: Stored<Receipt>,
}

async fn latest_run_row(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    target: &str,
) -> Result<Option<LatestRunRow>, sqlx::Error> {
    sqlx::query_as::<_, LatestRunRow>(
        "SELECT trigger, started_at, finished_at, complete, failure, checks, receipt
         FROM netlify_runs
         WHERE workspace_id = $1 AND target = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(target)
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
            target: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            read_only_warning: READ_ONLY_WARNING,
            permissions: unread_permissions(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::Netlify).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM netlify_check_schedules WHERE workspace_id = $1",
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
        connector_inventory::collection_state(tx, &workspace, Provider::Netlify, true).await?
            == CollectionState::Disconnected;
    let latest = latest_run_row(tx, &workspace, config.target()).await?;
    let mut permissions = unread_permissions();
    let latest_run = latest.map(|row| {
        let failure: Option<Failure> = row
            .failure
            .and_then(|value| serde_json::from_value(serde_json::Value::String(value)).ok());
        if failure.is_none() {
            let granted = rules::granted(&row.receipt.0.inputs);
            for permission in &mut permissions {
                permission.granted = granted
                    .iter()
                    .find(|(name, _)| *name == permission.permission)
                    .and_then(|(_, granted)| *granted);
            }
        }
        Run {
            trigger: if row.trigger == "manual" {
                Trigger::Manual
            } else {
                Trigger::Scheduled
            },
            started_at: row.started_at,
            finished_at: row.finished_at,
            complete: row.complete,
            failure,
            checks: row.checks.0,
        }
    });
    Ok(Connection {
        access: member,
        configured: true,
        target: Some(config.target().to_owned()),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        read_only_warning: READ_ONLY_WARNING,
        permissions,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/netlify",
    operation_id = "readNetlifyConnection",
    responses(
        (status = 200, description = "The workspace's Netlify connection, read-only token warning, observed permissions, schedule, and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    netlify: NetlifyExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&netlify, &mut tx, &member.workspace_id)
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
    path = "/api/connectors/netlify/runs",
    operation_id = "runNetlifyChecks",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it finishes", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member, or request origin was refused", body = ApiError),
        (status = 404, description = "No Netlify team is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (netlify_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    netlify: NetlifyExt,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&netlify, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Netlify)
        .await?;
    let claim = token_account::claim_now::<Config>(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::NetlifyRunInProgress))?;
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
    path = "/api/connectors/netlify/schedule",
    operation_id = "scheduleNetlifyChecks",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member, or request origin was refused", body = ApiError),
        (status = 404, description = "No Netlify team is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be enabled (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    netlify: NetlifyExt,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&netlify, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Netlify)
            .await?;
    }
    sqlx::query(
        "INSERT INTO netlify_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN netlify_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(netlify_check_schedules.next_due_at,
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
