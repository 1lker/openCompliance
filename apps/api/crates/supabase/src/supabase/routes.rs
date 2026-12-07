//! Operator routes of the Supabase connection: read its state, permissions and latest run,
//! trigger a run now, and configure its schedule.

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
    rules::{self, CheckSummary, Receipt},
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    connector_contract::{
        Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
};

/// What each read-only Scoped PAT permission lets the connector read, as the connection screen
/// and setup guide list it.
pub const PERMISSION_PURPOSES: [(&str, &str); 9] = [
    (
        rules::MEMBERS_READ,
        "Organization members, their roles and MFA status for admin MFA, member MFA and leaver removal checks.",
    ),
    (
        rules::ORGANIZATIONS_READ,
        "Organization name and billing plan tier so Free-plan features degrade cleanly to insufficient evidence.",
    ),
    (
        rules::ORGANIZATION_PROJECTS_READ,
        "Non-branch projects in the organization, skipping preview branches.",
    ),
    (
        rules::NETWORK_RESTRICTIONS_READ,
        "Database IPv4 and IPv6 network restriction status and allowed CIDRs.",
    ),
    (
        rules::SSL_CONFIG_READ,
        "Database SSL/TLS enforcement configuration and applied status.",
    ),
    (
        rules::BACKUPS_READ,
        "Automated daily database backups, WAL-G status and PITR physical backup timestamps.",
    ),
    (
        rules::ADVISORS_READ,
        "Supabase Security Advisor lints for Row Level Security and ERROR-level findings.",
    ),
    (
        rules::STORAGE_READ,
        "Storage bucket visibility flags to detect unapproved public buckets.",
    ),
    (
        rules::AUTH_CONFIG_READ,
        "Project Supabase Auth MFA enrollment and verification flags (no secrets read).",
    ),
];

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "supabase_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SupabaseOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SupabaseScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SupabaseSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SupabasePermission)]
pub struct Permission {
    permission: &'static str,
    purpose: &'static str,
    /// Whether the latest run's calls under this permission were allowed; null before the first
    /// run, when the token was refused or unreadable, or when the permission was not exercised.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SupabaseRun)]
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
#[schema(as = SupabaseConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Supabase organization connected in the deployment settings.
    configured: bool,
    /// The configured Supabase organization slug; null when not configured for this workspace.
    #[schema(required = true)]
    target: Option<String>,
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
    permissions: Vec<Permission>,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

type SupabaseExt = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(ext: &SupabaseExt, workspace: &str) -> Option<Arc<Config>> {
    ext.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

/// The request names the signed-in member; one naming anyone else is refused.
fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), ApiFailure> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(api_error(StatusCode::FORBIDDEN, "permission_denied"));
    }
    Ok(())
}

fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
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

#[allow(clippy::type_complexity)]
async fn latest_run_row(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    target: &str,
) -> Result<
    Option<(
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        bool,
        Option<String>,
        Stored<Vec<CheckSummary>>,
        Stored<Receipt>,
    )>,
    sqlx::Error,
> {
    sqlx::query_as(
        "SELECT trigger, started_at, finished_at, complete, failure, checks, receipt
         FROM supabase_runs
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
            permissions: unread_permissions(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::Supabase).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM supabase_check_schedules WHERE workspace_id = $1",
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
        connector_inventory::collection_state(tx, &workspace, Provider::Supabase, true).await?
            == CollectionState::Disconnected;
    let latest = latest_run_row(tx, &workspace, config.target()).await?;
    let mut permissions = unread_permissions();
    let latest_run = latest.map(
        |(
            trigger,
            started_at,
            finished_at,
            complete,
            failure,
            Stored(checks),
            Stored(receipt),
        )| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                let granted = rules::granted(&receipt.inputs);
                for item in &mut permissions {
                    item.granted = granted
                        .iter()
                        .find(|(name, _)| *name == item.permission)
                        .and_then(|(_, granted)| *granted);
                }
            }
            Run {
                trigger: if trigger == "manual" {
                    Trigger::Manual
                } else {
                    Trigger::Scheduled
                },
                started_at,
                finished_at,
                complete,
                failure,
                checks,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        target: Some(config.target().to_owned()),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        permissions,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/supabase",
    operation_id = "readSupabaseConnection",
    responses(
        (status = 200, description = "The workspace's Supabase connection, its read-only permissions, schedule and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    supabase: SupabaseExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&supabase, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/supabase/runs",
    operation_id = "runSupabaseChecks",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Supabase organization is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (supabase_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    supabase: SupabaseExt,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), ApiFailure> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&supabase, &member.workspace_id).ok_or_else(not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Supabase)
        .await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "supabase_run_in_progress"))?;
    let requested_by = member.member_id.clone();
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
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
    path = "/api/connectors/supabase/schedule",
    operation_id = "scheduleSupabaseChecks",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Supabase organization is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    supabase: SupabaseExt,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, ApiFailure> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&supabase, &member.workspace_id).ok_or_else(not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_schedule_interval",
        ));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Supabase)
            .await?;
    }
    sqlx::query(
        "INSERT INTO supabase_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN supabase_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(supabase_check_schedules.next_due_at,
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
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(connection))
}
