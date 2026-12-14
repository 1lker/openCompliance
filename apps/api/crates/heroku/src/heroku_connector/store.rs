//! Database persistence for `heroku_connections`, `heroku_check_schedules`, and `heroku_runs`.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use super::rules::{Parameters, Receipt, RuleOutcome};
use crate::{
    connector_contract::schedule::LEASE_SECONDS,
    people::{PersonRef, person_sql},
};

/// Heroku account plan tier stored on `heroku_connections.plan`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HerokuPlan)]
pub enum Plan {
    Personal,
    Teams,
    Enterprise,
    #[default]
    Unknown,
}

impl Plan {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Teams => "teams",
            Self::Enterprise => "enterprise",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(value: &str) -> Self {
        match value.trim() {
            "personal" => Self::Personal,
            "teams" => Self::Teams,
            "enterprise" => Self::Enterprise,
            _ => Self::Unknown,
        }
    }
}

/// Who started a Heroku check run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HerokuRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }

    pub(crate) fn parse(value: &str) -> Self {
        if value == "manual" {
            Self::Manual
        } else {
            Self::Scheduled
        }
    }
}

/// Fatal run-level failure matching `heroku_runs.failure` CHECK constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HerokuRunFailure)]
pub enum Failure {
    TokenUnreadable,
    TokenRefused,
    NoScope,
    Unavailable,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
            Self::NoScope => "no_scope",
            Self::Unavailable => "unavailable",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "token_unreadable" => Some(Self::TokenUnreadable),
            "token_refused" => Some(Self::TokenRefused),
            "no_scope" => Some(Self::NoScope),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Stored row from `heroku_connections`. The sealed token never prints or leaves the server.
#[derive(FromRow)]
pub(crate) struct StoredConnection {
    pub(crate) target_id: String,
    pub(crate) target_name: String,
    pub(crate) plan: String,
    pub(crate) sealed_token: Vec<u8>,
    pub(crate) config_json: Json<Parameters>,
    pub(crate) claim_fence: i64,
    pub(crate) connected_at: DateTime<Utc>,
    pub(crate) connected_by: Json<PersonRef>,
}

impl fmt::Debug for StoredConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredConnection")
            .field("target_id", &self.target_id)
            .field("target_name", &self.target_name)
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

/// Input for saving or replacing a Heroku connection row.
pub(crate) struct NewConnection<'a> {
    pub(crate) workspace_id: &'a str,
    pub(crate) target_id: &'a str,
    pub(crate) target_name: &'a str,
    pub(crate) plan: Plan,
    pub(crate) sealed_token: &'a [u8],
    pub(crate) parameters: &'a Parameters,
    pub(crate) connected_by_member_id: &'a str,
}

/// Schedule row summary returned on read.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

/// Schedule row read from `heroku_check_schedules`.
pub(crate) struct ScheduleState {
    pub(crate) schedule: Option<Schedule>,
    pub(crate) next_due_at: Option<DateTime<Utc>>,
    pub(crate) running: bool,
}

/// Lease token over `heroku_check_schedules` guaranteeing only the newest claim records.
#[derive(Clone, Debug)]
pub(crate) struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// One test's summary stored in `heroku_runs.checks`.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuTestResult)]
pub struct TestResult {
    pub rule_id: String,
    pub check_id: String,
    pub outcome: RuleOutcome,
    pub description: String,
}

/// Latest recorded run displayed on the Heroku connection screen.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuRun)]
pub struct Run {
    pub trigger: Trigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub checks: Vec<TestResult>,
}

/// Input for recording one completed or failed Heroku run.
pub(crate) struct NewRun<'a> {
    pub(crate) workspace_id: &'a str,
    pub(crate) target_id: &'a str,
    pub(crate) trigger: Trigger,
    pub(crate) requested_by: Option<&'a str>,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
    pub(crate) failure: Option<Failure>,
    pub(crate) checks: &'a [TestResult],
    pub(crate) receipt: &'a Receipt,
}

/// Safely clamps `target_name` to `1..=256` characters matching `heroku_connections` CHECK.
pub(crate) fn sanitize_target_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Heroku".to_owned();
    }
    trimmed.chars().take(256).collect()
}

pub(crate) async fn read_connection(
    connection: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredConnection>, sqlx::Error> {
    let query = format!(
        "SELECT c.target_id, c.target_name, c.plan, c.sealed_token, c.config_json,
                c.claim_fence, c.connected_at,
                {} AS connected_by
         FROM heroku_connections c
         WHERE c.workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, StoredConnection>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

pub(crate) async fn save_connection(
    connection: &mut PgConnection,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    let target_name = sanitize_target_name(new.target_name);
    let parameters = new.parameters.normalized();
    sqlx::query(
        "INSERT INTO heroku_connections
             (workspace_id, target_id, target_name, plan, sealed_token, config_json,
              connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id) DO UPDATE SET
             target_id = EXCLUDED.target_id,
             target_name = EXCLUDED.target_name,
             plan = EXCLUDED.plan,
             sealed_token = EXCLUDED.sealed_token,
             config_json = EXCLUDED.config_json,
             claim_fence = nextval('heroku_connection_fence'),
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp()",
    )
    .bind(new.workspace_id)
    .bind(new.target_id)
    .bind(target_name)
    .bind(new.plan.as_str())
    .bind(new.sealed_token)
    .bind(Json(parameters))
    .bind(new.connected_by_member_id)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn refresh_identity(
    connection: &mut PgConnection,
    workspace: &str,
    target_name: &str,
    plan: Plan,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE heroku_connections
         SET target_name = $2, plan = $3
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(sanitize_target_name(target_name))
    .bind(plan.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn update_parameters(
    connection: &mut PgConnection,
    workspace: &str,
    parameters: &Parameters,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE heroku_connections
         SET config_json = $2
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(Json(parameters.normalized()))
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn lock_connection_fence(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM heroku_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn still_connected(
    connection: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    Ok(lock_connection_fence(connection, workspace).await? == Some(claim_fence))
}

pub(crate) async fn delete_connection(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let deleted = sqlx::query("DELETE FROM heroku_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(deleted.rows_affected() == 1)
}

pub(crate) async fn read_schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<ScheduleState, sqlx::Error> {
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM heroku_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    let running = row.is_some_and(|(_, _, _, running)| running);
    let next_due_at = row.and_then(|(_, enabled, next, _)| next.filter(|_| enabled));
    let schedule = row.and_then(|(interval_hours, enabled, _, _)| {
        interval_hours.map(|interval_hours| Schedule {
            enabled,
            interval_hours,
        })
    });
    Ok(ScheduleState {
        schedule,
        next_due_at,
        running,
    })
}

pub(crate) async fn save_schedule(
    connection: &mut PgConnection,
    workspace: &str,
    interval_hours: i32,
    enabled: bool,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO heroku_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN heroku_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(heroku_check_schedules.next_due_at,
                            statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours))
                 ELSE statement_timestamp()
             END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(interval_hours)
    .bind(enabled)
    .bind(member_id)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn disable_schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE heroku_check_schedules
         SET enabled = false, lease_until = NULL, claim_fence = claim_fence + 1
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(connection)
    .await?;
    Ok(())
}

const TAKE_LEASE: &str = "claim_fence = heroku_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a due scheduled run when enabled, connected, not disconnected in inventory, collection is
/// not paused, and no lease is active. Never advances `next_due_at` while disconnected or paused.
pub(crate) async fn claim_due(
    pool: &PgPool,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claimed = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE heroku_check_schedules
         SET {TAKE_LEASE},
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2
           AND enabled
           AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
           AND EXISTS (
               SELECT 1 FROM heroku_connections c
               WHERE c.workspace_id = heroku_check_schedules.workspace_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory i
               WHERE i.workspace_id = heroku_check_schedules.workspace_id
                 AND i.provider = 'heroku'
                 AND i.disconnected_at IS NOT NULL
           )
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(claimed.map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

/// Takes a lease for a manual on-demand run without disturbing any scheduled `next_due_at`.
pub(crate) async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO heroku_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE_LEASE}
         WHERE heroku_check_schedules.lease_until IS NULL
            OR heroku_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM heroku_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

pub(crate) async fn release(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE heroku_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn record_run(
    connection: &mut PgConnection,
    run: NewRun<'_>,
) -> Result<i64, sqlx::Error> {
    let complete = run.complete && run.failure.is_none();
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO heroku_runs
             (workspace_id, target_id, trigger, requested_by_member_id, started_at, finished_at,
              complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(run.workspace_id)
    .bind(run.target_id)
    .bind(run.trigger.as_str())
    .bind(run.requested_by)
    .bind(run.started_at)
    .bind(run.finished_at)
    .bind(complete)
    .bind(run.failure.map(Failure::as_str))
    .bind(Json(run.checks))
    .bind(Json(run.receipt))
    .fetch_one(connection)
    .await
}

#[derive(FromRow)]
struct RunRow {
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<String>,
    checks: Json<Vec<TestResult>>,
}

pub(crate) async fn latest_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Run>, sqlx::Error> {
    let row = sqlx::query_as::<_, RunRow>(
        "SELECT trigger, started_at, finished_at, complete, failure, checks
         FROM heroku_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(row.map(|row| Run {
        trigger: Trigger::parse(&row.trigger),
        started_at: row.started_at,
        finished_at: row.finished_at,
        complete: row.complete,
        failure: row.failure.as_deref().and_then(Failure::parse),
        checks: row.checks.0,
    }))
}
