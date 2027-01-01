//! PostgreSQL storage for DigitalOcean connections, schedules, leases, and runs.
//!
//! Uses `digitalocean_connections`, `digitalocean_check_schedules`, and `digitalocean_runs`
//! defined in migration `0160_platform_connectors_b.sql`.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use super::{
    Failure, Trigger,
    rules::{Parameters, Plan, Receipt, RuleOutcome},
};
use crate::{
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    people::{PersonRef, person_sql},
    saved_settings,
};

/// A run's fenced lease on `digitalocean_check_schedules`: only the newest claim may record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Stored DigitalOcean connection row. `sealed_token` never prints in `Debug`.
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
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

pub(crate) struct NewConnection<'a> {
    pub(crate) target_id: &'a str,
    pub(crate) target_name: &'a str,
    pub(crate) plan: Plan,
    pub(crate) sealed_token: &'a [u8],
    pub(crate) parameters: &'a Parameters,
}

/// Normalizes a DigitalOcean target display name to fit the `1..=256` column constraint.
fn clamp_target_name(target_id: &str, target_name: &str) -> String {
    let trimmed = target_name.trim();
    let base = if trimmed.is_empty() {
        target_id.trim()
    } else {
        trimmed
    };
    let clamped: String = base.chars().take(256).collect();
    if clamped.is_empty() {
        super::rules::TARGET_DEFAULT.to_owned()
    } else {
        clamped
    }
}

pub(crate) async fn connection(
    conn: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredConnection>, sqlx::Error> {
    let query = format!(
        "SELECT target_id, target_name, plan, sealed_token, config_json, claim_fence,
                connected_at, {} AS connected_by
         FROM digitalocean_connections c
         WHERE workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, StoredConnection>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(conn)
        .await
}

pub(crate) async fn connect(
    conn: &mut PgConnection,
    member: &crate::access::Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    let target_name = clamp_target_name(new.target_id, new.target_name);
    sqlx::query(
        "INSERT INTO digitalocean_connections
             (workspace_id, target_id, target_name, plan, sealed_token, config_json,
              connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id) DO UPDATE SET
             target_id = EXCLUDED.target_id,
             target_name = EXCLUDED.target_name,
             plan = EXCLUDED.plan,
             sealed_token = EXCLUDED.sealed_token,
             config_json = EXCLUDED.config_json,
             claim_fence = nextval('digitalocean_connection_fence'),
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.target_id)
    .bind(target_name)
    .bind(new.plan.as_str())
    .bind(new.sealed_token)
    .bind(Json(new.parameters))
    .bind(&member.member_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Locks the connection row and checks whether its fence still matches `claim_fence`.
pub(crate) async fn connection_fence_matches(
    conn: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM digitalocean_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?
        == Some(claim_fence))
}

/// Updates ONLY the display name (and optional plan) for a verified connection whose `target_id`
/// still matches `expected_target_id`. Never rewrites `target_id` under a sealed token.
pub(crate) async fn refresh_target_name(
    conn: &mut PgConnection,
    workspace: &str,
    expected_target_id: &str,
    target_name: &str,
    plan: Option<Plan>,
) -> Result<(), sqlx::Error> {
    let clamped = clamp_target_name(expected_target_id, target_name);
    if let Some(plan) = plan {
        sqlx::query(
            "UPDATE digitalocean_connections
             SET target_name = $3, plan = $4
             WHERE workspace_id = $1 AND target_id = $2",
        )
        .bind(workspace)
        .bind(expected_target_id)
        .bind(clamped)
        .bind(plan.as_str())
        .execute(conn)
        .await?;
    } else {
        sqlx::query(
            "UPDATE digitalocean_connections
             SET target_name = $3
             WHERE workspace_id = $1 AND target_id = $2",
        )
        .bind(workspace)
        .bind(expected_target_id)
        .bind(clamped)
        .execute(conn)
        .await?;
    }
    Ok(())
}

pub(crate) async fn disconnect(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let deleted = sqlx::query("DELETE FROM digitalocean_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE digitalocean_check_schedules
         SET enabled = false, lease_until = NULL, claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(conn)
    .await?;
    Ok(deleted.rows_affected() > 0)
}

#[derive(Clone, Debug)]
pub(crate) struct ScheduleState {
    pub(crate) interval_hours: Option<i32>,
    pub(crate) enabled: bool,
    pub(crate) next_due_at: Option<DateTime<Utc>>,
    pub(crate) running: bool,
}

pub(crate) async fn read_schedule(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ScheduleState>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM digitalocean_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(interval_hours, enabled, next_due_at, running)| ScheduleState {
            interval_hours,
            enabled,
            next_due_at,
            running,
        },
    ))
}

pub(crate) async fn save_schedule(
    conn: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    interval_hours: i32,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO digitalocean_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN digitalocean_check_schedules.enabled AND EXCLUDED.enabled
                 THEN LEAST(
                     digitalocean_check_schedules.next_due_at,
                     statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours)
                 )
                 ELSE statement_timestamp()
             END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(interval_hours)
    .bind(enabled)
    .bind(member_id)
    .execute(conn)
    .await?;
    Ok(())
}

const TAKE_LEASE: &str = "claim_fence = digitalocean_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a due scheduled run when enabled, unleased, connected, not disconnected in
/// `connector_inventory`, and collection is not paused, advancing `next_due_at` by one interval.
/// `only` is the one workspace the server serves. Without it, the claim takes the schedule due
/// longest among the workspaces that connect with a token of their own.
pub(crate) async fn claim_due(
    pool: &PgPool,
    only: Option<&str>,
) -> Result<Option<Claim>, sqlx::Error> {
    // The same conditions pick a schedule among several and guard the update.
    let due = |schedule: &str| {
        format!(
            "{schedule}.enabled
           AND {schedule}.next_due_at <= statement_timestamp()
           AND ({schedule}.lease_until IS NULL OR {schedule}.lease_until <= statement_timestamp())
           AND EXISTS (
               SELECT 1 FROM digitalocean_connections
               WHERE workspace_id = {schedule}.workspace_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory
               WHERE workspace_id = {schedule}.workspace_id
                 AND provider = 'digitalocean'
                 AND disconnected_at IS NOT NULL
           )"
        )
    };
    let workspace = match only {
        Some(_) => "$2".to_owned(),
        None => format!(
            "(SELECT s.workspace_id FROM digitalocean_check_schedules s
              WHERE {} AND {}
              ORDER BY s.next_due_at, s.workspace_id LIMIT 1 FOR UPDATE OF s SKIP LOCKED)",
            due("s"),
            saved_settings::in_use_sql(
                "s.workspace_id",
                Provider::Digitalocean,
                &[super::TOKEN_FILE_SETTING]
            ),
        ),
    };
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let statement = format!(
        "UPDATE digitalocean_check_schedules
         SET {TAKE_LEASE},
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = {workspace} AND {}
         RETURNING workspace_id, claim_fence",
        due("digitalocean_check_schedules"),
    );
    let mut query = sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(statement))
        .bind(f64::from(LEASE_SECONDS));
    if let Some(only) = only {
        query = query.bind(only);
    }
    let claim = query
        .fetch_optional(&mut *tx)
        .await?
        .map(|(workspace, fence)| Claim { workspace, fence });
    tx.commit().await?;
    Ok(claim)
}

/// Takes a fenced lease for an operator-triggered run now, returning `None` if a run holds it.
pub(crate) async fn claim_now(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        conn,
        crate::connector_contract::Provider::Digitalocean,
        workspace,
    )
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

/// Locks the schedule row and confirms `claim` is still the newest fence.
pub(crate) async fn lock_claim(
    conn: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM digitalocean_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(conn)
    .await?
    .is_some())
}

/// Releases only this claim's lease.
pub(crate) async fn release(conn: &mut PgConnection, claim: &Claim) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE digitalocean_check_schedules
         SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(conn)
    .await?;
    Ok(())
}

/// One recorded rule result inside a DigitalOcean run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DigitaloceanRunCheck)]
pub struct RunCheck {
    pub rule_id: String,
    pub check_id: String,
    pub outcome: RuleOutcome,
    pub description: String,
}

/// A stored DigitalOcean run returned by the API.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DigitaloceanRun)]
pub struct Run {
    pub id: i64,
    pub trigger: Trigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub checks: Vec<RunCheck>,
    pub receipt: Receipt,
}

pub(crate) struct NewRun<'a> {
    pub(crate) target_id: &'a str,
    pub(crate) trigger: Trigger,
    pub(crate) requested_by: Option<&'a str>,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
    pub(crate) failure: Option<Failure>,
    pub(crate) checks: &'a [RunCheck],
    pub(crate) receipt: &'a Receipt,
}

pub(crate) async fn record_run(
    conn: &mut PgConnection,
    workspace: &str,
    run: NewRun<'_>,
) -> Result<i64, sqlx::Error> {
    let complete = run.complete && run.failure.is_none();
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO digitalocean_runs
             (workspace_id, target_id, trigger, requested_by_member_id, started_at, finished_at,
              complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(workspace)
    .bind(run.target_id)
    .bind(run.trigger.as_str())
    .bind(run.requested_by)
    .bind(run.started_at)
    .bind(run.finished_at)
    .bind(complete)
    .bind(run.failure.map(Failure::as_str))
    .bind(Json(run.checks))
    .bind(Json(run.receipt))
    .fetch_one(conn)
    .await
}

#[derive(FromRow)]
struct RunRow {
    id: i64,
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<String>,
    checks: Json<Vec<RunCheck>>,
    receipt: Json<Receipt>,
}

pub(crate) async fn latest_run(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Run>, sqlx::Error> {
    let row = sqlx::query_as::<_, RunRow>(
        "SELECT id, trigger, started_at, finished_at, complete, failure, checks, receipt
         FROM digitalocean_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| Run {
        id: row.id,
        trigger: Trigger::parse(&row.trigger).unwrap_or(Trigger::Scheduled),
        started_at: row.started_at,
        finished_at: row.finished_at,
        complete: row.complete,
        failure: row.failure.as_deref().and_then(Failure::parse),
        checks: row.checks.0,
        receipt: row.receipt.0,
    }))
}
