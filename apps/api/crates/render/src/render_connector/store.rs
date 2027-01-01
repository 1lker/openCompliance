//! Database storage for Render connections, schedules, leases, and runs.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use super::{
    Claim, Failure, Trigger,
    rules::{Parameters, Plan, Receipt, RuleOutcome},
};
use crate::{
    access::Member,
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    people::{PersonRef, person_sql},
    saved_settings,
};

/// A stored Render connection. Sealed tokens never leave the server or print in Debug.
#[derive(FromRow)]
pub(crate) struct Stored {
    pub(crate) target_id: String,
    pub(crate) target_name: String,
    pub(crate) plan: String,
    pub(crate) sealed_token: Vec<u8>,
    pub(crate) org_id: Option<String>,
    pub(crate) sealed_org_audit_token: Option<Vec<u8>>,
    pub(crate) config_json: Json<Parameters>,
    pub(crate) claim_fence: i64,
    pub(crate) connected_at: DateTime<Utc>,
    pub(crate) connected_by: Json<PersonRef>,
}

impl fmt::Debug for Stored {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Stored")
            .field("target_id", &self.target_id)
            .field("target_name", &self.target_name)
            .field("plan", &self.plan)
            .field("has_org_audit", &self.org_id.is_some())
            .finish_non_exhaustive()
    }
}

impl Stored {
    pub(crate) fn parsed_plan(&self) -> Plan {
        Plan::parse(&self.plan).unwrap_or(Plan::Unknown)
    }
}

pub(crate) struct NewConnection<'a> {
    pub(crate) target_id: &'a str,
    pub(crate) target_name: &'a str,
    pub(crate) plan: Plan,
    pub(crate) sealed_token: &'a [u8],
    pub(crate) org_id: Option<&'a str>,
    pub(crate) sealed_org_audit_token: Option<&'a [u8]>,
    pub(crate) parameters: &'a Parameters,
}

pub(crate) async fn connection(
    connection: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<Stored>, sqlx::Error> {
    let query = format!(
        "SELECT target_id, target_name, plan, sealed_token, org_id, sealed_org_audit_token,
                config_json, claim_fence, connected_at,
                {} AS connected_by
         FROM render_connections c
         WHERE workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, Stored>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

fn clamp_target_name(name: &str, fallback_id: &str) -> String {
    let candidate = if name.trim().is_empty() {
        fallback_id.trim()
    } else {
        name.trim()
    };
    candidate.chars().take(256).collect()
}

pub(crate) async fn upsert_connection(
    connection: &mut PgConnection,
    member: &Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    let safe_name = clamp_target_name(new.target_name, new.target_id);
    sqlx::query(
        "INSERT INTO render_connections
             (workspace_id, target_id, target_name, plan, sealed_token, org_id,
              sealed_org_audit_token, config_json, connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id) DO UPDATE SET
             target_id = EXCLUDED.target_id,
             target_name = EXCLUDED.target_name,
             plan = EXCLUDED.plan,
             sealed_token = EXCLUDED.sealed_token,
             org_id = EXCLUDED.org_id,
             sealed_org_audit_token = EXCLUDED.sealed_org_audit_token,
             config_json = EXCLUDED.config_json,
             claim_fence = nextval('render_connection_fence'),
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.target_id)
    .bind(&safe_name)
    .bind(new.plan.as_str())
    .bind(new.sealed_token)
    .bind(new.org_id)
    .bind(new.sealed_org_audit_token)
    .bind(Json(new.parameters))
    .bind(&member.member_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Locks the connection row and checks whether it still carries `claim_fence`.
pub(crate) async fn still_connected(
    connection: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM render_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?
        == Some(claim_fence))
}

pub(crate) async fn refresh_target_name(
    connection: &mut PgConnection,
    workspace: &str,
    target_id: &str,
    target_name: &str,
) -> Result<(), sqlx::Error> {
    let safe_name = clamp_target_name(target_name, target_id);
    sqlx::query("UPDATE render_connections SET target_name = $2 WHERE workspace_id = $1")
        .bind(workspace)
        .bind(&safe_name)
        .execute(connection)
        .await?;
    Ok(())
}

pub(crate) async fn disconnect(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM render_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

#[derive(Debug, FromRow)]
pub(crate) struct ScheduleRow {
    pub(crate) interval_hours: Option<i32>,
    pub(crate) enabled: bool,
    pub(crate) next_due_at: Option<DateTime<Utc>>,
    pub(crate) running: bool,
}

pub(crate) async fn schedule_row(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ScheduleRow>, sqlx::Error> {
    sqlx::query_as::<_, ScheduleRow>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false) AS running
         FROM render_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn configure_schedule(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    interval_hours: i32,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO render_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN render_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(
                     render_check_schedules.next_due_at,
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
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn disable_schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE render_check_schedules
         SET enabled = false, lease_until = NULL, claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(connection)
    .await?;
    Ok(())
}

const TAKE_LEASE: &str = "claim_fence = render_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a due scheduled run, advancing `next_due_at` by one interval only while an active
/// connection exists, installation collection is not paused, and the connector is not marked
/// disconnected in inventory. `only` is the one workspace the server serves. Without it, the claim
/// takes the schedule due longest among the workspaces that connect with an API key of their own.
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
               SELECT 1 FROM render_connections c
               WHERE c.workspace_id = {schedule}.workspace_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory i
               WHERE i.workspace_id = {schedule}.workspace_id
                 AND i.provider = '{provider}'
                 AND i.disconnected_at IS NOT NULL
           )",
            provider = Provider::Render.as_str(),
        )
    };
    let workspace = match only {
        Some(_) => "$2".to_owned(),
        None => format!(
            "(SELECT s.workspace_id FROM render_check_schedules s
              WHERE {} AND {}
              ORDER BY s.next_due_at, s.workspace_id LIMIT 1 FOR UPDATE OF s SKIP LOCKED)",
            due("s"),
            saved_settings::in_use_sql(
                "s.workspace_id",
                Provider::Render,
                &[super::TOKEN_FILE_ENV]
            ),
        ),
    };
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let statement = format!(
        "UPDATE render_check_schedules
         SET {TAKE_LEASE},
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = {workspace} AND {}
         RETURNING workspace_id, claim_fence",
        due("render_check_schedules"),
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

/// Takes a manual-run lease in the caller's transaction; returns `None` while another run holds it.
pub(crate) async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Render,
        workspace,
    )
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

/// Locks the schedule row and checks whether `claim` is still the latest lease holder.
pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM render_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

/// Releases only the lease taken by `claim`.
pub(crate) async fn release(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE render_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// One test's recorded result in a Render run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RenderTestResult)]
pub struct TestResult {
    pub rule_id: String,
    pub check_id: String,
    pub outcome: RuleOutcome,
    pub description: String,
}

/// Latest recorded Render run as exposed to operators.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RenderRun)]
pub struct Run {
    pub trigger: Trigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub checks: Vec<TestResult>,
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
    pub(crate) checks: &'a [TestResult],
    pub(crate) receipt: &'a Receipt,
}

pub(crate) async fn record_run(
    connection: &mut PgConnection,
    workspace: &str,
    run: NewRun<'_>,
) -> Result<i64, sqlx::Error> {
    let complete = run.complete && run.failure.is_none();
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO render_runs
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
    .fetch_one(connection)
    .await
}

#[allow(clippy::type_complexity)]
pub(crate) async fn latest_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Run>, sqlx::Error> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            DateTime<Utc>,
            DateTime<Utc>,
            bool,
            Option<String>,
            Json<Vec<TestResult>>,
            Json<Receipt>,
        ),
    >(
        "SELECT trigger, started_at, finished_at, complete, failure, checks, receipt
         FROM render_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(row.map(
        |(trigger, started_at, finished_at, complete, failure, Json(checks), Json(receipt))| Run {
            trigger: if trigger == "manual" {
                Trigger::Manual
            } else {
                Trigger::Scheduled
            },
            started_at,
            finished_at,
            complete,
            failure: failure.and_then(|value| Failure::parse(&value)),
            checks,
            receipt,
        },
    ))
}
