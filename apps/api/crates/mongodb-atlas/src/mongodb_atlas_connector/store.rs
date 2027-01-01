//! Persistence for MongoDB Atlas connections, check schedules, run leases, and run receipts.
//! Backed by `mongodb_atlas_connections`, `mongodb_atlas_check_schedules`, and
//! `mongodb_atlas_runs` from `0160_platform_connectors_b.sql`.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use super::{
    Failure, Trigger,
    rules::{Parameters, Receipt, RuleOutcome},
};
use crate::{
    access::Member,
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    people::{PersonRef, person_sql},
    saved_settings,
};

/// A stored MongoDB Atlas connection. The sealed client secret never prints or leaves the server.
#[derive(FromRow)]
pub(crate) struct Stored {
    pub(crate) target_id: String,
    pub(crate) target_name: String,
    pub(crate) client_id: String,
    pub(crate) sealed_client_secret: Vec<u8>,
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
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// Ensures `target_name` satisfies `CHECK (length(target_name) BETWEEN 1 AND 256)`.
pub(crate) fn normalize_target_name(name: &str, fallback_id: &str) -> String {
    let source = if name.trim().is_empty() {
        fallback_id.trim()
    } else {
        name.trim()
    };
    let clipped: String = source.chars().take(256).collect();
    if clipped.is_empty() {
        super::rules::TARGET_DEFAULT.to_owned()
    } else {
        clipped
    }
}

pub(crate) async fn connection(
    connection: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<Stored>, sqlx::Error> {
    let query = format!(
        "SELECT c.target_id, c.target_name, c.client_id, c.sealed_client_secret,
                c.config_json, c.claim_fence, c.connected_at,
                {} AS connected_by
         FROM mongodb_atlas_connections c
         WHERE c.workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, Stored>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

pub(crate) struct NewConnection<'a> {
    pub(crate) target_id: &'a str,
    pub(crate) target_name: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) sealed_client_secret: &'a [u8],
    pub(crate) parameters: &'a Parameters,
}

pub(crate) async fn connect(
    connection: &mut PgConnection,
    member: &Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    let target_name = normalize_target_name(new.target_name, new.target_id);
    sqlx::query(
        "INSERT INTO mongodb_atlas_connections
             (workspace_id, target_id, target_name, client_id, sealed_client_secret,
              config_json, connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id) DO UPDATE SET
             target_id = EXCLUDED.target_id,
             target_name = EXCLUDED.target_name,
             client_id = EXCLUDED.client_id,
             sealed_client_secret = EXCLUDED.sealed_client_secret,
             config_json = EXCLUDED.config_json,
             claim_fence = nextval('mongodb_atlas_connection_fence'),
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.target_id)
    .bind(&target_name)
    .bind(new.client_id)
    .bind(new.sealed_client_secret)
    .bind(Json(new.parameters))
    .bind(&member.member_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Locks the connection row and checks whether its claim fence still matches.
pub(crate) async fn still_connected(
    connection: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM mongodb_atlas_connections WHERE workspace_id = $1 FOR UPDATE",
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
    let target_name = normalize_target_name(target_name, target_id);
    sqlx::query("UPDATE mongodb_atlas_connections SET target_name = $2 WHERE workspace_id = $1")
        .bind(workspace)
        .bind(&target_name)
        .execute(connection)
        .await?;
    Ok(())
}

pub(crate) async fn disconnect(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM mongodb_atlas_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "UPDATE mongodb_atlas_check_schedules
         SET enabled = false, lease_until = NULL, claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(connection)
    .await?;
    Ok(())
}

/// Schedule state read from `mongodb_atlas_check_schedules`.
#[derive(Debug, FromRow)]
pub(crate) struct ScheduleRow {
    pub(crate) interval_hours: Option<i32>,
    pub(crate) enabled: bool,
    pub(crate) next_due_at: Option<DateTime<Utc>>,
    pub(crate) running: bool,
}

pub(crate) async fn read_schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ScheduleRow>, sqlx::Error> {
    sqlx::query_as::<_, ScheduleRow>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false) AS running
         FROM mongodb_atlas_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn save_schedule(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    interval_hours: i32,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO mongodb_atlas_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN mongodb_atlas_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(
                     mongodb_atlas_check_schedules.next_due_at,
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

/// A run's exclusive lease claim on the workspace's schedule row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

const TAKE_LEASE: &str = "claim_fence = mongodb_atlas_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a due scheduled run when enabled, connected, not paused by installation identity, not
/// disconnected in `connector_inventory`, and unleased, advancing `next_due_at` only when a claim
/// is taken. `only` is the one workspace the server serves. Without it, the claim takes the
/// schedule due longest among the workspaces that connect with a client secret of their own.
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
               SELECT 1 FROM mongodb_atlas_connections c
               WHERE c.workspace_id = {schedule}.workspace_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory i
               WHERE i.workspace_id = {schedule}.workspace_id
                 AND i.provider = 'mongodb_atlas'
                 AND i.disconnected_at IS NOT NULL
           )"
        )
    };
    let workspace = match only {
        Some(_) => "$2".to_owned(),
        None => format!(
            "(SELECT s.workspace_id FROM mongodb_atlas_check_schedules s
              WHERE {} AND {}
              ORDER BY s.next_due_at, s.workspace_id LIMIT 1 FOR UPDATE OF s SKIP LOCKED)",
            due("s"),
            saved_settings::in_use_sql(
                "s.workspace_id",
                Provider::MongodbAtlas,
                &[super::CLIENT_SECRET_FILE]
            ),
        ),
    };
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let statement = format!(
        "UPDATE mongodb_atlas_check_schedules
         SET {TAKE_LEASE},
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = {workspace} AND {}
         RETURNING workspace_id, claim_fence",
        due("mongodb_atlas_check_schedules"),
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

/// Takes the lease for an on-demand operator run. Returns `None` while another run holds it.
pub(crate) async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        Provider::MongodbAtlas,
        workspace,
    )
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
        "SELECT true FROM mongodb_atlas_check_schedules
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
        "UPDATE mongodb_atlas_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Summary of one rule recorded in a MongoDB Atlas run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasTestResult)]
pub struct TestResult {
    pub rule_id: String,
    pub check_id: String,
    pub outcome: RuleOutcome,
    pub description: String,
}

/// A recorded MongoDB Atlas collection run as returned by the API.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasRun)]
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

#[derive(FromRow)]
struct RunRow {
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<String>,
    checks: Json<Vec<TestResult>>,
    receipt: Json<Receipt>,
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
        "INSERT INTO mongodb_atlas_runs
             (workspace_id, target_id, trigger, requested_by_member_id, started_at,
              finished_at, complete, failure, checks, receipt)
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

pub(crate) async fn latest_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Run>, sqlx::Error> {
    let row = sqlx::query_as::<_, RunRow>(
        "SELECT trigger, started_at, finished_at, complete, failure, checks, receipt
         FROM mongodb_atlas_runs
         WHERE workspace_id = $1
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(row.map(|row| Run {
        trigger: if row.trigger == "manual" {
            Trigger::Manual
        } else {
            Trigger::Scheduled
        },
        started_at: row.started_at,
        finished_at: row.finished_at,
        complete: row.complete,
        failure: row.failure.as_deref().and_then(Failure::parse),
        checks: row.checks.0,
        receipt: row.receipt.0,
    }))
}
