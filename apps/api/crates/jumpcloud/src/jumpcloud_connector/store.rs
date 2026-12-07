//! JumpCloud connection and run persistence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    Failure, Trigger,
    rules::{Outcome, Receipt},
};
use crate::{
    connector_contract::schedule::LEASE_SECONDS,
    people::{PersonRef, person_sql},
};

/// A stored JumpCloud connection. The sealed API key never leaves the server.
#[derive(FromRow)]
pub(crate) struct Stored {
    pub(crate) org_id: String,
    pub(crate) org_name: String,
    pub(crate) send_org_header: bool,
    pub(crate) provider_id: Option<String>,
    pub(crate) sealed_api_key: Vec<u8>,
    pub(crate) interval_hours: Option<i32>,
    pub(crate) enabled: bool,
    pub(crate) next_due_at: Option<DateTime<Utc>>,
    pub(crate) running: bool,
    pub(crate) claim_fence: i64,
    pub(crate) connected_at: DateTime<Utc>,
    pub(crate) connected_by: Json<PersonRef>,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Stored")
            .field("org_id", &self.org_id)
            .field("org_name", &self.org_name)
            .field("provider_id", &self.provider_id)
            .finish_non_exhaustive()
    }
}

pub(crate) async fn connection(
    connection: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<Stored>, sqlx::Error> {
    let query = format!(
        "SELECT org_id, org_name, send_org_header, provider_id, sealed_api_key,
                interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false) AS running,
                claim_fence, connected_at,
                {} AS connected_by
         FROM jumpcloud_connections c WHERE workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, Stored>(&query)
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// The connected JumpCloud organisation ID of `workspace`, or `None` when disconnected.
pub async fn connected_org(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT org_id FROM jumpcloud_connections WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// The enabled schedule interval of `workspace` in hours, or `None` when not scheduled or
/// disconnected.
pub async fn scheduled_interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM jumpcloud_connections WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
    .map(Option::flatten)
}

pub(crate) struct NewConnection<'a> {
    pub(crate) org_id: &'a str,
    pub(crate) org_name: &'a str,
    pub(crate) send_org_header: bool,
    pub(crate) provider_id: Option<&'a str>,
    pub(crate) sealed_api_key: &'a [u8],
    pub(crate) interval_hours: Option<i32>,
    pub(crate) enabled: bool,
}

/// Stores or replaces the workspace's JumpCloud connection and raises `claim_fence` so any
/// in-flight run from an earlier connection records nothing.
pub(crate) async fn connect(
    connection: &mut PgConnection,
    member: &crate::access::Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO jumpcloud_connections
             (workspace_id, org_id, org_name, send_org_header, provider_id, sealed_api_key,
              interval_hours, enabled, next_due_at, connected_by_member_id, updated_by_member_id)
         VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8,
             CASE WHEN $7 IS NOT NULL THEN statement_timestamp() ELSE NULL END,
             $9, $9
         )
         ON CONFLICT (workspace_id) DO UPDATE SET
             org_id = EXCLUDED.org_id,
             org_name = EXCLUDED.org_name,
             send_org_header = EXCLUDED.send_org_header,
             provider_id = EXCLUDED.provider_id,
             sealed_api_key = EXCLUDED.sealed_api_key,
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = EXCLUDED.next_due_at,
             lease_until = NULL,
             claim_fence = nextval('jumpcloud_connection_fence'),
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp(),
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.org_id)
    .bind(new.org_name)
    .bind(new.send_org_header)
    .bind(new.provider_id)
    .bind(new.sealed_api_key)
    .bind(new.interval_hours)
    .bind(new.enabled)
    .bind(&member.member_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Locks the connection and returns whether it is still the one with `claim_fence`.
pub(crate) async fn still_connected(
    connection: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM jumpcloud_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?
        == Some(claim_fence))
}

pub(crate) async fn refresh_org_name(
    connection: &mut PgConnection,
    workspace: &str,
    org_name: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE jumpcloud_connections SET org_name = $2, updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(org_name)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn update_schedule(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    interval_hours: i32,
    enabled: bool,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE jumpcloud_connections
         SET interval_hours = $2,
             enabled = $3,
             next_due_at = CASE
                 WHEN enabled AND $3
                 THEN least(next_due_at, statement_timestamp() + make_interval(hours => $2))
                 ELSE statement_timestamp()
             END,
             updated_by_member_id = $4,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(interval_hours)
    .bind(enabled)
    .bind(member_id)
    .execute(connection)
    .await?;
    Ok(updated.rows_affected() == 1)
}

/// Deletes the connection row and its sealed API key, immediately stopping manual and scheduled
/// runs while preserving earlier runs, checks and receipts.
pub(crate) async fn disconnect(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let deleted = sqlx::query("DELETE FROM jumpcloud_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(deleted.rows_affected() == 1)
}

/// Claims the workspace's scheduled run when enabled, due and unleased, moving `next_due_at` one
/// interval ahead.
pub async fn claim_due(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE jumpcloud_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $1
           AND enabled
           AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING lease_until",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(connection)
    .await
}

pub async fn release(
    connection: &mut PgConnection,
    workspace: &str,
    lease: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE jumpcloud_connections SET lease_until = NULL
         WHERE workspace_id = $1 AND lease_until = $2",
    )
    .bind(workspace)
    .bind(lease)
    .execute(connection)
    .await?;
    Ok(())
}

/// One test's result recorded inside a JumpCloud run.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JumpcloudTestResult)]
pub struct TestResult {
    pub rule_id: String,
    pub check_id: String,
    pub outcome: Outcome,
    pub description: String,
}

#[derive(FromRow)]
pub(crate) struct StoredRun {
    pub(crate) trigger: String,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
    pub(crate) failure: Option<String>,
    pub(crate) checks: Json<Vec<TestResult>>,
    pub(crate) receipt: Json<Receipt>,
}

impl StoredRun {
    pub(crate) fn trigger_enum(&self) -> Trigger {
        if self.trigger == "manual" {
            Trigger::Manual
        } else {
            Trigger::Scheduled
        }
    }

    pub(crate) fn failure_enum(&self) -> Option<Failure> {
        self.failure.as_deref().and_then(Failure::parse)
    }
}

pub(crate) struct NewRun<'a> {
    pub(crate) org_id: &'a str,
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
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO jumpcloud_runs
             (workspace_id, org_id, trigger, requested_by_member_id, started_at, finished_at,
              complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(workspace)
    .bind(run.org_id)
    .bind(match run.trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(run.requested_by)
    .bind(run.started_at)
    .bind(run.finished_at)
    .bind(run.complete)
    .bind(run.failure.map(Failure::as_str))
    .bind(Json(run.checks))
    .bind(Json(run.receipt))
    .fetch_one(connection)
    .await
}

pub(crate) async fn latest_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<StoredRun>, sqlx::Error> {
    sqlx::query_as::<_, StoredRun>(
        "SELECT trigger, started_at, finished_at, complete, failure, checks, receipt
         FROM jumpcloud_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}
