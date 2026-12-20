//! JumpCloud connection and run persistence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    Failure, Trigger,
    rules::{self, Outcome, Receipt},
};
use crate::{
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    people::{PersonRef, person_sql},
    saved_settings, test_settings,
};

/// Column limit of `jumpcloud_connections.org_name` (`CHECK (length(org_name) BETWEEN 1 AND 256)`
/// in `0158_jumpcloud_connector.sql`). PostgreSQL `length(text)` counts Unicode characters.
pub(crate) const MAX_ORG_NAME_CHARS: usize = 256;

/// Trims and bounds an organisation display name to fit `jumpcloud_connections.org_name`, falling
/// back to `org_id` when blank so the migration column check never rejects untrusted JumpCloud
/// JSON.
pub(crate) fn bounded_org_name(org_name: &str, org_id: &str) -> String {
    let trimmed = org_name.trim();
    let bounded: String = trimmed
        .chars()
        .take(MAX_ORG_NAME_CHARS)
        .collect::<String>()
        .trim_end()
        .to_owned();
    if bounded.is_empty() {
        org_id.trim().chars().take(MAX_ORG_NAME_CHARS).collect()
    } else {
        bounded
    }
}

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

/// A claimed connection lease for one scheduled or manual run. The sealed API key never leaves the
/// server and is omitted from `Debug`.
#[derive(FromRow)]
pub(crate) struct Claimed {
    pub(crate) org_id: String,
    pub(crate) org_name: String,
    pub(crate) send_org_header: bool,
    pub(crate) provider_id: Option<String>,
    pub(crate) sealed_api_key: Vec<u8>,
    pub(crate) claim_fence: i64,
}

impl std::fmt::Debug for Claimed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Claimed")
            .field("org_id", &self.org_id)
            .field("org_name", &self.org_name)
            .field("provider_id", &self.provider_id)
            .field("claim_fence", &self.claim_fence)
            .finish_non_exhaustive()
    }
}

/// Result of attempting to claim a manual run lease on the workspace's JumpCloud connection.
#[derive(Debug)]
pub(crate) enum ManualClaim {
    /// No connection row exists for this workspace.
    NotConnected,
    /// Another scheduled or manual run currently holds the lease.
    AlreadyRunning,
    /// Lease acquired and `claim_fence` advanced.
    Claimed(Claimed),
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
    sqlx::query_as::<_, Stored>(sqlx::AssertSqlSafe(&query[..]))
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
/// in-flight run from an earlier connection records nothing. Returns the previously connected
/// `org_id`, if any.
pub(crate) async fn connect(
    connection: &mut PgConnection,
    member: &crate::access::Member,
    new: NewConnection<'_>,
) -> Result<Option<String>, sqlx::Error> {
    let previous_org_id = sqlx::query_scalar::<_, String>(
        "SELECT org_id FROM jumpcloud_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *connection)
    .await?;
    let org_name = bounded_org_name(new.org_name, new.org_id);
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
    .bind(&org_name)
    .bind(new.send_org_header)
    .bind(new.provider_id)
    .bind(new.sealed_api_key)
    .bind(new.interval_hours)
    .bind(new.enabled)
    .bind(&member.member_id)
    .execute(connection)
    .await?;
    Ok(previous_org_id)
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
    org_id: &str,
    org_name: &str,
) -> Result<(), sqlx::Error> {
    let org_name = bounded_org_name(org_name, org_id);
    sqlx::query(
        "UPDATE jumpcloud_connections SET org_name = $2, updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(&org_name)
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

/// The workspaces that connect with an API key of their own and have a scheduled run that can start
/// now, the one due longest first. One that is running or turned off keeps its due time, so it would
/// come first in every pass.
pub(crate) async fn due_workspaces(
    executor: impl sqlx::PgExecutor<'_>,
) -> Result<Vec<String>, sqlx::Error> {
    let in_use =
        saved_settings::in_use_sql("c.workspace_id", Provider::Jumpcloud, super::API_KEY_FILE);
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT c.workspace_id FROM jumpcloud_connections c
          WHERE c.enabled AND c.next_due_at <= statement_timestamp()
            AND (c.lease_until IS NULL OR c.lease_until <= statement_timestamp())
            AND NOT EXISTS (
                SELECT 1 FROM connector_inventory i
                WHERE i.workspace_id = c.workspace_id AND i.provider = 'jumpcloud'
                  AND i.disconnected_at IS NOT NULL
            )
            AND {in_use}
          ORDER BY c.next_due_at, c.workspace_id"
    )))
    .fetch_all(executor)
    .await
}

/// Claims the workspace's scheduled run when enabled, due and unleased, moving `next_due_at` one
/// interval ahead and advancing `claim_fence` so any earlier run cannot record under this claim.
pub(crate) async fn claim_due(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claimed>, sqlx::Error> {
    if crate::installation_identity::is_paused_held(&mut *connection).await? {
        return Ok(None);
    }
    sqlx::query_as::<_, Claimed>(
        "UPDATE jumpcloud_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             claim_fence = nextval('jumpcloud_connection_fence'),
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $1
           AND enabled
           AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING org_id, org_name, send_org_header, provider_id, sealed_api_key, claim_fence",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(connection)
    .await
}

/// Claims a manual run, consuming any due read but leaving future runs in place. Advances
/// `claim_fence` so any earlier outlived run cannot record under this claim. Must run inside a
/// transaction so the `FOR UPDATE` lock and `UPDATE` are atomic.
pub(crate) async fn claim_manual(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<ManualClaim, sqlx::Error> {
    let running = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT lease_until > statement_timestamp()
         FROM jumpcloud_connections
         WHERE workspace_id = $1
         FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?;
    match running {
        None => Ok(ManualClaim::NotConnected),
        Some(Some(true)) => Ok(ManualClaim::AlreadyRunning),
        Some(None | Some(false)) => {
            let claimed = sqlx::query_as::<_, Claimed>(
                "UPDATE jumpcloud_connections
                 SET lease_until = statement_timestamp() + make_interval(secs => $2),
                     next_due_at = CASE WHEN enabled AND next_due_at <= statement_timestamp()
                         THEN statement_timestamp() + make_interval(hours => interval_hours)
                         ELSE next_due_at END,
                     claim_fence = nextval('jumpcloud_connection_fence')
                 WHERE workspace_id = $1
                 RETURNING org_id, org_name, send_org_header, provider_id, sealed_api_key,
                           claim_fence",
            )
            .bind(workspace)
            .bind(f64::from(LEASE_SECONDS))
            .fetch_one(connection)
            .await?;
            Ok(ManualClaim::Claimed(claimed))
        }
    }
}

/// Releases the lease held by `claim_fence`, and no later connection or claim.
pub(crate) async fn release(
    connection: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE jumpcloud_connections SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(workspace)
    .bind(claim_fence)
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

/// Returns whether `workspace` already has a JumpCloud row in `device_rosters`.
///
/// Used so JumpCloud identity-only workspaces (HTTP 403 on `/api/systems` or zero enrolled
/// systems) do not clobber another MDM's device roster, while workspaces where JumpCloud has
/// previously recorded a roster still overwrite stale data on later failures or scope loss.
pub(crate) async fn has_device_roster(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM device_rosters WHERE workspace_id = $1 AND provider = 'jumpcloud')",
    )
    .bind(workspace)
    .fetch_one(connection)
    .await
}

/// Whether `jumpcloud.disk-encryption` has both its required operator parameter
/// (`max_days_since_last_checkin`) currently set and a decided latest run for `(workspace, org_id)`.
pub async fn disk_encryption_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    org_id: &str,
) -> Result<bool, sqlx::Error> {
    let settings =
        test_settings::resolve(connection, workspace, &rules::DISK_ENCRYPTION_PARAMETERS).await?;
    if !rules::disk_encryption_settings_decided(&settings) {
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, Option<Json<Vec<test_settings::Setting>>>>(
        "SELECT receipt #> '{inputs,diskEncryptionSettings}'
         FROM jumpcloud_runs
         WHERE workspace_id = $1 AND org_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(org_id)
    .fetch_optional(connection)
    .await?;
    Ok(latest.flatten().is_some_and(|Json(values)| {
        let run_settings = rules::disk_encryption_settings_from_vec(values);
        rules::disk_encryption_settings_decided(&run_settings)
    }))
}
