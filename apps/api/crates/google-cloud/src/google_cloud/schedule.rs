//! Runs the Google Cloud tests on the schedule an operator saved for the workspace. A run
//! that cannot read records insufficient evidence; nothing turns the schedule off.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use super::{
    Config, Scope,
    run::{self, RunError},
};
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

use crate::{
    checks,
    connector_contract::{
        Provider,
        schedule::{LEASE_SECONDS, POLL_INTERVAL, UNRECORDED_RETRY_HOURS},
    },
    connector_inventory,
};

/// Serializes run starts of one workspace across server instances.
const LOCK_KEY: &str = "google_cloud_runs:";

/// The schedule an operator saved for the workspace.
#[derive(Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudSchedule)]
pub(crate) struct Schedule {
    pub(crate) enabled: bool,
    pub(crate) interval_hours: i32,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    pub(crate) next_run_at: Option<DateTime<Utc>>,
}

pub fn client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

async fn lock(connection: &mut PgConnection, workspace: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{LOCK_KEY}{workspace}"))
        .execute(connection)
        .await
        .map(|_| ())
}

/// Starts a scheduled run when the saved schedule is due, no run is in progress and the
/// connector is not disconnected in the inventory, and moves the next due time one interval
/// on. While it is disconnected the due time stays where it is, so reconnecting starts one
/// run. A run whose lease has expired is closed first, so it no longer counts as in progress.
/// Returns the new run's ID.
pub async fn claim_due(pool: &PgPool, config: &Config) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    connector_inventory::lock_provider(&mut tx, &config.workspace, Provider::GoogleCloud).await?;
    if connector_inventory::disconnected_held(&mut tx, &config.workspace, Provider::GoogleCloud)
        .await?
    {
        return Ok(None);
    }
    lock(&mut tx, &config.workspace).await?;
    close_runs(&mut tx, &config.workspace, None).await?;
    let id = sqlx::query_scalar(
        "WITH due AS (
             UPDATE google_cloud_schedules
             SET next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
             WHERE workspace_id = $1 AND enabled AND next_due_at <= statement_timestamp()
               AND NOT EXISTS (
                   SELECT 1 FROM google_cloud_runs
                   WHERE workspace_id = $1 AND finished_at IS NULL)
             RETURNING workspace_id)
         INSERT INTO google_cloud_runs (workspace_id, lease_expires_at)
         SELECT workspace_id, statement_timestamp() + make_interval(secs => $2) FROM due
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Starts a run an operator asked for, unless a run is still in progress, in the caller's
/// transaction; the run starts when it commits. A run whose lease has expired is closed
/// first, so it no longer counts as in progress.
pub async fn claim_requested(
    connection: &mut PgConnection,
    config: &Config,
    member: &str,
) -> Result<Option<i64>, sqlx::Error> {
    lock(connection, &config.workspace).await?;
    close_runs(connection, &config.workspace, None).await?;
    sqlx::query_scalar(
        "INSERT INTO google_cloud_runs (workspace_id, requested_by_member_id, lease_expires_at)
         SELECT $1, $2, statement_timestamp() + make_interval(secs => $3) WHERE NOT EXISTS (
             SELECT 1 FROM google_cloud_runs WHERE workspace_id = $1 AND finished_at IS NULL)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(member)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(connection)
    .await
}

/// Gives a run in progress a fresh lease, and keeps the run open until the caller's
/// transaction ends. A run renews it with each project it records; a lease nobody renews is a
/// run no instance is working on. False when the run was closed meanwhile.
pub async fn renew_lease(
    connection: &mut PgConnection,
    workspace: &str,
    run: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE google_cloud_runs
         SET lease_expires_at = statement_timestamp() + make_interval(secs => $3)
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL",
    )
    .bind(workspace)
    .bind(run)
    .bind(f64::from(LEASE_SECONDS))
    .execute(connection)
    .await
    .map(|done| done.rows_affected() == 1)
}

/// Makes the read a stopped server left unfinished due again once its lease ends. A claim moves
/// the next read a whole interval ahead before it starts.
async fn resume_interrupted(pool: &PgPool, config: &Config) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE google_cloud_schedules s SET next_due_at = r.lease_expires_at
         FROM google_cloud_runs r
         WHERE s.workspace_id = $1 AND r.workspace_id = s.workspace_id
           AND r.finished_at IS NULL AND s.next_due_at > r.lease_expires_at",
    )
    .bind(&config.workspace)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Closes the workspace's unfinished runs whose lease has expired as incomplete, so a run a
/// restart cut off no longer counts as in progress. A run another instance is still reading
/// keeps its lease and stays open. The schedule task calls it when the server starts; every
/// claim closes expired runs too, so a run that was cut off later is closed as well.
pub async fn close_interrupted(pool: &PgPool, config: &Config) -> Result<u64, sqlx::Error> {
    close(pool, config, None).await
}

/// Closes one unfinished run, or every unfinished run of the workspace whose lease has
/// expired, as incomplete.
async fn close(pool: &PgPool, config: &Config, run: Option<i64>) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
    let closed = close_runs(&mut tx, &config.workspace, run).await?;
    tx.commit().await?;
    Ok(closed)
}

/// Closes a run that could not be recorded, and makes the next read due within
/// [`UNRECORDED_RETRY_HOURS`]: the claim had moved it a whole interval ahead.
async fn close_unrecorded(pool: &PgPool, config: &Config, run: i64) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
    if close_runs(&mut tx, &config.workspace, Some(run)).await? > 0 {
        sqlx::query(
            "UPDATE google_cloud_schedules
             SET next_due_at =
                 LEAST(next_due_at, statement_timestamp() + make_interval(hours => $2))
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(&config.workspace)
        .bind(UNRECORDED_RETRY_HOURS)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// The close itself, in a transaction that holds the workspace lock.
async fn close_runs(
    connection: &mut PgConnection,
    workspace: &str,
    run: Option<i64>,
) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE google_cloud_runs
         SET finished_at = statement_timestamp(), projects = 0, complete = false
         WHERE workspace_id = $1 AND finished_at IS NULL
           AND CASE WHEN $2::bigint IS NULL THEN lease_expires_at <= statement_timestamp()
                    ELSE id = $2 END",
    )
    .bind(workspace)
    .bind(run)
    .execute(connection)
    .await
    .map(|done| done.rows_affected())
}

/// The workspace's saved schedule, if an operator saved one.
pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Schedule>, sqlx::Error> {
    sqlx::query_as(
        "SELECT enabled, interval_hours, CASE WHEN enabled THEN next_due_at END AS next_run_at
         FROM google_cloud_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Saves the operator's schedule. An enabled schedule first runs one interval after the
/// save; Run now covers the first result.
pub async fn save(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    interval_hours: i32,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO google_cloud_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp() + make_interval(hours => $2), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = EXCLUDED.next_due_at,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(interval_hours)
    .bind(enabled)
    .bind(member)
    .execute(connection)
    .await
    .map(|_| ())
}

pub async fn execute_logged(pool: &PgPool, config: &Config, client: &reqwest::Client, id: i64) {
    match run::execute(pool, config, client, id).await {
        Ok(summary) if summary.complete() => {
            tracing::info!(projects = summary.projects, "Google Cloud run complete");
        }
        Ok(summary) => {
            tracing::warn!(
                projects = summary.projects,
                reason = summary.gap.map(|gap| gap.as_str()),
                "Google Cloud run incomplete"
            );
        }
        Err(RunError::Closed) => {
            tracing::warn!("Google Cloud run was closed as incomplete while it was reading");
        }
        Err(RunError::Disconnected) => {
            tracing::info!("Google Cloud run stopped: the connector is disconnected");
            if close(pool, config, Some(id)).await.is_err() {
                tracing::warn!("Google Cloud run could not be closed as incomplete");
            }
        }
        Err(RunError::Database(error)) => {
            tracing::error!(%error, "Google Cloud run could not be recorded");
            if close_unrecorded(pool, config, id).await.is_err() {
                tracing::warn!("Google Cloud run could not be closed as incomplete");
            }
        }
    }
}

pub async fn run(pool: PgPool, config: Arc<Config>) {
    let client = match client() {
        Ok(client) => client,
        Err(_) => {
            tracing::error!("Google Cloud schedule could not start its HTTP client");
            return;
        }
    };
    // Before the close below, which would leave nothing to tell the run was cut off.
    if resume_interrupted(&pool, &config).await.is_err() {
        tracing::warn!("Google Cloud schedule could not resume a run a restart interrupted");
    }
    if close_interrupted(&pool, &config).await.is_err() {
        tracing::warn!("Google Cloud schedule could not close runs a restart interrupted");
    }
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    // In organization scope a complete run says which projects there are.
    let mut noted = matches!(config.scope, Scope::Organization(_));
    loop {
        ticker.tick().await;
        if let (false, Scope::Projects(ids)) = (noted, &config.scope) {
            noted = checks::note_configured_targets(
                &pool,
                &config.workspace,
                Provider::GoogleCloud,
                ids,
            )
            .await
            .unwrap_or_else(|_| {
                tracing::warn!("Google Cloud schedule could not record which projects it reads");
                false
            });
        }
        match claim_due(&pool, &config).await {
            Ok(Some(id)) => execute_logged(&pool, &config, &client, id).await,
            Ok(None) => {}
            Err(_) => tracing::warn!("Google Cloud schedule could not read its last run"),
        }
    }
}
