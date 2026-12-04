//! Runs the Google Cloud tests on the schedule an operator saved for the workspace. A run
//! that cannot read records insufficient evidence; nothing turns the schedule off.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use super::{Config, run};
use open_compliance_api::google_workspace::REQUEST_TIMEOUT;

use crate::{github_schedule::POLL_INTERVAL, github_schedule_store::LEASE_SECONDS};

/// Serializes run starts of one workspace across server instances.
const LOCK_KEY: &str = "google_cloud_runs:";

/// The schedule an operator saved for the workspace.
#[derive(Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudSchedule)]
pub(crate) struct Schedule {
    pub(crate) enabled: bool,
    pub(crate) interval_hours: i32,
    /// Null while the schedule is off.
    #[schema(required = true)]
    pub(crate) next_run_at: Option<DateTime<Utc>>,
}

pub(crate) fn client() -> reqwest::Result<reqwest::Client> {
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

/// Starts a scheduled run when the saved schedule is due and no run is in progress, and
/// moves the next due time one interval on. Returns the new run's ID.
pub(crate) async fn claim_due(pool: &PgPool, config: &Config) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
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
/// transaction; the run starts when it commits.
pub(crate) async fn claim_requested(
    connection: &mut PgConnection,
    config: &Config,
    member: &str,
) -> Result<Option<i64>, sqlx::Error> {
    lock(connection, &config.workspace).await?;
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

/// Gives a run in progress a fresh lease. A run renews it after each project it reads; a lease
/// nobody renews is a run no instance is working on.
pub(crate) async fn renew_lease(
    pool: &PgPool,
    workspace: &str,
    run: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE google_cloud_runs
         SET lease_expires_at = statement_timestamp() + make_interval(secs => $3)
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL",
    )
    .bind(workspace)
    .bind(run)
    .bind(f64::from(LEASE_SECONDS))
    .execute(pool)
    .await
    .map(|_| ())
}

/// Closes the workspace's unfinished runs whose lease has expired as incomplete, so a run a
/// restart cut off no longer counts as in progress. A run another instance is still reading
/// keeps its lease and stays open. The schedule task calls it once when the server starts.
pub(crate) async fn close_interrupted(pool: &PgPool, config: &Config) -> Result<u64, sqlx::Error> {
    close(pool, config, None).await
}

/// Closes one unfinished run, or every unfinished run of the workspace whose lease has
/// expired, as incomplete.
async fn close(pool: &PgPool, config: &Config, run: Option<i64>) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
    let closed = sqlx::query(
        "UPDATE google_cloud_runs
         SET finished_at = statement_timestamp(), projects = 0, complete = false
         WHERE workspace_id = $1 AND finished_at IS NULL
           AND CASE WHEN $2::bigint IS NULL THEN lease_expires_at <= statement_timestamp()
                    ELSE id = $2 END",
    )
    .bind(&config.workspace)
    .bind(run)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(closed)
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
pub(crate) async fn save(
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

pub(crate) async fn execute_logged(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    id: i64,
) {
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
        Err(_) => {
            tracing::error!("Google Cloud run could not be recorded");
            if close(pool, config, Some(id)).await.is_err() {
                tracing::warn!("Google Cloud run could not be closed as incomplete");
            }
        }
    }
}

pub(crate) async fn run(pool: PgPool, config: Arc<Config>) {
    let client = match client() {
        Ok(client) => client,
        Err(_) => {
            tracing::error!("Google Cloud schedule could not start its HTTP client");
            return;
        }
    };
    if close_interrupted(&pool, &config).await.is_err() {
        tracing::warn!("Google Cloud schedule could not close runs a restart interrupted");
    }
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        match claim_due(&pool, &config).await {
            Ok(Some(id)) => execute_logged(&pool, &config, &client, id).await,
            Ok(None) => {}
            Err(_) => tracing::warn!("Google Cloud schedule could not read its last run"),
        }
    }
}
