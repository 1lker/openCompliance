//! Runs the Google Cloud tests once per configured interval. A run that cannot read
//! records insufficient evidence; nothing turns the schedule off.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use super::{Config, run};
use open_compliance_api::google_workspace::REQUEST_TIMEOUT;

use crate::github_schedule::POLL_INTERVAL;

/// Serializes run starts of one workspace across server instances.
const LOCK_KEY: &str = "google_cloud_runs:";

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

/// Starts a run when none started within the interval. Returns the new run's ID.
pub(crate) async fn claim_due(pool: &PgPool, config: &Config) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
    let id = sqlx::query_scalar(
        "INSERT INTO google_cloud_runs (workspace_id)
         SELECT $1 WHERE NOT EXISTS (
             SELECT 1 FROM google_cloud_runs
             WHERE workspace_id = $1
               AND started_at > statement_timestamp() - make_interval(hours => $2))
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.interval_hours)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Starts a run an operator asked for, unless one started within the interval is still
/// running.
pub(crate) async fn claim_requested(
    pool: &PgPool,
    config: &Config,
    member: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
    let id = sqlx::query_scalar(
        "INSERT INTO google_cloud_runs (workspace_id, requested_by_member_id)
         SELECT $1, $3 WHERE NOT EXISTS (
             SELECT 1 FROM google_cloud_runs
             WHERE workspace_id = $1 AND finished_at IS NULL
               AND started_at > statement_timestamp() - make_interval(hours => $2))
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.interval_hours)
    .bind(member)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// When the next scheduled run is due: one interval after the latest start.
pub(crate) async fn next_run_at(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(started_at) + make_interval(hours => $2), statement_timestamp())
         FROM google_cloud_runs WHERE workspace_id = $1",
    )
    .bind(&config.workspace)
    .bind(config.interval_hours)
    .fetch_one(connection)
    .await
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
        Err(_) => tracing::error!("Google Cloud run could not be recorded"),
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
