//! Runs the Azure tests once per configured interval. A run that cannot read records
//! insufficient evidence; nothing turns the schedule off. A connector disconnected on the
//! Connectors screen starts no run until it is reconnected.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use open_compliance_api::google_workspace::REQUEST_TIMEOUT;

use super::{Config, run};
use crate::{connector_contract::Provider, github_schedule::POLL_INTERVAL};

/// Serializes run starts of one workspace across server instances.
const LOCK_KEY: &str = "azure_runs:";

/// The HTTP client of every Azure read, with the connectors' per-request timeout.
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

/// Starts a run when the connector is connected and none started within the interval.
/// Returns the new run's ID.
pub(crate) async fn claim_due(pool: &PgPool, config: &Config) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, &config.workspace).await?;
    let id = sqlx::query_scalar(
        "INSERT INTO azure_runs (workspace_id)
         SELECT $1 WHERE NOT EXISTS (
             SELECT 1 FROM azure_runs
             WHERE workspace_id = $1
               AND started_at > statement_timestamp() - make_interval(hours => $2))
           AND NOT EXISTS (
             SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = $3 AND disconnected_at IS NOT NULL)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.interval_hours)
    .bind(Provider::Azure.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Starts a run an operator asked for, unless one that started within the interval is still
/// running. The caller has checked that the connector is connected.
pub(crate) async fn claim_requested(
    connection: &mut PgConnection,
    config: &Config,
    member: &str,
) -> Result<Option<i64>, sqlx::Error> {
    lock(connection, &config.workspace).await?;
    sqlx::query_scalar(
        "INSERT INTO azure_runs (workspace_id, requested_by_member_id)
         SELECT $1, $3 WHERE NOT EXISTS (
             SELECT 1 FROM azure_runs
             WHERE workspace_id = $1 AND finished_at IS NULL
               AND started_at > statement_timestamp() - make_interval(hours => $2))
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.interval_hours)
    .bind(member)
    .fetch_optional(connection)
    .await
}

/// When the next scheduled run is due: one interval after the latest start.
pub(crate) async fn next_run_at(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(started_at) + make_interval(hours => $2), statement_timestamp())
         FROM azure_runs WHERE workspace_id = $1",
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
            tracing::info!(subscriptions = summary.subscriptions, "Azure run complete");
        }
        Ok(summary) => {
            tracing::warn!(
                subscriptions = summary.subscriptions,
                reason = summary.gap.map(|gap| gap.as_str()),
                "Azure run incomplete"
            );
        }
        Err(_) => tracing::error!("Azure run could not be recorded"),
    }
}

pub(crate) async fn run(pool: PgPool, config: Arc<Config>) {
    let client = match client() {
        Ok(client) => client,
        Err(_) => {
            tracing::error!("Azure schedule could not start its HTTP client");
            return;
        }
    };
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        match claim_due(&pool, &config).await {
            Ok(Some(id)) => execute_logged(&pool, &config, &client, id).await,
            Ok(None) => {}
            Err(_) => tracing::warn!("Azure schedule could not read its last run"),
        }
    }
}
