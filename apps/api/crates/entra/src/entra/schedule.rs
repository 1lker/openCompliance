//! Runs the Microsoft Entra ID rule once per interval of the workspace's schedule, which an
//! operator sets on the Entra connection screen. A run that cannot read records insufficient evidence;
//! nothing but an operator turns the schedule off. A connector disconnected on the
//! Connectors screen starts no run until it is reconnected.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use super::{
    Config,
    run::{self, RunError},
};
use crate::connector_contract::{
    Provider,
    schedule::{LEASE_SECONDS, POLL_INTERVAL, hours_after_run, started_since_settings_saved},
};

/// Serializes run starts of one workspace across server instances.
const LOCK_KEY: &str = "entra_runs:";

/// A started run and the connector inventory row's change time when it started. The run reads
/// and stores its work only while the row is unchanged, so a disconnect during the run, even
/// one followed by a reconnect, stops it and stores nothing.
#[derive(Clone, Debug)]
pub struct Claim {
    pub id: i64,
    pub(crate) fence: Option<DateTime<Utc>>,
}

/// The HTTP client of every Microsoft Graph read, with the connectors' per-request timeout.
pub fn client() -> reqwest::Result<reqwest::Client> {
    open_compliance_connectors::microsoft_graph::http_client()
}

async fn lock(connection: &mut PgConnection, workspace: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{LOCK_KEY}{workspace}"))
        .execute(connection)
        .await
        .map(|_| ())
}

/// Starts a run when the workspace's schedule is on, the connector is connected, no run of the
/// configured tenant started within the schedule's interval and no run is in progress. A run
/// whose lease has expired is closed first, so it no longer counts as in progress. Returns the
/// new run's ID.
pub async fn claim_due(pool: &PgPool, config: &Config) -> Result<Option<Claim>, sqlx::Error> {
    claim_due_after(pool, config, None).await
}

/// [`claim_due`], which does not wait an interval after `interrupted`, the run a stopped server
/// left unfinished, once that run was closed because its lease ran out.
async fn claim_due_after(
    pool: &PgPool,
    config: &Config,
    interrupted: Option<i64>,
) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    lock(&mut tx, &config.workspace).await?;
    let fence = changed_at(&mut tx, &config.workspace).await?;
    close_expired(&mut tx, config).await?;
    let id = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO entra_runs (workspace_id, tenant_id, lease_expires_at)
         SELECT schedule.workspace_id, $4, statement_timestamp() + make_interval(secs => $3)
         FROM entra_check_schedules schedule
         WHERE schedule.workspace_id = $1 AND schedule.enabled
           AND NOT EXISTS (
             SELECT 1 FROM entra_runs
             WHERE workspace_id = $1
               AND (finished_at IS NULL
                    OR (tenant_id = $4
                        AND started_at > statement_timestamp()
                            - make_interval(hours => {})
                        AND (id = $5 AND NOT complete AND finished_at >= lease_expires_at)
                            IS NOT TRUE
                        AND {})))
           AND NOT EXISTS (
             SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = $2 AND disconnected_at IS NOT NULL)
         RETURNING id",
        hours_after_run(),
        started_since_settings_saved(Provider::Entra)
    )))
    .bind(&config.workspace)
    .bind(Provider::Entra.as_str())
    .bind(f64::from(LEASE_SECONDS))
    .bind(&config.tenant_id)
    .bind(interrupted)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id.map(|id| Claim { id, fence }))
}

/// The workspace's run that has not finished, if there is one.
async fn open_run(pool: &PgPool, workspace: &str) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM entra_runs WHERE workspace_id = $1 AND finished_at IS NULL
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(pool)
    .await
}

/// The inventory row's change time, held `FOR SHARE` until the caller's transaction ends.
pub(crate) async fn changed_at(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    crate::connector_inventory::changed_at(connection, workspace, Provider::Entra).await
}

/// Starts a run an operator asked for, unless a run is still in progress. A run whose lease
/// has expired is closed first, so it no longer counts as in progress. The caller has checked
/// that the connector is connected.
pub async fn claim_requested(
    connection: &mut PgConnection,
    config: &Config,
    member: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    lock(&mut *connection, &config.workspace).await?;
    let fence = changed_at(&mut *connection, &config.workspace).await?;
    close_expired(&mut *connection, config).await?;
    let id = sqlx::query_scalar(
        "INSERT INTO entra_runs (workspace_id, tenant_id, requested_by_member_id, lease_expires_at)
         SELECT $1, $4, $3, statement_timestamp() + make_interval(secs => $2) WHERE NOT EXISTS (
             SELECT 1 FROM entra_runs WHERE workspace_id = $1 AND finished_at IS NULL)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(f64::from(LEASE_SECONDS))
    .bind(member)
    .bind(&config.tenant_id)
    .fetch_optional(connection)
    .await?;
    Ok(id.map(|id| Claim { id, fence }))
}

/// Whether the connector is connected and unchanged since the run started, with the inventory
/// row held `FOR SHARE` until the caller's transaction ends.
pub(crate) async fn connected_since(
    connection: &mut PgConnection,
    workspace: &str,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(
        crate::connector_inventory::require_connected(connection, workspace, Provider::Entra)
            .await
            .is_ok()
            && changed_at(connection, workspace).await? == claim.fence,
    )
}

/// What renewing a run's lease found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renewal {
    Renewed,
    /// The run was closed meanwhile.
    Closed,
    /// The connector was disconnected, even if reconnected since, so the run can store
    /// nothing. Its lease is left as it is.
    Disconnected,
}

/// Gives a run in progress a fresh lease while the connector is still connected and unchanged
/// since the claim, in one transaction that holds the inventory row and then the run's row. A
/// run renews it once it has read the tenant; a lease nobody renews is a run no server
/// instance is working on, and the next claim closes it.
pub async fn renew_lease(
    pool: &PgPool,
    workspace: &str,
    claim: &Claim,
) -> Result<Renewal, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if !connected_since(&mut tx, workspace, claim).await? {
        return Ok(Renewal::Disconnected);
    }
    let renewed = sqlx::query(
        "UPDATE entra_runs
         SET lease_expires_at = statement_timestamp() + make_interval(secs => $3)
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL",
    )
    .bind(workspace)
    .bind(claim.id)
    .bind(f64::from(LEASE_SECONDS))
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    tx.commit().await?;
    Ok(if renewed {
        Renewal::Renewed
    } else {
        Renewal::Closed
    })
}

/// Closes the workspace's unfinished runs whose lease has expired as incomplete, in a
/// transaction that holds the workspace lock. A run a restart cut off no longer counts as in
/// progress, and a run that was still reading records nothing when it ends.
async fn close_expired(connection: &mut PgConnection, config: &Config) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE entra_runs
         SET finished_at = statement_timestamp(), complete = false
         WHERE workspace_id = $1 AND finished_at IS NULL
           AND lease_expires_at <= statement_timestamp()",
    )
    .bind(&config.workspace)
    .execute(connection)
    .await
    .map(|done| done.rows_affected())
}

/// When the next scheduled run is due, [`hours_after_run`] after the latest start of a run of the
/// configured tenant. None while the schedule is off or was never set up.
pub async fn next_run_at(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    Ok(
        sqlx::query_scalar::<_, Option<DateTime<Utc>>>(sqlx::AssertSqlSafe(format!(
            "SELECT COALESCE(
                    (SELECT max(started_at + make_interval(hours => {})) FROM entra_runs
                     WHERE workspace_id = $1 AND tenant_id = $2 AND {}),
                    statement_timestamp())
         FROM entra_check_schedules schedule
         WHERE schedule.workspace_id = $1 AND schedule.enabled",
            hours_after_run(),
            started_since_settings_saved(Provider::Entra)
        )))
        .bind(&config.workspace)
        .bind(&config.tenant_id)
        .fetch_optional(connection)
        .await?
        .flatten(),
    )
}

/// The workspace's schedule as an operator saved it: whether it is on and its interval.
pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<(bool, i32)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT enabled, interval_hours FROM entra_check_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Saves the workspace's schedule. The caller has checked the interval and the operator.
pub async fn save(
    connection: &mut PgConnection,
    workspace: &str,
    interval_hours: i32,
    enabled: bool,
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO entra_check_schedules
             (workspace_id, interval_hours, enabled, updated_by_member_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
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

/// Runs the rule once and logs how the run ended, as every scheduled run and Run now do.
pub async fn execute_logged(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
) {
    match run::execute(pool, config, client, claim).await {
        Ok(summary) if summary.disconnected => {
            tracing::info!("Entra run stored nothing: the connector was disconnected during it");
        }
        Ok(summary) if summary.complete() => {
            tracing::info!(accounts = summary.accounts, "Entra run complete");
        }
        Ok(summary) => {
            tracing::warn!(
                accounts = summary.accounts,
                reason = summary.gap.map(|gap| gap.as_str()),
                "Entra run incomplete"
            );
        }
        Err(RunError::Closed) => {
            tracing::warn!("Entra run was closed as incomplete while it was reading");
        }
        Err(RunError::Database(error)) => {
            tracing::error!(%error, "Entra run could not be recorded");
        }
    }
}

pub async fn run(pool: PgPool, config: Arc<Config>) {
    let client = match client() {
        Ok(client) => client,
        Err(_) => {
            tracing::error!("Entra schedule could not start its HTTP client");
            return;
        }
    };
    // Read before the first claim: a run still open now is one a stopped server left unfinished, or
    // one another server is on, which closes it itself.
    let interrupted = open_run(&pool, &config.workspace)
        .await
        .unwrap_or_else(|_| {
            tracing::warn!("Entra schedule could not read the run a restart cut off");
            None
        });
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        match claim_due_after(&pool, &config, interrupted).await {
            Ok(Some(claim)) => execute_logged(&pool, &config, &client, &claim).await,
            Ok(None) => {}
            Err(_) => tracing::warn!("Entra schedule could not read its last run"),
        }
    }
}
