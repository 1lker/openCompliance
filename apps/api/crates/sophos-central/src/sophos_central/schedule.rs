//! Fenced run execution for the Sophos Central connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::time::Duration;

use sqlx::PgPool;

use super::{Config, PROVIDER, RunError, RunSummary, RunTrigger, collect, write_run};
use crate::{
    connector_contract::schedule::LEASE_SECONDS,
    connector_inventory::{self, CollectionState},
    token_account::{self, Claim, TokenAccount},
};

/// When a run that is about to take the lease must stop reading: its budget is the lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Reads the tenant by the deadline and records the run if it still holds the newest claim. However
/// the run ends, it releases only its own lease.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) -> Result<RunSummary, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        let state = connector_inventory::collection_state(
            &mut connection,
            config.workspace(),
            PROVIDER,
            true,
        )
        .await?;
        if state == CollectionState::Disconnected {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = collect(pool, config, deadline).await?;
        let mut tx = pool.begin().await?;
        if !connector_inventory::lock_connected_since(
            &mut tx,
            config.workspace(),
            PROVIDER,
            claim.connected_at,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !token_account::lock_claim::<Config>(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        if !config.still_set_up(&mut tx).await? {
            return Err(RunError::Disconnected);
        }
        let summary = write_run(&mut tx, config, trigger, member, collected).await?;
        token_account::release::<Config>(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(summary)
    }
    .await;
    if recorded.is_err() {
        token_account::release_unrecorded::<Config>(pool, claim).await;
    }
    recorded
}

/// Executes a claimed manual run on behalf of `member`.
pub async fn run_now(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    member: &str,
) -> Result<RunSummary, RunError> {
    let trigger = RunTrigger::Manual;
    run(pool, config, claim, deadline, trigger, Some(member)).await
}

/// Executes a claimed scheduled run.
pub async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
) -> Result<RunSummary, RunError> {
    run(pool, config, claim, deadline, RunTrigger::Scheduled, None).await
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on. Returns
/// whether the database took what the run had to say.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) -> bool {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => true,
        Err(RunError::Superseded) => {
            tracing::warn!(
                workspace = %claim.workspace,
                "Sophos Central run outlived its lease and a later run took it; it recorded nothing"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(
                workspace = %claim.workspace,
                "Sophos Central run could not be recorded"
            );
            false
        }
    }
}
