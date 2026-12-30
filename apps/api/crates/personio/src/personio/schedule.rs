//! Fenced run execution for the Personio connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::time::Duration;

use sqlx::PgPool;

use super::{
    Config, Trigger, observe,
    rules::ROSTER_PARAMETERS,
    store::{RunError, write_run},
};
use crate::{
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    connector_inventory, hr_roster, test_settings,
    token_account::{self, Claim, TokenAccount},
};

/// When a run that is about to take the lease must stop reading: its budget is the lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Reads Personio by the deadline and records the run if it still holds the
/// newest claim. However the run ends, it releases only its own lease.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) -> Result<i64, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        if connector_inventory::collection_state(
            &mut connection,
            config.workspace(),
            Provider::Personio,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings =
            test_settings::resolve(&mut connection, config.workspace(), &ROSTER_PARAMETERS).await?;
        let started_at = hr_roster::run_start(&mut connection).await?;
        drop(connection);
        let mut collected = observe(config, &settings, deadline).await;
        collected.started_at = started_at;
        let mut tx = pool.begin().await?;
        if !hr_roster::lock_connected_since(
            &mut tx,
            config.workspace(),
            Provider::Personio,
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
        let id = write_run(&mut tx, config, trigger, member, collected).await?;
        token_account::release::<Config>(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if recorded.is_err() {
        token_account::release_unrecorded::<Config>(pool, claim).await;
    }
    recorded
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on. Returns
/// whether the database took what the run had to say.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) -> bool {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => true,
        Err(RunError::Superseded) => {
            tracing::warn!(
                workspace = %claim.workspace,
                "Personio run recorded nothing: a later run took its lease, or its people roster was erased while it read"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(workspace = %claim.workspace, "Personio run could not be recorded");
            false
        }
    }
}
