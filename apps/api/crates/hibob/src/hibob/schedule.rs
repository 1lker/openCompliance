//! Fenced run execution for the HiBob connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::time::Duration;

use sqlx::PgPool;

use super::{
    Config, Trigger, observe,
    rules::ROSTER_PARAMETERS,
    store::{RunError, expected_people, read_again, write_run},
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

/// Reads HiBob by the deadline and records the run if it still holds the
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
            Provider::Hibob,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings =
            test_settings::resolve(&mut connection, config.workspace(), &ROSTER_PARAMETERS).await?;
        // Before the people: an erasure between the two then ends the run.
        let started_at = hr_roster::run_start(&mut connection).await?;
        drop(connection);
        let mut tx = pool.begin().await?;
        let expected = expected_people(&mut tx, config.workspace()).await?;
        tx.commit().await?;
        let collected = observe(config, &settings, &expected, started_at, deadline).await;
        let mut tx = pool.begin().await?;
        if !hr_roster::lock_connected_since(
            &mut tx,
            config.workspace(),
            Provider::Hibob,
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
    if matches!(recorded, Err(RunError::Erased)) {
        read_again(pool, &claim.workspace).await?;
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
                "HiBob run outlived its lease and a later run took it; it recorded nothing"
            );
            true
        }
        Err(RunError::Erased) => {
            tracing::info!(
                workspace = %claim.workspace,
                "HiBob run recorded nothing because people's details were erased meanwhile"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(workspace = %claim.workspace, "HiBob run could not be recorded");
            false
        }
    }
}
