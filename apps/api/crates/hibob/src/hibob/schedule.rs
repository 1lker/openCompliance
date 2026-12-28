//! Background scheduler and fenced run execution for the HiBob connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::{sync::Arc, time::Duration};

use sqlx::PgPool;

use super::{
    Config, Trigger, observe,
    rules::ROSTER_PARAMETERS,
    store::{
        Claim, RunError, claim_due, expected_people, lock_claim, read_again, release, write_run,
    },
};
use crate::{
    connector_contract::{
        Provider,
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
    },
    connector_inventory, hr_roster, test_settings,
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
            claim.inventory_fence,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let id = write_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if recorded.is_err() {
        release_unrecorded(pool, Provider::Hibob, &claim.workspace, claim.fence).await;
    }
    if matches!(recorded, Err(RunError::Erased)) {
        read_again(pool, &claim.workspace).await?;
    }
    recorded
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => {}
        Err(RunError::Superseded) => {
            tracing::warn!(
                "HiBob run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Erased) => tracing::info!(
            "HiBob run recorded nothing because people's details were erased meanwhile"
        ),
        Err(RunError::Store) => tracing::error!("HiBob run could not be recorded"),
    }
}

/// Runs the check whenever the operator's schedule is due.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let deadline = deadline();
        match claim_due(&pool, config.workspace()).await {
            Ok(Some(claim)) => {
                run_logged(&pool, &config, &claim, deadline, Trigger::Scheduled, None).await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("HiBob schedule could not be read"),
        }
    }
}
