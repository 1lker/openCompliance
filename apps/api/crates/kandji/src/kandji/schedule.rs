//! Background scheduler and fenced run execution for the Kandji (Iru) connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::{sync::Arc, time::Duration};

use open_compliance_connectors::device_roster;
use sqlx::PgPool;

use super::{
    Config, Trigger, observe,
    rules::FILEVAULT_PARAMETERS,
    store::{Claim, RunError, claim_due, lock_claim, release, write_run},
};
use crate::{
    connector_contract::{
        Provider,
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
    },
    connector_inventory, test_settings,
};

/// When a run that is about to take the lease must stop reading: its budget is the lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Reads the Kandji (Iru) tenant API by the deadline and records the run if it still holds the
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
            Provider::Kandji,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let filevault_settings =
            test_settings::resolve(&mut connection, config.workspace(), &FILEVAULT_PARAMETERS)
                .await?;
        drop(connection);
        let collected = observe(config, &filevault_settings, deadline).await;
        let mut tx = pool.begin().await?;
        if !device_roster::lock_connected_since(
            &mut tx,
            config.workspace(),
            Provider::Kandji,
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
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("Kandji (Iru) run lease could not be released");
        }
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
                "Kandji (Iru) run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Kandji (Iru) run could not be recorded"),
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
            Err(_) => tracing::error!("Kandji (Iru) schedule could not be read"),
        }
    }
}
