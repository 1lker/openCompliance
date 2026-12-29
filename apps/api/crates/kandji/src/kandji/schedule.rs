//! Fenced run execution for the Kandji (Iru) connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::time::Duration;

use open_compliance_connectors::device_roster;
use sqlx::PgPool;

use super::{
    Config, Trigger, observe,
    rules::FILEVAULT_PARAMETERS,
    store::{RunError, write_run},
};
use crate::{
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    connector_inventory, test_settings,
    token_account::{self, Claim, TokenAccount},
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
                "Kandji (Iru) run outlived its lease and a later run took it; it recorded nothing"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(workspace = %claim.workspace, "Kandji (Iru) run could not be recorded");
            false
        }
    }
}
