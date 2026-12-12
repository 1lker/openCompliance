//! Background scheduler and fenced run execution for the Tenable VM connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::{sync::Arc, time::Duration};

use sqlx::PgPool;

use super::{
    Config, Trigger, finalize_observed,
    model::{DisposedVulnerability, VulnerabilityDisposition},
    observe,
    rules::RuleSettings,
    store::{
        Claim, RunError, RunSummary, TENABLE_VM_SCANNER_NAME, claim_due, lock_claim, release,
        write_run,
    },
};
use crate::{
    connector_contract::{
        Provider,
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
    },
    connector_inventory, vulnerability_feed,
};

/// When a run that is about to take the lease must stop reading: its budget is the lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Reads the Tenable VM REST API by the deadline and records both checks, connection health,
/// receipt, and vulnerabilities register feed if it still holds the newest claim from the same
/// connected session. Releases only its own lease on every exit path.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) -> Result<RunSummary, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        if connector_inventory::collection_state(
            &mut connection,
            config.workspace(),
            Provider::TenableVm,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let rule_settings = RuleSettings::resolve(&mut connection, config.workspace()).await?;
        drop(connection);

        // HTTP collection always runs strictly outside any database transaction.
        let observed = observe(config, rule_settings.parameters(), deadline).await;

        let mut tx = pool.begin().await?;
        if !connector_inventory::lock_connected_since(
            &mut tx,
            config.workspace(),
            Provider::TenableVm,
            claim.inventory_fence,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        // Load active Open Compliance dual-control dispositions inside the commit transaction so
        // SLA evaluation reads the exact same snapshot and UTC date as `sync_scanner_findings`.
        let register_dispositions: Vec<DisposedVulnerability> =
            vulnerability_feed::active_dispositions(
                &mut tx,
                config.workspace(),
                TENABLE_VM_SCANNER_NAME,
            )
            .await?
            .into_iter()
            .filter_map(|(external_key, status)| {
                Some(DisposedVulnerability {
                    external_key,
                    disposition: VulnerabilityDisposition::parse(&status)?,
                })
            })
            .collect();
        let collected = finalize_observed(observed, register_dispositions, &rule_settings);

        let summary = write_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(summary)
    }
    .await;
    if recorded.is_err() {
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("Tenable VM run lease could not be released");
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
                "Tenable VM run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Tenable VM run could not be recorded"),
    }
}

/// Runs Tenable VM checks whenever the operator's schedule is due.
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
            Err(_) => tracing::error!("Tenable VM schedule could not be read"),
        }
    }
}
