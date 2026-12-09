//! Background scheduler and fenced run execution for the Snyk connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::{sync::Arc, time::Duration};

use sqlx::PgPool;

use super::{
    Config, Trigger, collect_with_settings,
    model::ExpectedRepository,
    rules::RuleSettings,
    store::{Claim, RunError, RunSummary, claim_due, lock_claim, release, write_run},
};
use crate::{
    connector_contract::{
        Provider,
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
    },
    connector_inventory, repository_scope,
};

/// When a run that is about to take the lease must stop reading: its budget is the lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Reads the Snyk REST API (`2024-10-15`) by the deadline and records both checks, connection
/// health, receipt, and vulnerabilities register feed if it still holds the newest claim from the
/// same connected session. Releases only its own lease on every exit path.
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
            Provider::Snyk,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let rule_settings = RuleSettings::resolve(&mut connection, config.workspace()).await?;
        let expected_repositories: Vec<ExpectedRepository> =
            repository_scope::selected_repositories(&mut connection, config.workspace())
                .await?
                .into_iter()
                .map(|repo| ExpectedRepository {
                    provider: repo.provider.as_str().to_owned(),
                    canonical_slug: repo.canonical_slug,
                    display_name: repo.display_name,
                    web_url: repo.web_url,
                })
                .collect();
        drop(connection);

        let collected =
            collect_with_settings(config, expected_repositories, &rule_settings, deadline).await;

        let mut tx = pool.begin().await?;
        if !connector_inventory::lock_connected_since(
            &mut tx,
            config.workspace(),
            Provider::Snyk,
            claim.inventory_fence,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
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
            tracing::error!("Snyk run lease could not be released");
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
                "Snyk run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Snyk run could not be recorded"),
    }
}

/// Runs Snyk checks whenever the operator's schedule is due.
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
            Err(_) => tracing::error!("Snyk schedule could not be read"),
        }
    }
}
