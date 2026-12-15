//! Background scheduler and fenced run execution for the Snyk connector.
//! HTTP calls always run outside database transactions; leases are released on every exit path.

use std::{sync::Arc, time::Duration};

use sqlx::PgPool;

use super::{
    Config, Trigger, finalize_observed,
    model::{DisposedVulnerability, ExpectedRepository, VulnerabilityDisposition},
    observe,
    rules::RuleSettings,
    store::{
        Claim, RunError, RunSummary, SNYK_SCANNER_NAME, claim_due, lock_claim, release, write_run,
    },
};
use crate::{
    connector_contract::{
        Provider,
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
    },
    connector_inventory,
    repository_scope::{self, ActiveScmConfig},
    vulnerability_feed,
};

/// The source-control connectors refused for this workspace, as the receipt records them (their
/// provider ids, which the checks name and replay reads).
pub(crate) fn refused_scms(active_scm: &ActiveScmConfig) -> Vec<String> {
    active_scm
        .refused
        .iter()
        .map(|provider| provider.as_str().to_owned())
        .collect()
}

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
    active_scm: &ActiveScmConfig,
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
            repository_scope::selected_repositories(
                &mut connection,
                config.workspace(),
                active_scm,
            )
            .await?
            .into_iter()
            .map(|repo| ExpectedRepository {
                provider: repo.provider.as_str().to_owned(),
                canonical_slug: repo.canonical_slug,
                display_name: repo.display_name,
                web_url: repo.web_url,
                host: repo.host,
                base_path: repo.base_path,
            })
            .collect();
        drop(connection);

        // HTTP collection always runs strictly outside any database transaction.
        let mut observed = observe(
            config,
            expected_repositories,
            rule_settings.parameters(),
            deadline,
        )
        .await;
        observed.inputs.refused_scms = refused_scms(active_scm);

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
        // Load active Open Compliance dual-control dispositions inside the commit transaction so
        // SLA evaluation reads the exact same snapshot and UTC date as `sync_scanner_findings`.
        let register_dispositions: Vec<DisposedVulnerability> =
            vulnerability_feed::active_dispositions(&mut tx, config.workspace(), SNYK_SCANNER_NAME)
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
            tracing::error!("Snyk run lease could not be released");
        }
    }
    recorded
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    active_scm: &ActiveScmConfig,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) {
    match run(pool, config, active_scm, claim, deadline, trigger, member).await {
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
pub async fn schedule(pool: PgPool, config: Arc<Config>, active_scm: ActiveScmConfig) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let deadline = deadline();
        match claim_due(&pool, config.workspace()).await {
            Ok(Some(claim)) => {
                run_logged(
                    &pool,
                    &config,
                    &active_scm,
                    &claim,
                    deadline,
                    Trigger::Scheduled,
                    None,
                )
                .await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("Snyk schedule could not be read"),
        }
    }
}
