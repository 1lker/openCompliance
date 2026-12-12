//! One run: read every domain's records and decide each rule that applies to it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use sqlx::PgPool;
use tokio::time::Instant;

use super::{
    COLLECTOR_VERSION,
    gather::gather,
    resolver::{DnsResolver, Dnssec},
    rules::{self, ALL, Context, Domain},
    store::{self, Claim, Trigger},
    walk::Reads,
};
use crate::connector_contract::schedule::LEASE_SECONDS;
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Target,
    store::{StoreError, record},
};

/// When a run that is about to take the lease must stop reading: its budget is the lease, as
/// for scheduled GitHub collection. Taken before the claim, so it never ends after the lease.
pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// What a run found for one domain.
pub struct DomainRun {
    pub(crate) domain: Domain,
    pub dnssec: Dnssec,
    pub(crate) finished_at: DateTime<Utc>,
    pub results: Vec<CheckResult>,
}

impl DomainRun {
    /// Whether every lookup the rules needed was answered without a connection or resolver gap.
    pub fn complete(&self) -> bool {
        self.results
            .iter()
            .all(|result| result.collection().coverage.complete_for_connection())
    }
}

/// Decides every rule that applies to the domain from the reads of one run.
pub(crate) fn evaluate_domain(
    domain: &Domain,
    reads: &Reads,
    resolver: &str,
    dnssec: Dnssec,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let context = Context {
        reads,
        resolver,
        at: finished_at,
        dnssec,
    };
    let mut requested = vec![domain.name.clone()];
    requested.extend(
        domain
            .selectors
            .iter()
            .map(|selector| rules::dkim_name(selector, &domain.name)),
    );
    ALL.into_iter()
        .filter(|rule| rule.applies(domain))
        .map(|rule| {
            let evaluation = rules::evaluate(rule, domain, &context);
            CheckResult::new(
                Collection {
                    rule: rule.identity(),
                    target: Target {
                        id: domain.name.clone(),
                        name: domain.name.clone(),
                    },
                    run: CollectionRun {
                        requested_scope: requested.clone(),
                        window_from: None,
                        as_of: finished_at,
                        collector_version: COLLECTOR_VERSION,
                        started_at,
                        finished_at,
                    },
                    coverage: evaluation.coverage,
                },
                evaluation.outcome,
                evaluation.observations,
                evaluation.summary,
            )
            .with_blocking_settings(evaluation.blocking_settings)
        })
        .collect()
}

async fn run_domain_at(
    resolver: &dyn DnsResolver,
    domain: Domain,
    started_at: DateTime<Utc>,
    deadline: Instant,
) -> DomainRun {
    let (reads, dnssec) = gather(resolver, &domain, deadline).await;
    let finished_at = Utc::now();
    let results = evaluate_domain(
        &domain,
        &reads,
        resolver.describe(),
        dnssec,
        started_at,
        finished_at,
    );
    DomainRun {
        domain,
        dnssec,
        finished_at,
        results,
    }
}

pub async fn run_domain(
    resolver: &dyn DnsResolver,
    domain: Domain,
    deadline: Instant,
) -> DomainRun {
    run_domain_at(resolver, domain, Utc::now(), deadline).await
}

/// Every domain at once: a slow lookup for one never delays another.
pub(crate) async fn run_all(
    resolver: &dyn DnsResolver,
    domains: Vec<Domain>,
    started_at: DateTime<Utc>,
    deadline: Instant,
) -> Vec<DomainRun> {
    join_all(
        domains
            .into_iter()
            .map(|domain| run_domain_at(resolver, domain, started_at, deadline)),
    )
    .await
}

/// Why a run could not be recorded.
#[derive(Debug)]
pub struct RecordFailed;

impl From<sqlx::Error> for RecordFailed {
    fn from(_: sqlx::Error) -> Self {
        Self
    }
}

impl From<StoreError> for RecordFailed {
    fn from(_: StoreError) -> Self {
        Self
    }
}

/// Reads every listed domain of the workspace until the deadline, then records the results of
/// the domains still listed and ends the run, if its claim is still the newest. A run that
/// cannot record leaves its lease to expire.
pub(crate) async fn execute(
    pool: &PgPool,
    resolver: &dyn DnsResolver,
    claim: &Claim,
    deadline: Instant,
    trigger: Trigger,
) -> Result<(), RecordFailed> {
    let workspace = claim.workspace.as_str();
    let started_at = Utc::now();
    let listed = {
        let mut connection = pool.acquire().await?;
        store::domains(&mut connection, workspace).await?
    };
    let mut runs = run_all(
        resolver,
        listed.into_iter().map(|stored| stored.domain).collect(),
        started_at,
        deadline,
    )
    .await;
    let mut tx = pool.begin().await?;
    if !store::lock_claim(&mut tx, claim).await? {
        return Ok(());
    }
    let still_listed = store::listed_domains(&mut tx, workspace).await?;
    runs.retain(|run| still_listed.contains(&run.domain));
    for run in &runs {
        for result in &run.results {
            record(&mut tx, workspace, result).await?;
        }
        store::record_domain(
            &mut tx,
            workspace,
            &run.domain.name,
            run.dnssec,
            run.finished_at,
        )
        .await?;
    }
    store::finish(
        &mut tx,
        workspace,
        &store::Finished {
            trigger,
            started_at,
            finished_at: Utc::now(),
            complete: runs.iter().all(DomainRun::complete),
            domains: i32::try_from(runs.len()).unwrap_or(i32::MAX),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
