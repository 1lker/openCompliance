//! One run: get a short-lived token, read each configured subscription and record one check
//! per test and subscription, then record the run and connection health.

use chrono::Utc;
use sqlx::PgPool;

use super::{
    Config,
    auth::{self, AuthError},
    collect::{self, Refusal, Snapshot, Subscription},
    rules,
    source::{Arm, Fetch, SourceError},
};
use crate::connector_contract::{
    CheckResult, CoverageReason, Provider,
    health::{self, HealthChange, HealthState},
    store,
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) subscriptions: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// Whether Azure refused the credential before anything was read.
    pub(crate) refused: bool,
}

impl Summary {
    pub(crate) fn complete(&self) -> bool {
        self.gap.is_none() && !self.refused
    }

    pub(crate) fn health(&self) -> HealthChange {
        if self.refused {
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            }
        } else if let Some(reason) = self.gap {
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(reason),
            }
        } else {
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            }
        }
    }
}

/// Every check of one run, before it is stored.
pub(crate) async fn collect(fetch: &impl Fetch, config: &Config) -> Vec<CheckResult> {
    let mut results = Vec::new();
    for id in &config.subscriptions {
        let started_at = Utc::now();
        let snapshot = collect::snapshot(fetch, id, &config.tenant_id).await;
        results.extend(rules::results(
            &snapshot,
            &config.parameters,
            started_at,
            Utc::now(),
        ));
    }
    results
}

/// The checks of a run whose token could not be had: every test of every subscription is
/// insufficient evidence and names why.
pub(crate) fn unread(config: &Config, error: AuthError) -> Vec<CheckResult> {
    let source_error = match error {
        AuthError::Unreadable | AuthError::Refused => SourceError::PermissionDenied,
        AuthError::Unavailable => SourceError::Unavailable,
    };
    let now = Utc::now();
    config
        .subscriptions
        .iter()
        .flat_map(|id| {
            let snapshot = Snapshot::refused(
                Subscription {
                    id: id.clone(),
                    name: id.clone(),
                },
                Refusal::Unreadable(source_error),
            );
            rules::results(&snapshot, &config.parameters, now, now)
        })
        .collect()
}

async fn record(
    pool: &PgPool,
    workspace: &str,
    results: &[CheckResult],
) -> Result<(), sqlx::Error> {
    let mut connection = pool.acquire().await?;
    for result in results {
        if let Err(error) = store::record(&mut connection, workspace, result).await {
            tracing::warn!(rule = result.collection().rule.id, %error, "Azure check was not stored");
        }
    }
    Ok(())
}

/// Runs the tests once for the configured subscriptions and records the run, checks and
/// health. A run that cannot read records insufficient evidence; it never stops the schedule.
pub(crate) async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    run_id: i64,
) -> Result<Summary, sqlx::Error> {
    let (results, refused) = match auth::token(client, &config.tenant_id, &config.credentials).await
    {
        Ok(token) => (
            collect(&Arm::new(client.clone(), token), config).await,
            false,
        ),
        Err(error) => (unread(config, error), error != AuthError::Unavailable),
    };
    record_run(pool, config, run_id, &results, refused).await
}

/// Stores the checks of a run, then finishes the run and records health.
pub(crate) async fn record_run(
    pool: &PgPool,
    config: &Config,
    run_id: i64,
    results: &[CheckResult],
    refused: bool,
) -> Result<Summary, sqlx::Error> {
    record(pool, &config.workspace, results).await?;
    let summary = Summary {
        subscriptions: config.subscriptions.len(),
        gap: rules::first_gap(results),
        refused,
    };
    finish(pool, config, run_id, &summary).await?;
    Ok(summary)
}

async fn finish(
    pool: &PgPool,
    config: &Config,
    run_id: i64,
    summary: &Summary,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE azure_runs SET finished_at = statement_timestamp(), subscriptions = $3, complete = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(i32::try_from(summary.subscriptions).unwrap_or(i32::MAX))
    .bind(summary.complete())
    .execute(&mut *tx)
    .await?;
    health::record_change(
        &mut tx,
        &config.workspace,
        Provider::Azure,
        summary.health(),
    )
    .await?;
    tx.commit().await
}
