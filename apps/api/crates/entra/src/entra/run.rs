//! One run: get a short-lived Microsoft Graph token, read the tenant, record the rule's check for
//! the tenant and the evidence per account, then the run and connection health.

use chrono::Utc;
use sqlx::{PgConnection, PgPool};

use super::{
    Config,
    auth::{self, AuthError},
    collect::{self, Read, Snapshot},
    rules::{self, Evidence},
    schedule::{self, Claim, Renewal},
    source::{Fetch, Graph, SourceError},
};
use crate::connector_contract::{
    CheckResult, CoverageReason, Provider,
    health::{self, HealthChange, HealthState},
    store,
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub(crate) accounts: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// Whether Microsoft Entra ID refused the credential before anything was read.
    pub refused: bool,
    /// Whether the connector was disconnected during the run, so nothing was stored.
    pub disconnected: bool,
}

impl Summary {
    pub fn complete(&self) -> bool {
        self.gap.is_none() && !self.refused && !self.disconnected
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

/// Why a run stopped without recording how it ended.
#[derive(Debug)]
pub enum RunError {
    /// The run was closed as incomplete while it read, because its lease ran out. It records
    /// nothing: the run that replaced it owns the results.
    Closed,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// A run's hold on its record.
#[derive(Clone, Copy)]
pub struct Lease<'a> {
    pub pool: &'a PgPool,
    pub claim: &'a Claim,
}

/// The run's check and evidence, before they are stored. With a lease, the run renews it once
/// the tenant is read and stops when the run was closed meanwhile.
pub async fn collect(
    fetch: &impl Fetch,
    config: &Config,
    lease: Option<Lease<'_>>,
) -> Result<(CheckResult, Evidence), RunError> {
    let started_at = Utc::now();
    let snapshot = collect::snapshot(fetch, config).await;
    let result = rules::result(&snapshot, config, started_at, Utc::now());
    if let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed | Renewal::Disconnected => {}
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    Ok(result)
}

/// The check and evidence of an already read snapshot of the tenant.
pub fn result_of(snapshot: &Snapshot, config: &Config) -> (CheckResult, Evidence) {
    let now = Utc::now();
    rules::result(snapshot, config, now, now)
}

/// The check of a run whose token could not be had: nothing was read, so it is insufficient
/// evidence and names why.
pub fn unread(config: &Config, error: AuthError) -> (CheckResult, Evidence) {
    let error = match error {
        AuthError::Unreadable | AuthError::Refused => SourceError::NoToken,
        AuthError::Unavailable => SourceError::Unavailable,
    };
    let now = Utc::now();
    let snapshot = Snapshot {
        tenant_id: config.tenant_id.clone(),
        roles: failed_read(error, now),
        active: failed_read(error, now),
        eligible: failed_read(error, now),
        via_groups: failed_read(error, now),
        users: config
            .accounts
            .iter()
            .map(|id| (id.clone(), failed_read(error, now)))
            .collect(),
        registration: config
            .accounts
            .iter()
            .map(|id| (id.clone(), failed_read(error, now)))
            .collect(),
        security_defaults: failed_read(error, now),
        policies: failed_read(error, now),
    };
    rules::result(&snapshot, config, now, now)
}

fn failed_read<T>(error: SourceError, at: chrono::DateTime<Utc>) -> Read<T> {
    Read {
        value: Err(error),
        observed_at: at,
    }
}

/// Runs the rule once for the tenant and records the run, check and health. A run that cannot
/// read records insufficient evidence; it never stops the schedule.
pub async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
) -> Result<Summary, RunError> {
    let lease = Lease { pool, claim };
    let (result, refused) = match auth::token(client, &config.tenant_id, &config.credentials).await
    {
        Ok(token) => (
            collect(&Graph::new(client.clone(), token), config, Some(lease)).await?,
            false,
        ),
        Err(error) => (unread(config, error), error != AuthError::Unavailable),
    };
    record_run(pool, config, claim, &result, refused).await
}

/// Stores the run's check and evidence, finishes the run and records health, in one
/// transaction that first holds the connector's inventory row and then the run's own row. When
/// the connector was disconnected since the run started, even if it was reconnected, the run
/// finishes incomplete and stores no check, no evidence and no health. A run that was closed
/// meanwhile stores nothing at all.
pub async fn record_run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    (check, evidence): &(CheckResult, Evidence),
    refused: bool,
) -> Result<Summary, RunError> {
    let mut tx = pool.begin().await?;
    let connected = schedule::connected_since(&mut tx, &config.workspace, claim).await?;
    if !unfinished(&mut tx, &config.workspace, claim.id).await? {
        return Err(RunError::Closed);
    }
    let summary = if connected {
        if let Err(error) = store::record(&mut tx, &config.workspace, check).await {
            tracing::warn!(rule = check.collection().rule.id, %error, "Entra check was not stored");
        }
        Summary {
            accounts: config.accounts.len(),
            gap: check.collection().coverage.reasons().first().copied(),
            refused,
            disconnected: false,
        }
    } else {
        Summary {
            accounts: config.accounts.len(),
            gap: None,
            refused: false,
            disconnected: true,
        }
    };
    finish(
        &mut tx,
        config,
        claim.id,
        &summary,
        (!summary.disconnected).then_some(evidence),
    )
    .await?;
    tx.commit().await?;
    Ok(summary)
}

/// Whether the run is still unfinished, holding its row until the caller's transaction ends.
async fn unfinished(
    connection: &mut PgConnection,
    workspace: &str,
    run: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM entra_runs
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL FOR UPDATE",
    )
    .bind(workspace)
    .bind(run)
    .fetch_optional(connection)
    .await
    .map(|row| row.is_some())
}

async fn finish(
    tx: &mut PgConnection,
    config: &Config,
    run_id: i64,
    summary: &Summary,
    evidence: Option<&Evidence>,
) -> Result<(), sqlx::Error> {
    let evidence = evidence
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| sqlx::Error::Encode(Box::new(error)))?;
    sqlx::query(
        "UPDATE entra_runs
         SET finished_at = statement_timestamp(), complete = $3, evidence = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(summary.complete())
    .bind(evidence)
    .execute(&mut *tx)
    .await?;
    if !summary.disconnected {
        health::record_change(
            &mut *tx,
            &config.workspace,
            Provider::Entra,
            summary.health(),
        )
        .await?;
    }
    Ok(())
}
