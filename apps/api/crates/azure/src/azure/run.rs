//! One run: get a short-lived token, read each configured subscription and record one check
//! per test and subscription, then record the run and connection health.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use super::{
    Config, assets,
    auth::{self, AuthError},
    collect::{self, GraphUserCache, Refusal, Snapshot, Subscription},
    groups::{GroupContext, GroupDirectory, GroupRun},
    rules::{self, EssentialEightSettings},
    schedule::{self, Claim, Renewal},
    source::{Arm, Fetch, SourceError},
};
use crate::{
    asset_inventory::systems::{
        Account, SystemListing, keep_accounts, note_unread_accounts, reconcile_systems,
    },
    checks,
    connector_contract::{
        CheckResult, CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        store,
    },
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub(crate) subscriptions: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// Whether Azure refused the credential before anything was read.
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

/// A run's hold on its record: the run renews its lease after each subscription it reads, for
/// as long as the connector is connected and unchanged since its claim.
#[derive(Clone, Copy)]
pub struct Lease<'a> {
    pub pool: &'a PgPool,
    pub claim: &'a Claim,
}

/// What one run read, before it is stored.
#[derive(Default)]
struct Collected {
    results: Vec<CheckResult>,
    systems: Vec<SubscriptionSystems>,
}

/// The systems of one subscription, for the asset inventory.
struct SubscriptionSystems {
    subscription: Subscription,
    as_of: DateTime<Utc>,
    listings: Vec<SystemListing>,
}

/// Every check of one run, before it is stored. With a lease, the run renews it after each
/// subscription and stops once the run was closed. When the connector was disconnected during
/// the run, it reads no further subscription and returns what it read; the run then records as
/// disconnected and stores none of it.
#[cfg(any(test, feature = "test-support"))]
pub async fn collect(
    fetch: &impl Fetch,
    config: &Config,
    lease: Option<Lease<'_>>,
) -> Result<Vec<CheckResult>, RunError> {
    collect_with(
        fetch,
        config,
        &EssentialEightSettings::defaults(),
        lease,
        GroupContext::NotConfigured,
    )
    .await
    .map(|collected| collected.results)
}

/// Every check of one run using supplied Essential Eight test settings, for tests that do not
/// run against Postgres.
#[cfg(any(test, feature = "test-support"))]
pub async fn collect_with_settings(
    fetch: &impl Fetch,
    config: &Config,
    e8_settings: &EssentialEightSettings,
    lease: Option<Lease<'_>>,
) -> Result<Vec<CheckResult>, RunError> {
    collect_with(
        fetch,
        config,
        e8_settings,
        lease,
        GroupContext::NotConfigured,
    )
    .await
    .map(|collected| collected.results)
}

/// Resolves all 12 parameterized Azure Essential Eight rules' test settings once before network
/// calls start, releasing the database connection immediately afterward.
async fn resolve_e8_settings(
    pool: &PgPool,
    workspace: &str,
) -> Result<EssentialEightSettings, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    EssentialEightSettings::resolve(&mut connection, workspace).await
}

/// Every check and every system of one run, with optional Microsoft Entra ID group membership resolution.
async fn collect_with(
    fetch: &impl Fetch,
    config: &Config,
    e8_settings: &EssentialEightSettings,
    lease: Option<Lease<'_>>,
    groups: GroupContext<'_>,
) -> Result<Collected, RunError> {
    let started_at = Utc::now();
    let mut collected = Collected::default();
    let mut graph_cache = GraphUserCache::default();
    let mut group_run = GroupRun::new(groups);
    for id in &config.subscriptions {
        let snapshot = collect::snapshot_for_run(
            fetch,
            id,
            &config.tenant_id,
            e8_settings,
            started_at,
            &mut graph_cache,
            &mut group_run,
            &config.subscriptions,
        )
        .await;
        collected.results.extend(rules::results(
            &config.workspace,
            &snapshot,
            &config.parameters,
            e8_settings,
            started_at,
            Utc::now(),
        ));
        collected.systems.push(SubscriptionSystems {
            listings: assets::listings(&snapshot),
            subscription: snapshot.subscription,
            as_of: started_at,
        });
        if let Some(lease) = lease {
            match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
                Renewal::Renewed => fetch.renew_deadline(),
                Renewal::Closed => return Err(RunError::Closed),
                Renewal::Disconnected => break,
            }
        }
    }
    Ok(collected)
}

/// Determines whether Microsoft Entra ID group resolution is available for `workspace`,
/// respecting both configuration and whether Entra ID is disconnected on the Connectors screen.
pub(crate) async fn entra_group_context<'a>(
    db: impl sqlx::PgExecutor<'_>,
    workspace: &'a str,
    directory: Option<&'a dyn GroupDirectory>,
) -> Result<GroupContext<'a>, sqlx::Error> {
    let Some(directory) = directory.filter(|dir| dir.tenant_for(workspace).is_some()) else {
        return Ok(GroupContext::NotConfigured);
    };
    let disconnected = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM connector_inventory
                        WHERE workspace_id = $1 AND provider = $2 AND disconnected_at IS NOT NULL)",
    )
    .bind(workspace)
    .bind(Provider::Entra.as_str())
    .fetch_one(db)
    .await?;
    if disconnected {
        Ok(GroupContext::Disconnected)
    } else {
        Ok(GroupContext::Connected {
            directory,
            workspace,
        })
    }
}

/// The checks of a run whose token could not be had: every test of every subscription is
/// insufficient evidence and names why. A refused or unreadable credential records the same
/// `MissingPermission` reason that connector health records alongside `HealthState::Revoked`.
pub fn unread(config: &Config, error: AuthError) -> Vec<CheckResult> {
    unread_with_settings(config, error, &EssentialEightSettings::defaults())
}

/// [`unread`] using the workspace's resolved Essential Eight settings so `@2` judged records
/// carry conforming settings and replayable `Unreadable` inputs.
pub(crate) fn unread_with_settings(
    config: &Config,
    error: AuthError,
    e8_settings: &EssentialEightSettings,
) -> Vec<CheckResult> {
    let source_error = match error {
        AuthError::Unreadable | AuthError::Refused => SourceError::PermissionDenied,
        AuthError::Unavailable => SourceError::Unavailable,
        AuthError::ResponseTooLarge => SourceError::ResponseTooLarge,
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
            rules::results(
                &config.workspace,
                &snapshot,
                &config.parameters,
                e8_settings,
                now,
                now,
            )
        })
        .collect()
}

async fn record(connection: &mut PgConnection, workspace: &str, results: &[CheckResult]) {
    for result in results {
        if let Err(error) = store::record(&mut *connection, workspace, result).await {
            tracing::warn!(rule = result.collection().rule.id, %error, "Azure check was not stored");
        }
    }
}

/// Brings the asset inventory up to date with the systems of the run, and ends the listings of a
/// subscription the connector no longer reads.
async fn record_systems(
    connection: &mut PgConnection,
    config: &Config,
    systems: &[SubscriptionSystems],
) -> Result<(), sqlx::Error> {
    for read in systems {
        reconcile_systems(
            &mut *connection,
            &config.workspace,
            Provider::Azure,
            Account {
                id: &read.subscription.id,
                name: &read.subscription.name,
            },
            read.as_of,
            &read.listings,
        )
        .await?;
    }
    if systems.is_empty() {
        note_unread_accounts(
            &mut *connection,
            &config.workspace,
            Provider::Azure,
            &[],
            Utc::now(),
        )
        .await?;
    }
    keep_accounts(
        connection,
        &config.workspace,
        Provider::Azure,
        &config.subscriptions,
    )
    .await
}

/// Runs the tests once for the configured subscriptions and records the run, checks and
/// health. A run that cannot read records insufficient evidence; it never stops the schedule.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
) -> Result<Summary, RunError> {
    execute_with_groups(pool, config, client, claim, None).await
}

/// Runs the tests once with optional Microsoft Entra ID group membership resolution and records
/// the run, checks and health. A Graph token refusal or outage never aborts the ARM run.
pub(crate) async fn execute_with_groups(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
    entra_groups: Option<&dyn GroupDirectory>,
) -> Result<Summary, RunError> {
    let lease = Lease { pool, claim };
    let e8_settings = resolve_e8_settings(pool, &config.workspace).await?;
    let (collected, refused) =
        match auth::token(client, &config.tenant_id, &config.credentials).await {
            Ok(arm_token) => {
                let graph_token =
                    auth::graph_token(client, &config.tenant_id, &config.credentials).await;
                let groups = if e8_settings.approved_backup_admins_configured()
                    || e8_settings.approved_log_admins_configured()
                {
                    entra_group_context(pool, &config.workspace, entra_groups).await?
                } else {
                    GroupContext::NotConfigured
                };
                (
                    collect_with(
                        &Arm::with_graph(client.clone(), arm_token, graph_token),
                        config,
                        &e8_settings,
                        Some(lease),
                        groups,
                    )
                    .await?,
                    false,
                )
            }
            Err(error) => (
                Collected {
                    results: unread_with_settings(config, error, &e8_settings),
                    systems: Vec::new(),
                },
                matches!(error, AuthError::Unreadable | AuthError::Refused),
            ),
        };
    store(pool, config, claim, &collected, refused).await
}

/// Runs the tests once against a supplied [`Fetch`] (such as recorded responses in tests) using
/// real Postgres lease renewal, Entra connector disconnect lookup and result persistence.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute_with_fetch(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    fetch: &impl Fetch,
    entra_groups: Option<&dyn GroupDirectory>,
) -> Result<Summary, RunError> {
    let lease = Lease { pool, claim };
    let e8_settings = resolve_e8_settings(pool, &config.workspace).await?;
    let groups = if e8_settings.approved_backup_admins_configured()
        || e8_settings.approved_log_admins_configured()
    {
        entra_group_context(pool, &config.workspace, entra_groups).await?
    } else {
        GroupContext::NotConfigured
    };
    let collected = collect_with(fetch, config, &e8_settings, Some(lease), groups).await?;
    store(pool, config, claim, &collected, false).await
}

/// Stores the checks of a run that read no systems, as [`execute`] stores a whole run.
#[cfg(any(test, feature = "test-support"))]
pub async fn record_run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    results: &[CheckResult],
    refused: bool,
) -> Result<Summary, RunError> {
    let collected = Collected {
        results: results.to_vec(),
        systems: Vec::new(),
    };
    store(pool, config, claim, &collected, refused).await
}

/// Stores the checks and systems of a run, finishes the run and records health, in one transaction that
/// first holds the connector's inventory row and then the run's own row. When the connector
/// was disconnected since the run started, even if it was reconnected, the run finishes
/// incomplete and stores no check and no health. A run that was closed meanwhile stores
/// nothing at all.
async fn store(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    Collected { results, systems }: &Collected,
    refused: bool,
) -> Result<Summary, RunError> {
    let mut tx = pool.begin().await?;
    let connected = schedule::connected_since(&mut tx, &config.workspace, claim).await?;
    if !unfinished(&mut tx, &config.workspace, claim.id).await? {
        return Err(RunError::Closed);
    }
    let summary = if connected {
        record(&mut tx, &config.workspace, results).await;
        record_systems(&mut tx, config, systems).await?;
        Summary {
            subscriptions: config.subscriptions.len(),
            gap: rules::first_gap(results),
            refused,
            disconnected: false,
        }
    } else {
        Summary {
            subscriptions: config.subscriptions.len(),
            gap: None,
            refused: false,
            disconnected: true,
        }
    };
    finish(&mut tx, config, claim.id, &summary).await?;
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
        "SELECT id FROM azure_runs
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
) -> Result<(), sqlx::Error> {
    let started_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "UPDATE azure_runs SET finished_at = statement_timestamp(), subscriptions = $3, complete = $4
         WHERE workspace_id = $1 AND id = $2
         RETURNING started_at",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(i32::try_from(summary.subscriptions).unwrap_or(i32::MAX))
    .bind(summary.complete())
    .fetch_one(&mut *tx)
    .await?;
    if !summary.disconnected {
        checks::note_run_targets(
            &mut *tx,
            &config.workspace,
            Provider::Azure,
            &config.subscriptions,
            started_at,
        )
        .await?;
        health::record_change(
            &mut *tx,
            &config.workspace,
            Provider::Azure,
            summary.health(),
        )
        .await?;
    }
    Ok(())
}
