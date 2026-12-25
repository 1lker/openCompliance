//! One run: mint short-lived tokens, find the projects in scope, read each project and
//! record one check per test and project, then record connection health.

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::{
    Config, Scope, assets,
    auth::{self, AuthError},
    collect::{self, AncestorPolicies, Project},
    essential_eight::EssentialEightSettings,
    exclusions::{self, Exclusion, LeftOut},
    rules, schedule,
    source::{Fetch, Google, SourceError},
};
use crate::{
    asset_inventory::systems::{Account, keep_accounts, note_unread_accounts, reconcile_systems},
    checks,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        store,
    },
    connector_inventory::{self, CollectionState},
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub projects: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// The first coverage gap that degrades connector health (excludes opt-in permission gaps).
    pub(crate) health_gap: Option<CoverageReason>,
    /// Whether Google refused the credential before anything was read.
    pub refused: bool,
    /// Organization scope: the projects the walk listed, when it listed every one of them.
    /// The connection shows these as the projects in scope.
    pub listed: Option<Vec<String>>,
    /// The projects this run read, whether or not the walk was complete.
    pub read: Vec<String>,
    /// Organization scope: what an administrator left out and the walk found.
    pub(crate) left_out: Option<Vec<LeftOut>>,
    /// Organization scope: what an administrator left out and the organization no longer lists.
    pub(crate) left_out_missing: Vec<Exclusion>,
    /// The connector's inventory change time when the run started. Every write checks the
    /// connector is still connected and unchanged since, so a disconnect and a reconnect during
    /// one project's read still stop the run. `None` before the run claimed one (only the
    /// disconnect is checked then).
    inventory_fence: Option<Option<DateTime<Utc>>>,
}

impl Summary {
    pub fn complete(&self) -> bool {
        self.gap.is_none() && !self.refused
    }

    pub fn health(&self) -> HealthChange {
        if self.refused {
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            }
        } else if let Some(reason) = self.health_gap {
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
    /// nothing more: the run that replaced it owns the results.
    Closed,
    /// An operator disconnected the connector in the inventory. The run records nothing more,
    /// neither checks nor health.
    Disconnected,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

fn auth_reason(error: AuthError) -> SourceError {
    match error {
        AuthError::Unreadable | AuthError::Refused => SourceError::PermissionDenied,
        AuthError::Unavailable => SourceError::Unavailable,
        AuthError::ResponseTooLarge => SourceError::ResponseTooLarge,
    }
}

async fn resolve_e8_settings(
    pool: &PgPool,
    workspace: &str,
) -> Result<EssentialEightSettings, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    EssentialEightSettings::resolve(&mut connection, workspace).await
}

/// Reads every project with the given source and records the checks. A run that has a record
/// keeps its lease with each project it records, so another instance can tell it is still
/// alive; it stops once the run was closed.
pub async fn collect_and_record(
    pool: &PgPool,
    config: &Config,
    fetch: &impl Fetch,
    run: Option<i64>,
) -> Result<Summary, RunError> {
    let started_at = Utc::now();
    // Resolve per-workspace Essential Eight test settings once before network I/O so the DB
    // connection is returned to the pool before calling Google APIs.
    let e8_settings = resolve_e8_settings(pool, &config.workspace).await?;
    let inventory_fence = claim_fence(pool, &config.workspace).await?;
    let log_window_hours = e8_settings.app_control_log_window_hours();
    let exclusions = {
        let mut connection = pool.acquire().await?;
        exclusions::standing(&mut connection, config).await?
    };
    let listed = collect::projects_leaving_out(fetch, &config.scope, &exclusions).await;
    let first_gap = listed.gaps.first().map(|gap| gap.reason());
    let mut summary = Summary {
        projects: listed.projects.len(),
        gap: first_gap,
        health_gap: first_gap,
        refused: false,
        listed: None,
        read: listed
            .projects
            .iter()
            .map(|project| project.id.clone())
            .collect(),
        left_out: matches!(config.scope, Scope::Organization(_)).then(|| listed.left_out.clone()),
        left_out_missing: listed.missing.clone(),
        inventory_fence: Some(inventory_fence),
    };
    if let (Scope::Organization(_), Some(run)) = (&config.scope, run) {
        note_walk(pool, &config.workspace, run, &summary).await?;
    }
    let mut ancestors = AncestorPolicies::default();
    ancestors.walked(&listed);
    for project in listed.projects {
        let snapshot =
            collect::snapshot(fetch, project, &mut ancestors, log_window_hours, started_at).await;
        let opt_in_log_entries_denied = snapshot.only_opt_in_log_entries_denied();
        let results = rules::results_leaving_out(
            &snapshot,
            &config.parameters,
            &e8_settings,
            &listed.left_out,
            started_at,
            Utc::now(),
        );
        record(
            pool,
            &config.workspace,
            run,
            &results,
            opt_in_log_entries_denied,
            &mut summary,
        )
        .await?;
        record_systems(
            pool,
            &config.workspace,
            run,
            &snapshot,
            started_at,
            summary.inventory_fence,
        )
        .await?;
    }
    if matches!(config.scope, Scope::Organization(_)) {
        if summary.read.is_empty() || !listed.gaps.is_empty() {
            // A walk that missed projects, or found none, leaves every earlier result of a
            // project it did not read unproven rather than standing as the latest.
            let reason = listed
                .gaps
                .first()
                .copied()
                .unwrap_or(SourceError::NotFound);
            // Google answered, and an administrator left out all it listed: nothing is unreachable.
            let all_left_out =
                listed.gaps.is_empty() && !exclusions::project_ids(&listed.left_out).is_empty();
            let run_reason = match all_left_out {
                true => CoverageReason::EverythingLeftOut,
                false => reason.reason(),
            };
            summary.gap.get_or_insert(run_reason);
            summary.health_gap.get_or_insert(run_reason);
            record_unread(
                pool,
                &config.workspace,
                run,
                &summary.read.clone(),
                &listed.left_out,
                reason,
                &e8_settings,
                started_at,
                &mut summary,
            )
            .await?;
        } else {
            summary.listed = Some(summary.read.clone());
        }
    }
    Ok(summary)
}

/// Records every test as insufficient evidence for each project of the workspace that has a
/// Google Cloud record, or that an earlier walk found, and was not read in this run, except one that
/// is gone: nothing is expected of it, so its missing answer is no news. Returns how many projects it
/// recorded.
#[allow(clippy::too_many_arguments)]
async fn record_unread(
    pool: &PgPool,
    workspace: &str,
    run: Option<i64>,
    read: &[String],
    left_out: &[LeftOut],
    reason: SourceError,
    e8_settings: &EssentialEightSettings,
    started_at: DateTime<Utc>,
    summary: &mut Summary,
) -> Result<usize, RunError> {
    let recorded = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT ON (target_id) target_id, COALESCE(target_name, target_id)
         FROM (
             SELECT record.target_id, record.target_name, checks.checked_at
             FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND record.provider = $2
             UNION ALL
             SELECT target_id, NULL, NULL FROM connector_known_targets($1, $2)
         ) project
         WHERE NOT (target_id = ANY($3))
           AND NOT EXISTS (
               SELECT 1 FROM connector_repositories_left known
               WHERE (known.workspace_id, known.provider, known.repository_id)
                     = ($1, $2, project.target_id)
                 AND known.returned_at IS NULL)
         ORDER BY target_id, checked_at DESC NULLS LAST",
    )
    .bind(workspace)
    .bind(Provider::GoogleCloud.as_str())
    .bind(read)
    .fetch_all(pool)
    .await?;
    let finished_at = Utc::now();
    let by_decision = exclusions::project_ids(left_out);
    let unread: Vec<_> = recorded
        .into_iter()
        .filter(|(id, _)| !by_decision.contains(id))
        .collect();
    for (id, name) in &unread {
        let project = Project {
            id: id.clone(),
            name: name.clone(),
            number: None,
            ancestors: None,
        };
        let results = rules::unread_leaving_out(
            &project,
            reason,
            e8_settings,
            left_out,
            started_at,
            finished_at,
        );
        record(pool, workspace, run, &results, false, summary).await?;
    }
    Ok(unread.len())
}

fn record_result_gaps(
    result: &crate::connector_contract::CheckResult,
    opt_in_log_entries_denied: bool,
    summary: &mut Summary,
) {
    let reasons = result.collection().coverage.reasons();
    if summary.gap.is_none() {
        summary.gap = reasons
            .iter()
            .copied()
            .find(|reason| reason.is_connection_gap());
    }
    if summary.health_gap.is_none() {
        let ignore_opt_in_denied = opt_in_log_entries_denied
            && result.collection().rule.id == rules::CLOUD_LOGGING_APP_CONTROL_EVENTS.id;
        summary.health_gap = reasons.iter().copied().find(|reason| {
            reason.is_connection_gap()
                && !(ignore_opt_in_denied && *reason == CoverageReason::MissingPermission)
        });
    }
}

/// The connector's inventory change time as the run starts, or `Disconnected` when an operator
/// disconnected it.
async fn claim_fence(pool: &PgPool, workspace: &str) -> Result<Option<DateTime<Utc>>, RunError> {
    let mut tx = pool.begin().await?;
    let fence =
        connector_inventory::lock_connected_fence(&mut tx, workspace, Provider::GoogleCloud)
            .await?;
    tx.commit().await?;
    match fence {
        connector_inventory::ConnectedFence::Connected(fence) => Ok(fence),
        connector_inventory::ConnectedFence::Disconnected => Err(RunError::Disconnected),
    }
}

/// Holds the connector's inventory row until the caller's transaction ends, after a disconnect
/// that has not committed yet, and refuses the write once the connector is disconnected or
/// its inventory row changed since the run started.
async fn require_connected(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    fence: Option<Option<DateTime<Utc>>>,
) -> Result<(), RunError> {
    let connected = match fence {
        Some(fence) => {
            connector_inventory::lock_connected_since(
                connection,
                workspace,
                Provider::GoogleCloud,
                fence,
            )
            .await?
        }
        None => {
            connector_inventory::lock_provider(&mut *connection, workspace, Provider::GoogleCloud)
                .await?;
            !connector_inventory::disconnected_held(connection, workspace, Provider::GoogleCloud)
                .await?
        }
    };
    if !connected {
        return Err(RunError::Disconnected);
    }
    Ok(())
}

/// Records which projects the walk found before the first of them is read, so that a run cut short
/// leaves no test passing on the projects it came to.
async fn note_walk(
    pool: &PgPool,
    workspace: &str,
    run: i64,
    summary: &Summary,
) -> Result<(), RunError> {
    let mut tx = pool.begin().await?;
    require_connected(&mut tx, workspace, summary.inventory_fence).await?;
    if !schedule::renew_lease(&mut tx, workspace, run).await? {
        return Err(RunError::Closed);
    }
    let started_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT started_at FROM google_cloud_runs WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(run)
    .fetch_one(&mut *tx)
    .await?;
    checks::note_targets_read(
        &mut tx,
        workspace,
        Provider::GoogleCloud,
        &summary.read,
        started_at,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Records one project's results. A run keeps its lease and holds itself open for the whole
/// write; a run that was closed, or whose connector was disconnected, records nothing.
async fn record(
    pool: &PgPool,
    workspace: &str,
    run: Option<i64>,
    results: &[crate::connector_contract::CheckResult],
    opt_in_log_entries_denied: bool,
    summary: &mut Summary,
) -> Result<(), RunError> {
    let mut tx = pool.begin().await?;
    require_connected(&mut tx, workspace, summary.inventory_fence).await?;
    if let Some(run) = run
        && !schedule::renew_lease(&mut tx, workspace, run).await?
    {
        return Err(RunError::Closed);
    }
    for result in results {
        record_result_gaps(result, opt_in_log_entries_denied, summary);
        if let Err(error) = store::record(&mut tx, workspace, result).await {
            tracing::warn!(rule = result.collection().rule.id, %error, "Google Cloud check was not stored");
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Brings the asset inventory up to date with one project's systems. A run that was closed, or
/// whose connector was disconnected, records nothing.
async fn record_systems(
    pool: &PgPool,
    workspace: &str,
    run: Option<i64>,
    snapshot: &collect::Snapshot,
    started_at: DateTime<Utc>,
    fence: Option<Option<DateTime<Utc>>>,
) -> Result<(), RunError> {
    let mut tx = pool.begin().await?;
    require_connected(&mut tx, workspace, fence).await?;
    if let Some(run) = run
        && !schedule::renew_lease(&mut tx, workspace, run).await?
    {
        return Err(RunError::Closed);
    }
    reconcile_systems(
        &mut tx,
        workspace,
        Provider::GoogleCloud,
        Account {
            id: &snapshot.project.id,
            name: &snapshot.project.name,
        },
        started_at,
        &assets::listings(snapshot),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Runs the tests once for the configured scope and records the run, checks and health.
/// A run that cannot read records insufficient evidence; it never stops the schedule. A
/// disconnected connector reads nothing.
pub async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    run_id: i64,
) -> Result<Summary, RunError> {
    let state = {
        let mut connection = pool.acquire().await?;
        connector_inventory::collection_state(
            &mut connection,
            &config.workspace,
            Provider::GoogleCloud,
            true,
        )
        .await?
    };
    if state == CollectionState::Disconnected {
        return Err(RunError::Disconnected);
    }
    let summary = match auth::tokens(client, &config.credentials).await {
        Ok(tokens) => {
            let google = Google::new(client.clone(), tokens);
            collect_and_record(pool, config, &google, Some(run_id)).await?
        }
        Err(error) => {
            let reason = auth_reason(error);
            let e8_settings = resolve_e8_settings(pool, &config.workspace).await?;
            let mut summary = Summary {
                projects: 0,
                gap: Some(reason.reason()),
                health_gap: Some(reason.reason()),
                refused: matches!(error, AuthError::Unreadable | AuthError::Refused),
                listed: None,
                read: Vec::new(),
                left_out: None,
                left_out_missing: Vec::new(),
                inventory_fence: Some(claim_fence(pool, &config.workspace).await?),
            };
            match &config.scope {
                Scope::Projects(ids) => {
                    summary.projects = ids.len();
                    let now = Utc::now();
                    for id in ids {
                        let project = Project {
                            id: id.clone(),
                            name: id.clone(),
                            number: None,
                            ancestors: None,
                        };
                        let results =
                            rules::unread_with_settings(&project, reason, &e8_settings, now, now);
                        record(
                            pool,
                            &config.workspace,
                            Some(run_id),
                            &results,
                            false,
                            &mut summary,
                        )
                        .await?;
                    }
                }
                Scope::Organization(_) => {
                    summary.projects = record_unread(
                        pool,
                        &config.workspace,
                        Some(run_id),
                        &[],
                        &[],
                        reason,
                        &e8_settings,
                        Utc::now(),
                        &mut summary,
                    )
                    .await?;
                }
            }
            summary
        }
    };
    finish(pool, config, run_id, &summary).await?;
    Ok(summary)
}

/// Records how the run ended and the health it left. A run that was closed meanwhile, or
/// whose connector was disconnected, records neither.
pub async fn finish(
    pool: &PgPool,
    config: &Config,
    run_id: i64,
    summary: &Summary,
) -> Result<(), RunError> {
    let mut tx = pool.begin().await?;
    require_connected(&mut tx, &config.workspace, summary.inventory_fence).await?;
    let started_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "UPDATE google_cloud_runs
         SET finished_at = statement_timestamp(), projects = $3, complete = $4, listed_projects = $5,
             left_out = $6
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL
         RETURNING started_at",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(i32::try_from(summary.projects).unwrap_or(i32::MAX))
    .bind(summary.complete())
    .bind(summary.listed.as_deref())
    .bind(
        summary
            .left_out
            .as_deref()
            .map(|left_out| exclusions::recorded(left_out, &summary.left_out_missing)),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(RunError::Closed)?;
    note_unread_accounts(
        &mut tx,
        &config.workspace,
        Provider::GoogleCloud,
        &summary.read,
        started_at,
    )
    .await?;
    // Only the settings, or a walk that listed every project of the organization, say which are gone.
    // Any other walk says which it read, so a project that had left is back.
    let every = match &config.scope {
        Scope::Projects(ids) => Some(ids),
        Scope::Organization(_) => summary.listed.as_ref(),
    };
    if let Some(listed) = every {
        keep_accounts(&mut tx, &config.workspace, Provider::GoogleCloud, listed).await?;
        checks::note_run_targets(
            &mut tx,
            &config.workspace,
            Provider::GoogleCloud,
            listed,
            started_at,
        )
        .await?;
    } else {
        checks::note_targets_read(
            &mut tx,
            &config.workspace,
            Provider::GoogleCloud,
            &summary.read,
            started_at,
        )
        .await?;
        // A walk that missed something still knows what it left out on purpose, unless an
        // administrator has it read again since.
        let standing = exclusions::standing(&mut tx, config).await?;
        let left_out: Vec<LeftOut> = summary
            .left_out
            .iter()
            .flatten()
            .filter(|item| standing.contains(&item.exclusion))
            .cloned()
            .collect();
        exclusions::leave_out(
            &mut tx,
            &config.workspace,
            &exclusions::project_ids(&left_out),
        )
        .await?;
    }
    // A requested run holds off the scheduler while it reads. Consume a
    // pending read only when the run records, so an expired lease still
    // lets the scheduler recover it. Leave later schedule changes alone.
    sqlx::query(
        "UPDATE google_cloud_schedules s
         SET next_due_at = r.started_at + make_interval(hours => s.interval_hours)
         FROM google_cloud_runs r
         WHERE s.workspace_id = $1 AND r.workspace_id = s.workspace_id AND r.id = $2
           AND r.requested_by_member_id IS NOT NULL AND s.enabled
           AND s.next_due_at <= r.started_at",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .execute(&mut *tx)
    .await?;
    health::record_change(
        &mut tx,
        &config.workspace,
        Provider::GoogleCloud,
        summary.health(),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Outcome, Target,
    };

    fn check_with_coverage(
        rule: crate::connector_contract::RuleIdentity,
        coverage: Coverage,
    ) -> CheckResult {
        let now = Utc::now();
        CheckResult::new(
            Collection {
                rule,
                target: Target {
                    id: "northwind-prod-421".to_owned(),
                    name: "Northwind production".to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["northwind-prod-421".to_owned()],
                    window_from: None,
                    as_of: now,
                    collector_version: rules::COLLECTOR_VERSION,
                    started_at: now,
                    finished_at: now,
                },
                coverage,
            },
            Outcome::InsufficientEvidence,
            Vec::new(),
            format!(
                "{} in Google Cloud project Northwind production.",
                rule.title
            ),
        )
    }

    #[test]
    fn missing_opt_in_log_entries_permission_never_degrades_run_health() {
        let result = check_with_coverage(
            rules::CLOUD_LOGGING_APP_CONTROL_EVENTS,
            Coverage::complete().and(false, CoverageReason::MissingPermission),
        );

        let mut opt_in_summary = Summary::default();
        record_result_gaps(&result, true, &mut opt_in_summary);
        assert_eq!(opt_in_summary.gap, Some(CoverageReason::MissingPermission));
        assert_eq!(opt_in_summary.health_gap, None);
        assert_eq!(
            opt_in_summary.health(),
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            }
        );

        let mut required_sink_summary = Summary::default();
        record_result_gaps(&result, false, &mut required_sink_summary);
        assert_eq!(
            required_sink_summary.health(),
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::MissingPermission),
            }
        );

        let rate_limited = check_with_coverage(
            rules::CLOUD_LOGGING_APP_CONTROL_EVENTS,
            Coverage::complete().and(false, CoverageReason::RateLimit),
        );
        let mut rate_limit_summary = Summary::default();
        record_result_gaps(&rate_limited, true, &mut rate_limit_summary);
        assert_eq!(
            rate_limit_summary.health(),
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            }
        );
    }
}
