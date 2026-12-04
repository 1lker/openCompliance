//! One run: mint short-lived tokens, find the projects in scope, read each project and
//! record one check per test and project, then record connection health.

use chrono::Utc;
use sqlx::PgPool;

use super::{
    Config, Scope,
    auth::{self, AuthError},
    collect::{self, AncestorPolicies, Project},
    rules, schedule,
    source::{Fetch, Google, SourceError},
};
use crate::connector_contract::{
    CoverageReason, Provider,
    health::{self, HealthChange, HealthState},
    store,
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) projects: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// Whether Google refused the credential before anything was read.
    pub(crate) refused: bool,
    /// Organization scope: the projects the walk listed, when it listed every one of them.
    /// The connection shows these as the projects in scope.
    pub(crate) listed: Option<Vec<String>>,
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

fn auth_reason(error: AuthError) -> SourceError {
    match error {
        AuthError::Unreadable | AuthError::Refused => SourceError::PermissionDenied,
        AuthError::Unavailable => SourceError::Unavailable,
    }
}

/// Reads every project with the given source and records the checks. A run that has a record
/// keeps its lease after each project, so a restarting instance can tell it is still alive.
pub(crate) async fn collect_and_record(
    pool: &PgPool,
    config: &Config,
    fetch: &impl Fetch,
    run: Option<i64>,
) -> Result<Summary, sqlx::Error> {
    let started_at = Utc::now();
    let listed = collect::projects(fetch, &config.scope).await;
    let mut summary = Summary {
        projects: listed.projects.len(),
        gap: listed.gaps.first().map(|gap| gap.reason()),
        refused: false,
        listed: None,
    };
    let read: Vec<String> = listed
        .projects
        .iter()
        .map(|project| project.id.clone())
        .collect();
    let mut ancestors = AncestorPolicies::default();
    for project in listed.projects {
        let snapshot = collect::snapshot(fetch, project, &mut ancestors).await;
        let results = rules::results(&snapshot, &config.parameters, started_at, Utc::now());
        record(pool, &config.workspace, &results, &mut summary).await?;
        if let Some(run) = run {
            schedule::renew_lease(pool, &config.workspace, run).await?;
        }
    }
    if matches!(config.scope, Scope::Organization(_)) {
        if read.is_empty() || !listed.gaps.is_empty() {
            // A walk that missed projects, or found none, leaves every earlier result of a
            // project it did not read unproven rather than standing as the latest.
            let reason = listed
                .gaps
                .first()
                .copied()
                .unwrap_or(SourceError::NotFound);
            summary.gap.get_or_insert(reason.reason());
            record_unread(pool, &config.workspace, &read, reason, &mut summary).await?;
        } else {
            summary.listed = Some(read);
        }
    }
    Ok(summary)
}

/// Records every test as insufficient evidence for each project of the workspace that has a
/// Google Cloud record and was not read in this run. Returns how many projects it recorded.
async fn record_unread(
    pool: &PgPool,
    workspace: &str,
    read: &[String],
    reason: SourceError,
    summary: &mut Summary,
) -> Result<usize, sqlx::Error> {
    let recorded = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT ON (target_id) target_id, target_name
         FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2 AND NOT (target_id = ANY($3))
         ORDER BY target_id",
    )
    .bind(workspace)
    .bind(Provider::GoogleCloud.as_str())
    .bind(read)
    .fetch_all(pool)
    .await?;
    let now = Utc::now();
    for (id, name) in &recorded {
        let project = Project {
            id: id.clone(),
            name: name.clone(),
            ancestors: None,
        };
        let results = rules::unread(&project, reason, now, now);
        record(pool, workspace, &results, summary).await?;
    }
    Ok(recorded.len())
}

async fn record(
    pool: &PgPool,
    workspace: &str,
    results: &[crate::connector_contract::CheckResult],
    summary: &mut Summary,
) -> Result<(), sqlx::Error> {
    let mut connection = pool.acquire().await?;
    for result in results {
        if summary.gap.is_none() {
            summary.gap = result.collection().coverage.reasons().first().copied();
        }
        if let Err(error) = store::record(&mut connection, workspace, result).await {
            tracing::warn!(rule = result.collection().rule.id, %error, "Google Cloud check was not stored");
        }
    }
    Ok(())
}

/// Runs the tests once for the configured scope and records the run, checks and health.
/// A run that cannot read records insufficient evidence; it never stops the schedule.
pub(crate) async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    run_id: i64,
) -> Result<Summary, sqlx::Error> {
    let summary = match auth::tokens(client, &config.credentials).await {
        Ok(tokens) => {
            let google = Google::new(client.clone(), tokens);
            collect_and_record(pool, config, &google, Some(run_id)).await?
        }
        Err(error) => {
            let reason = auth_reason(error);
            let mut summary = Summary {
                projects: 0,
                gap: Some(reason.reason()),
                refused: error != AuthError::Unavailable,
                listed: None,
            };
            match &config.scope {
                Scope::Projects(ids) => {
                    summary.projects = ids.len();
                    let now = Utc::now();
                    for id in ids {
                        let project = Project {
                            id: id.clone(),
                            name: id.clone(),
                            ancestors: None,
                        };
                        let results = rules::unread(&project, reason, now, now);
                        record(pool, &config.workspace, &results, &mut summary).await?;
                    }
                }
                Scope::Organization(_) => {
                    summary.projects =
                        record_unread(pool, &config.workspace, &[], reason, &mut summary).await?;
                }
            }
            summary
        }
    };
    finish(pool, config, run_id, &summary).await?;
    Ok(summary)
}

pub(crate) async fn finish(
    pool: &PgPool,
    config: &Config,
    run_id: i64,
    summary: &Summary,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE google_cloud_runs
         SET finished_at = statement_timestamp(), projects = $3, complete = $4, listed_projects = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(i32::try_from(summary.projects).unwrap_or(i32::MAX))
    .bind(summary.complete())
    .bind(summary.listed.as_deref())
    .execute(&mut *tx)
    .await?;
    health::record_change(
        &mut tx,
        &config.workspace,
        Provider::GoogleCloud,
        summary.health(),
    )
    .await?;
    tx.commit().await
}
