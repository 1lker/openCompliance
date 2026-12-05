//! One run of every settings rule: each selected repository, then the installation's
//! organization, each recorded as a check through the connector contract. A source that
//! cannot be read records insufficient evidence; nothing stops the next run.

use std::num::NonZeroU64;

use chrono::{DateTime, Utc};
use sqlx::{Connection as _, PgConnection};

use super::{
    collect,
    evaluate::{self, AccountKind, Evaluation, Gap},
    rules::{
        COLLABORATORS_TWO_FACTOR, MEMBERS_TWO_FACTOR, ORGANIZATION_RULES, ORGANIZATION_TWO_FACTOR,
        REPOSITORY_RULES,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, RuleIdentity, Target,
        store::{self, StoreError},
    },
    github_repositories::SelectedRepository,
    github_routes::Connection,
    github_schedule::PREPARE_TIMEOUT,
    github_transport::{Installation, SourceError},
};

const COLLECTOR_VERSION: &str = "github-settings-collector@1";
const SOURCE: &str = "GitHub REST API";
/// Observation keys that name a permission the installation has not accepted.
pub const MISSING_PERMISSION_KEY: &str = "missing-permission-";

/// Records one evaluation as a check of `rule` on `target`.
pub fn result(
    rule: RuleIdentity,
    target: Target,
    evaluation: Evaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let coverage = evaluation
        .gaps
        .iter()
        .fold(Coverage::complete(), |coverage, gap| {
            coverage.and(false, gap.reason)
        });
    let mut observations: Vec<Observation> = evaluation
        .facts
        .into_iter()
        .map(|(key, label, detail)| Observation {
            key,
            label,
            detail,
            source: format!("{SOURCE}, {}", target.name),
            observed_at: finished_at,
        })
        .collect();
    observations.extend(evaluation.gaps.iter().filter_map(|gap| {
        gap.permission.map(|permission| Observation {
            key: format!("{MISSING_PERMISSION_KEY}{permission}"),
            label: "Permission to accept".to_owned(),
            detail: permission.to_owned(),
            source: format!("{SOURCE}, {}", target.name),
            observed_at: finished_at,
        })
    }));
    let description = format!("{} on {}.", rule.title, target.name);
    CheckResult::new(
        Collection {
            rule,
            run: CollectionRun {
                requested_scope: vec![target.id.clone()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            target,
            coverage,
        },
        evaluation.outcome,
        observations,
        description,
    )
}

/// Every result of one run, ready to record.
pub async fn collect(
    connection: &Connection,
    repositories: &[SelectedRepository],
) -> Vec<CheckResult> {
    let started_at = Utc::now();
    let transport = connection.transport();
    let described = match connection.credentials() {
        Ok(credentials) => {
            tokio::time::timeout(PREPARE_TIMEOUT, transport.installation(&credentials))
                .await
                .unwrap_or(Err(SourceError::Unavailable))
                .map(|installation| (credentials, installation))
        }
        Err(error) => Err(error),
    };
    let mut results = Vec::new();
    for repository in repositories {
        let target = Target {
            id: repository.id.to_string(),
            name: repository.full_name.clone(),
        };
        let facts = match &described {
            Ok((credentials, installation)) => tokio::time::timeout(
                PREPARE_TIMEOUT,
                collect::repository(transport, credentials, installation, repository.id),
            )
            .await
            .unwrap_or_else(|_| Err(collect::gap(SourceError::Unavailable))),
            Err(error) => Err(collect::gap(*error)),
        };
        let evaluations = match &facts {
            Ok(facts) => evaluate::repository(facts).to_vec(),
            Err(gap) => vec![evaluate::unreadable(*gap); REPOSITORY_RULES.len()],
        };
        let finished_at = Utc::now();
        for (rule, evaluation) in REPOSITORY_RULES.into_iter().zip(evaluations) {
            results.push(result(
                rule,
                target.clone(),
                evaluation,
                started_at,
                finished_at,
            ));
        }
    }
    if let Ok((credentials, installation)) = &described
        && installation.organization
    {
        results.extend(organization(transport, credentials, installation, started_at).await);
    }
    results
}

/// Every organization rule's result on the installation's organization, in
/// [`ORGANIZATION_RULES`] order.
async fn organization(
    transport: &crate::github_transport::GitHubTransport,
    credentials: &crate::github_transport::AppCredentials,
    installation: &Installation,
    started_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let timed_out = || {
        evaluate::unreadable(Gap::because(
            crate::connector_contract::CoverageReason::SourceUnavailable,
        ))
    };
    let two_factor = tokio::time::timeout(
        PREPARE_TIMEOUT,
        collect::organization(transport, credentials, installation),
    )
    .await
    .map_or_else(
        |_| timed_out(),
        |facts| evaluate::organization_two_factor(&facts),
    );
    let accounts: Vec<(RuleIdentity, Evaluation)> = match tokio::time::timeout(
        PREPARE_TIMEOUT,
        collect::two_factor_accounts(transport, credentials, installation),
    )
    .await
    {
        Ok(read) => read
            .iter()
            .map(|accounts| {
                (
                    account_rule(accounts.kind),
                    evaluate::two_factor_accounts(accounts),
                )
            })
            .collect(),
        Err(_) => [MEMBERS_TWO_FACTOR, COLLABORATORS_TWO_FACTOR]
            .into_iter()
            .map(|rule| (rule, timed_out()))
            .collect(),
    };
    let target = Target {
        id: installation.account_id.to_string(),
        name: installation.account_login.clone(),
    };
    let finished_at = Utc::now();
    [(ORGANIZATION_TWO_FACTOR, two_factor)]
        .into_iter()
        .chain(accounts)
        .map(|(rule, evaluation)| result(rule, target.clone(), evaluation, started_at, finished_at))
        .collect()
}

/// The rule that tests one kind of the organization's accounts.
fn account_rule(kind: AccountKind) -> RuleIdentity {
    match kind {
        AccountKind::Members => MEMBERS_TWO_FACTOR,
        AccountKind::OutsideCollaborators => COLLABORATORS_TWO_FACTOR,
    }
}

/// Records every result of a run through `installation` in the caller's transaction, which holds
/// the sign-in policy (and, for a scheduled job, its claim) until it commits. Each check is written
/// under its own savepoint, so one refused write leaves the others recorded.
pub async fn record(
    transaction: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    results: &[CheckResult],
) -> Result<usize, StoreError> {
    let mut recorded = 0;
    let mut failure = None;
    for result in results {
        match record_one(transaction, workspace, installation, result).await {
            Ok(()) => recorded += 1,
            Err(error) => failure = Some(error),
        }
    }
    match failure {
        Some(error) if recorded == 0 => Err(error),
        _ => Ok(recorded),
    }
}

/// Records one result and, for an organization rule, the installation it was read through, so
/// that coverage and the settings report count it only while the connection uses that
/// installation.
async fn record_one(
    transaction: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    result: &CheckResult,
) -> Result<(), StoreError> {
    let mut write = transaction.begin().await?;
    let check_id = store::record(&mut write, workspace, result).await?;
    let rule = result.collection().rule.id;
    if ORGANIZATION_RULES
        .iter()
        .any(|organization| organization.id == rule)
    {
        sqlx::query(
            "INSERT INTO github_organization_reads (workspace_id, check_id, installation_id)
             VALUES ($1, $2, $3::text::numeric)
             ON CONFLICT (workspace_id, check_id) DO NOTHING",
        )
        .bind(workspace)
        .bind(&check_id)
        .bind(installation.to_string())
        .execute(&mut *write)
        .await?;
    }
    write.commit().await?;
    Ok(())
}
