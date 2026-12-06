//! The latest recorded result of every settings rule, per selected repository and for the
//! organization, read from the shared check record without contacting GitHub. An organization
//! result counts only when it was read through the installation the connection uses now.

use std::{collections::BTreeMap, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    rules::{JUDGED_RULES, ORGANIZATION_RULES, REPOSITORY_RULES},
    run::MISSING_PERMISSION_KEY,
};
use crate::{
    checks::CheckStatus,
    connector_contract::{CoverageReason, CoverageState, RuleIdentity},
    github_repositories::SelectedRepository,
};

/// One rule's latest result on one target.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubSettingsTestResult)]
pub struct TestResult {
    rule_id: &'static str,
    title: &'static str,
    outcome: CheckStatus,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    /// GitHub App permissions the installation has not accepted that this result needed.
    missing_permissions: Vec<String>,
    check_id: String,
    checked_at: DateTime<Utc>,
}

/// The latest results on one repository or organization.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubSettingsTarget)]
pub struct TargetTests {
    /// GitHub's immutable numeric ID, as a decimal string.
    target_id: String,
    name: String,
    /// Results in the screen's order; a rule that has not run yet is left out.
    tests: Vec<TestResult>,
}

/// A permission that the latest results need and the installation has not accepted.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubMissingPermission)]
pub struct MissingPermission {
    /// GitHub's permission key, such as `administration`.
    permission: String,
    /// Titles of the rules that need it.
    tests: Vec<&'static str>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubSettingsReport)]
pub struct Report {
    /// Every selected repository, with the latest result of each repository rule.
    repositories: Vec<TargetTests>,
    /// The organization of the installation the connection uses now, once an organization rule
    /// has run through it. Results read through an earlier installation stay recorded but are
    /// not shown.
    #[schema(required = true)]
    organization: Option<TargetTests>,
    missing_permissions: Vec<MissingPermission>,
    #[schema(required = true)]
    last_run_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct Row {
    rule_id: String,
    target_id: String,
    target_name: String,
    status: CheckStatus,
    coverage: String,
    coverage_reasons: Vec<String>,
    check_id: String,
    checked_at: DateTime<Utc>,
    missing: Json<Vec<String>>,
}

fn rule(id: &str) -> Option<RuleIdentity> {
    REPOSITORY_RULES
        .into_iter()
        .chain(JUDGED_RULES)
        .chain(ORGANIZATION_RULES)
        .find(|rule| rule.id == id)
}

fn result(row: Row) -> Option<(String, String, TestResult)> {
    let rule = rule(&row.rule_id)?;
    Some((
        row.target_id,
        row.target_name,
        TestResult {
            rule_id: rule.id,
            title: rule.title,
            outcome: row.status,
            coverage: CoverageState::parse(&row.coverage)?,
            coverage_reasons: row
                .coverage_reasons
                .iter()
                .filter_map(|reason| CoverageReason::parse(reason))
                .collect(),
            missing_permissions: row.missing.0,
            check_id: row.check_id,
            checked_at: row.checked_at,
        },
    ))
}

fn order(results: &mut [TestResult], rules: &[RuleIdentity]) {
    results.sort_by_key(|result| rules.iter().position(|rule| rule.id == result.rule_id));
}

/// The latest result of each settings rule on each target the workspace recorded: every
/// repository rule on `selected`, and the organization rules read through `installation`.
pub async fn read(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    selected: &[SelectedRepository],
) -> Result<Report, sqlx::Error> {
    let every_repository_rule: Vec<RuleIdentity> =
        REPOSITORY_RULES.into_iter().chain(JUDGED_RULES).collect();
    let repository_rules: Vec<&str> = every_repository_rule.iter().map(|rule| rule.id).collect();
    let organization_rules: Vec<&str> = ORGANIZATION_RULES.iter().map(|rule| rule.id).collect();
    let selected_ids: Vec<String> = selected
        .iter()
        .map(|repository| repository.id.to_string())
        .collect();
    let rows = sqlx::query_as::<_, Row>(
        "SELECT DISTINCT ON (record.rule_id, record.target_id)
                record.rule_id, record.target_id, record.target_name, item.status,
                record.coverage, record.coverage_reasons, record.check_id,
                item.checked_at,
                COALESCE((
                    SELECT jsonb_agg(fact->>'detail' ORDER BY fact->>'detail')
                    FROM jsonb_array_elements(record.record->'observations') fact
                    WHERE starts_with(fact->>'key', $3)
                ), '[]'::jsonb) AS missing
         FROM connector_check_records record
         JOIN checks item ON item.workspace_id = record.workspace_id AND item.id = record.check_id
         LEFT JOIN github_organization_reads link
           ON link.workspace_id = record.workspace_id AND link.check_id = record.check_id
         WHERE record.workspace_id = $1 AND record.provider = 'github'
           AND ((record.rule_id = ANY($2) AND record.target_id = ANY($6))
                OR (record.rule_id = ANY($4) AND link.installation_id = $5::text::numeric))
         ORDER BY record.rule_id, record.target_id, item.checked_at DESC, record.check_id DESC",
    )
    .bind(workspace)
    .bind(&repository_rules)
    .bind(MISSING_PERMISSION_KEY)
    .bind(&organization_rules)
    .bind(installation.to_string())
    .bind(&selected_ids)
    .fetch_all(&mut *database)
    .await?;

    let mut repositories_by_target: BTreeMap<String, Vec<TestResult>> = BTreeMap::new();
    let mut organizations_by_target: BTreeMap<String, (String, Vec<TestResult>)> = BTreeMap::new();
    for (target, name, result) in rows.into_iter().filter_map(result) {
        if repository_rules.contains(&result.rule_id) {
            if selected_ids.iter().any(|id| id == &target) {
                repositories_by_target
                    .entry(target)
                    .or_default()
                    .push(result);
            }
        } else if organization_rules.contains(&result.rule_id) {
            let entry = organizations_by_target
                .entry(target)
                .or_insert_with(|| (name, Vec::new()));
            entry.1.push(result);
        }
    }

    let repositories: Vec<TargetTests> = selected
        .iter()
        .map(|repository| {
            let id = repository.id.to_string();
            let mut tests = repositories_by_target
                .get(&id)
                .cloned()
                .unwrap_or_default();
            order(&mut tests, &every_repository_rule);
            TargetTests {
                target_id: id,
                name: repository.full_name.clone(),
                tests,
            }
        })
        .collect();

    let organization = organizations_by_target
        .into_iter()
        .filter_map(|(id, (name, tests))| {
            let latest = tests.iter().map(|test| test.checked_at).max()?;
            Some((latest, id, name, tests))
        })
        .max_by_key(|(latest, ..)| *latest)
        .map(|(_, id, name, mut tests)| {
            order(&mut tests, &ORGANIZATION_RULES);
            TargetTests {
                target_id: id,
                name,
                tests,
            }
        });

    let last_run_at = repositories
        .iter()
        .chain(organization.iter())
        .flat_map(|target| &target.tests)
        .map(|test| test.checked_at)
        .max();

    let mut missing: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    for test in repositories
        .iter()
        .chain(organization.iter())
        .flat_map(|target| &target.tests)
    {
        for permission in &test.missing_permissions {
            let titles = missing.entry(permission.clone()).or_default();
            if !titles.contains(&test.title) {
                titles.push(test.title);
            }
        }
    }

    Ok(Report {
        repositories,
        organization,
        missing_permissions: missing
            .into_iter()
            .map(|(permission, tests)| MissingPermission { permission, tests })
            .collect(),
        last_run_at,
    })
}
