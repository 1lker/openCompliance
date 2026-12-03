//! Catalog entries joined with the stored results a member may read.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{CatalogRule, RuleVersion, find, requirement_title};
use crate::{
    access::Member,
    checks::CheckStatus,
    connector_contract::{CoverageReason, CoverageState, Provider},
    control_register::PAGE_SIZE,
};

/// Whose results a catalog read may include.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Viewer<'a> {
    pub(crate) workspace: &'a str,
    /// A reviewer reads only checks selected in an engagement assigned to them.
    pub(crate) reviewer: Option<&'a str>,
}

/// Sources whose connection serves the workspace, and the GitHub schedule interval.
#[derive(Clone, Debug, Default)]
pub(crate) struct Sources {
    pub(crate) configured: Vec<Provider>,
    pub(crate) github_interval_hours: Option<i32>,
}

/// Records the viewer may read. Operators read every record of the workspace.
const VISIBLE: &str = "record.workspace_id = $1 AND ($2::text IS NULL OR EXISTS (
    SELECT 1 FROM audit_engagement_checks selection
    JOIN audit_engagements engagement
      ON (engagement.workspace_id, engagement.id) = (selection.workspace_id, selection.engagement_id)
    JOIN audit_engagement_reviewers assigned
      ON (assigned.workspace_id, assigned.engagement_id) = (engagement.workspace_id, engagement.id)
    WHERE selection.workspace_id = record.workspace_id AND selection.check_id = record.check_id
      AND engagement.revoked_at IS NULL AND assigned.member_id = $2
))";

/// Where a rule stands in the workspace. A rule that is disabled or has never run
/// has no outcome and never counts as passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TestRuleState)]
pub(crate) enum RuleState {
    /// The rule's source is not configured for this workspace.
    Disabled,
    /// The source is configured and no run has been recorded.
    NeverRun,
    /// At least one run is recorded; each scope carries its own outcome.
    Run,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schema(as = TestCadence)]
pub(crate) enum Cadence {
    /// Runs on the workspace's saved schedule.
    Scheduled {
        #[serde(rename = "intervalHours")]
        interval_hours: i32,
    },
    /// Runs when an operator starts a run.
    OnRequest,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRequirement)]
pub(crate) struct Requirement {
    framework: &'static str,
    edition: &'static str,
    identifier: &'static str,
    title: &'static str,
}

/// The latest result of a rule for one resource scope.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestScopeState)]
pub(crate) struct ScopeState {
    target_id: String,
    target_name: String,
    result: CheckStatus,
    rule_version: String,
    /// False when the result names a version this release does not describe.
    version_known: bool,
    check_id: String,
    checked_at: DateTime<Utc>,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    /// The most recent run that read its full scope, whatever its outcome.
    #[schema(required = true)]
    last_complete_run_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestCatalogEntry)]
pub(crate) struct CatalogEntry {
    rule_id: &'static str,
    title: &'static str,
    provider: Provider,
    version: &'static str,
    permissions: Vec<&'static str>,
    resource_scope: &'static str,
    cadence: Cadence,
    requirements: Vec<Requirement>,
    how_to_fix: &'static str,
    /// Newest first; the first is the version this release runs.
    versions: Vec<RuleVersion>,
    state: RuleState,
    scopes: Vec<ScopeState>,
}

/// Stored results whose rule this release does not describe.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = UnknownTestRule)]
pub(crate) struct UnknownRule {
    rule_id: String,
    provider: Provider,
    scopes: Vec<ScopeState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestCatalog)]
pub(crate) struct Catalog {
    entries: Vec<CatalogEntry>,
    unknown: Vec<UnknownRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRun)]
pub(crate) struct Run {
    check_id: String,
    rule_version: String,
    version_known: bool,
    target_name: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
}

#[derive(Debug, Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestPinnedControl)]
pub(crate) struct PinnedControl {
    control_id: String,
    title: String,
    control_revision: i32,
    check_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRuleDetail)]
pub(crate) struct RuleDetail {
    entry: CatalogEntry,
    runs: Vec<Run>,
    /// Pass as `after` to read older runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_after: Option<String>,
    controls: Vec<PinnedControl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(FromRow)]
struct ResultRow {
    rule_id: String,
    rule_version: String,
    provider: String,
    target_id: String,
    target_name: String,
    check_id: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    coverage: String,
    coverage_reasons: Vec<String>,
    last_complete_run_at: Option<DateTime<Utc>>,
}

fn provider(value: &str) -> Option<Provider> {
    match value {
        "github" => Some(Provider::Github),
        "google_workspace" => Some(Provider::GoogleWorkspace),
        _ => None,
    }
}

fn coverage(value: &str) -> CoverageState {
    match value {
        "complete" => CoverageState::Complete,
        "partial" => CoverageState::Partial,
        _ => CoverageState::Unknown,
    }
}

fn reasons(values: &[String]) -> Vec<CoverageReason> {
    values
        .iter()
        .filter_map(|value| {
            Some(match value.as_str() {
                "missing_permission" => CoverageReason::MissingPermission,
                "pagination_gap" => CoverageReason::PaginationGap,
                "rate_limit" => CoverageReason::RateLimit,
                "source_unavailable" => CoverageReason::SourceUnavailable,
                "out_of_licence" => CoverageReason::OutOfLicence,
                _ => return None,
            })
        })
        .collect()
}

fn version_known(rules: &[CatalogRule], rule_id: &str, version: &str) -> bool {
    find(rules, rule_id).is_some_and(|entry| entry.knows_version(version))
}

impl ResultRow {
    fn scope(self, rules: &[CatalogRule]) -> ScopeState {
        ScopeState {
            version_known: version_known(rules, &self.rule_id, &self.rule_version),
            target_id: self.target_id,
            target_name: self.target_name,
            result: self.result,
            rule_version: self.rule_version,
            check_id: self.check_id,
            checked_at: self.checked_at,
            coverage: coverage(&self.coverage),
            coverage_reasons: reasons(&self.coverage_reasons),
            last_complete_run_at: self.last_complete_run_at,
        }
    }
}

/// The latest visible result per rule and resource scope, with the time of the
/// most recent run in that scope that read its full scope.
async fn latest_results(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rule_id: Option<&str>,
) -> Result<Vec<ResultRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "WITH visible AS (
             SELECT record.rule_id, record.rule_version, record.provider, record.target_id,
                    record.target_name, record.check_id, checks.status AS result, checks.checked_at,
                    record.coverage, record.coverage_reasons
             FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE {VISIBLE} AND ($3::text IS NULL OR record.rule_id = $3)
         )
         SELECT DISTINCT ON (rule_id, target_id) *,
                max(checked_at) FILTER (WHERE coverage = 'complete')
                    OVER (PARTITION BY rule_id, target_id) AS last_complete_run_at
         FROM visible
         ORDER BY rule_id, target_id, checked_at DESC, check_id DESC"
    ))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_id)
    .fetch_all(connection)
    .await
}

fn entry(catalog_rule: &CatalogRule, sources: &Sources, scopes: Vec<ScopeState>) -> CatalogEntry {
    let provider = catalog_rule.provider();
    let state = if !sources.configured.contains(&provider) {
        RuleState::Disabled
    } else if scopes.is_empty() {
        RuleState::NeverRun
    } else {
        RuleState::Run
    };
    let cadence = match (provider, sources.github_interval_hours) {
        (Provider::Github, Some(interval_hours)) => Cadence::Scheduled { interval_hours },
        _ => Cadence::OnRequest,
    };
    CatalogEntry {
        rule_id: catalog_rule.rule.id,
        title: catalog_rule.rule.title,
        provider,
        version: catalog_rule.rule.version,
        permissions: catalog_rule.rule.permissions.to_vec(),
        resource_scope: catalog_rule.resource_scope,
        cadence,
        requirements: catalog_rule
            .requirements
            .iter()
            .filter_map(|requirement| {
                Some(Requirement {
                    framework: requirement.framework,
                    edition: requirement.edition,
                    identifier: requirement.identifier,
                    title: requirement_title(requirement)?,
                })
            })
            .collect(),
        how_to_fix: catalog_rule.how_to_fix,
        versions: catalog_rule.versions.to_vec(),
        state,
        scopes,
    }
}

/// Every catalog entry with its per-scope state, plus stored results of unknown rules.
/// A reviewer sees only entries backed by a check selected for them.
pub(crate) async fn catalog(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    rules: &[CatalogRule],
) -> Result<Catalog, sqlx::Error> {
    let mut by_rule: BTreeMap<String, Vec<ResultRow>> = BTreeMap::new();
    for row in latest_results(connection, viewer, None).await? {
        by_rule.entry(row.rule_id.clone()).or_default().push(row);
    }
    let mut entries = Vec::with_capacity(rules.len());
    for catalog_rule in rules {
        let rows = by_rule.remove(catalog_rule.rule.id).unwrap_or_default();
        if viewer.reviewer.is_some() && rows.is_empty() {
            continue;
        }
        let scopes = rows.into_iter().map(|row| row.scope(rules)).collect();
        entries.push(entry(catalog_rule, sources, scopes));
    }
    let unknown = by_rule
        .into_iter()
        .filter_map(|(rule_id, rows)| {
            let provider = rows.first().and_then(|row| provider(&row.provider))?;
            Some(UnknownRule {
                rule_id,
                provider,
                scopes: rows.into_iter().map(|row| row.scope(rules)).collect(),
            })
        })
        .collect();
    Ok(Catalog {
        entries,
        unknown,
        access: None,
    })
}

#[derive(FromRow)]
struct RunRow {
    check_id: String,
    rule_version: String,
    target_name: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    coverage: String,
    coverage_reasons: Vec<String>,
}

pub(crate) enum DetailError {
    NotFound,
    InvalidCursor,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for DetailError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// One rule's entry, a page of its visible runs newest first, and, for operators,
/// the controls that pin one of its checks.
pub(crate) async fn rule(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    rules: &[CatalogRule],
    rule_id: &str,
    after: Option<&str>,
) -> Result<RuleDetail, DetailError> {
    let catalog_rule = find(rules, rule_id).ok_or(DetailError::NotFound)?;
    let scopes: Vec<ScopeState> = latest_results(connection, viewer, Some(rule_id))
        .await?
        .into_iter()
        .map(|row| row.scope(rules))
        .collect();
    if viewer.reviewer.is_some() && scopes.is_empty() {
        return Err(DetailError::NotFound);
    }
    let cursor = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as::<_, (DateTime<Utc>, String)>(&format!(
                "SELECT checks.checked_at, checks.id FROM connector_check_records record
                 JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
                 WHERE {VISIBLE} AND record.rule_id = $3 AND record.check_id = $4"
            ))
            .bind(viewer.workspace)
            .bind(viewer.reviewer)
            .bind(rule_id)
            .bind(after)
            .fetch_optional(&mut *connection)
            .await?
            .ok_or(DetailError::InvalidCursor)?,
        ),
    };
    let mut rows = sqlx::query_as::<_, RunRow>(&format!(
        "SELECT record.check_id, record.rule_version, record.target_name, checks.status AS result,
                checks.checked_at, record.coverage, record.coverage_reasons
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE {VISIBLE} AND record.rule_id = $3
           AND ($4::timestamptz IS NULL OR (checks.checked_at, checks.id) < ($4, $5))
         ORDER BY checks.checked_at DESC, checks.id DESC
         LIMIT $6"
    ))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_id)
    .bind(cursor.as_ref().map(|(checked_at, _)| *checked_at))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *connection)
    .await?;
    let next_after = (rows.len() > PAGE_SIZE).then(|| {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.check_id.clone())
    });
    let runs = rows
        .into_iter()
        .map(|row| Run {
            version_known: catalog_rule.knows_version(&row.rule_version),
            check_id: row.check_id,
            rule_version: row.rule_version,
            target_name: row.target_name,
            result: row.result,
            checked_at: row.checked_at,
            coverage: coverage(&row.coverage),
            coverage_reasons: reasons(&row.coverage_reasons),
        })
        .collect();
    let controls = if viewer.reviewer.is_some() {
        Vec::new()
    } else {
        sqlx::query_as::<_, PinnedControl>(
            "SELECT DISTINCT ON (link.control_id)
                    link.control_id::text AS control_id, link.control_revision, link.check_id,
                    CASE WHEN latest.revision IS NULL THEN control.title
                         ELSE latest.definition->>'title' END AS title
             FROM control_evidence_links link
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = (link.workspace_id, link.check_id)
             JOIN program_controls control
               ON (control.workspace_id, control.id) = (link.workspace_id, link.control_id)
             LEFT JOIN LATERAL (
                 SELECT revision, definition FROM program_control_revisions revision
                 WHERE (revision.workspace_id, revision.control_id) = (control.workspace_id, control.id)
                 ORDER BY revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE link.workspace_id = $1 AND record.rule_id = $2
             ORDER BY link.control_id, link.linked_at DESC, link.id DESC",
        )
        .bind(viewer.workspace)
        .bind(rule_id)
        .fetch_all(&mut *connection)
        .await?
    };
    Ok(RuleDetail {
        entry: entry(catalog_rule, sources, scopes),
        runs,
        next_after: next_after.flatten(),
        controls,
        access: None,
    })
}
