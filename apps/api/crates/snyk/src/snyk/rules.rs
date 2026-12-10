//! Snyk compliance rules as pure functions of what one run observed.
//!
//! Ships two rules:
//! - `snyk.repositories-monitored@1`: Every in-scope code repository is imported into Snyk as a
//!   target with at least one active monitored project scanned within `scan_window_days`.
//! - `snyk.critical-high-within-sla@1`: Every in-scope repository has a recent active Snyk scan
//!   and no open, unignored critical or high finding stays open longer than `critical_days` or
//!   `high_days`, with ignored issues recorded transparently in the triage trail.
//!
//! Every run stores a full [`Receipt`] (holding zero tokens or secret paths) that replays offline
//! via [`Receipt::replay`], and every recorded check embeds compact judged inputs so portable
//! connector-check bundles fit within [`portable::MAX_BYTES`] (64 KiB) and replay offline via
//! [`portable::Bundle::replay_judged`].

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    Failure,
    model::{
        ExpectedRepository, Inputs, MONITORED_PERMISSIONS, MonitoredParameters, PERM_VIEW_ORG,
        PERM_VIEW_PROJECT_HISTORY, PERM_VIEW_PROJECTS, SLA_PERMISSIONS, SlaParameters, SnykIssue,
        SnykParameters, SnykProject, SnykTarget, SourceError,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    repository_scope,
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings,
    },
    vulnerability_feed::{FeedFinding, FeedSeverity},
};

pub(crate) const SOURCE: &str = "Snyk REST API (2024-10-15)";
pub(crate) const COLLECTOR_VERSION: &str = "snyk-collector@1";

/// Maximum length of one repository entry in `in_scope_repositories`, matching
/// `0081_github_repository_selection.sql` (`length(full_name) BETWEEN 3 AND 256`).
const MAX_REPOSITORY_ENTRY_LEN: usize = 256;

pub const MONITORED_RULE_ID: &str = "snyk.repositories-monitored";
pub const MONITORED_RULE_VERSION: &str = "snyk.repositories-monitored@1";

pub const SLA_RULE_ID: &str = "snyk.critical-high-within-sla";
pub const SLA_RULE_VERSION: &str = "snyk.critical-high-within-sla@1";

pub const MONITORED_RULE: RuleIdentity = RuleIdentity {
    id: MONITORED_RULE_ID,
    version: MONITORED_RULE_VERSION,
    provider: Provider::Snyk,
    permissions: &MONITORED_PERMISSIONS,
    check_prefix: "snyk-monitored",
    record_addressed: true,
    title: "In-scope repositories actively scanned by Snyk",
    statement: "Every in-scope code repository is imported into Snyk as a target with at least one active monitored project scanned within the operator's scan window.",
};

pub const SLA_RULE: RuleIdentity = RuleIdentity {
    id: SLA_RULE_ID,
    version: SLA_RULE_VERSION,
    provider: Provider::Snyk,
    permissions: &SLA_PERMISSIONS,
    check_prefix: "snyk-sla",
    record_addressed: true,
    title: "Critical and high Snyk findings fixed within deadline",
    statement: "Every in-scope repository has a recent active Snyk scan and no open, unignored critical or high Snyk finding stays open longer than the operator's remediation deadline.",
};

pub const RULES: [RuleIdentity; 2] = [MONITORED_RULE, SLA_RULE];

pub const MONITORED_CATALOG: CatalogRule = CatalogRule {
    rule: MONITORED_RULE,
    resource_scope: "In-scope code repositories from operator test settings, connected code-host connectors, or all discovered Snyk targets across accessible organizations.",
    how_to_fix: "Import each unlisted or empty repository into Snyk and ensure at least one active monitored project scans it within your scan freshness window. When evidence is insufficient, grant the Snyk Enterprise Service Account Group Viewer or a custom read-only organization role with View Organization (org.read) and View Projects (org.project.read), set the Scan freshness window on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: MONITORED_RULE_VERSION,
        checks: "Checks that every in-scope code repository is imported into Snyk with an active project scanned within the operator's freshness window. Reads accessible organizations (GET /orgs), targets including empty targets (GET /orgs/{org_id}/targets?exclude_empty=false), and projects with latest scan metadata (GET /orgs/{org_id}/projects?meta.latest_issue_counts=true&meta.latest_dependency_total=true) via Snyk REST API 2024-10-15.",
        passes_when: "Organization, target, and project listings completed with zero errors, at least one repository is in scope, and every in-scope repository matches a Snyk target with at least one active project scanned within scan_window_days.",
        fails_when: "Complete organization and target listings show an in-scope repository with no matching Snyk target, or a matching target with complete project listings has zero projects or only inactive projects.",
        insufficient_when: "The API token file is unreadable, Snyk refused the token (HTTP 401, including wrong region or non-Enterprise plan), a read permission is missing (HTTP 403), requests were rate-limited (HTTP 429), a listing stopped early or returned invalid data, scan_window_days is unset, zero repositories are in scope, or an active project's latest scan timestamp is missing or older than scan_window_days.",
    }],
};

pub const SLA_CATALOG: CatalogRule = CatalogRule {
    rule: SLA_RULE,
    resource_scope: "Open, active-project Snyk issues across every in-scope code repository, with ignored issues recorded separately in the triage trail.",
    how_to_fix: "Remediate every overdue critical or high Snyk finding (or manage formal risk acceptance or false-positive review in Open Compliance's vulnerabilities register), and ensure every in-scope repository has a recent active Snyk scan. When evidence is insufficient, grant the Snyk Enterprise Service Account Group Viewer or a custom read-only organization role with View Organization (org.read), View Projects (org.project.read), and View Project history (org.project.snapshot.read), set the Scan freshness window and critical/high deadlines on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: SLA_RULE_VERSION,
        checks: "Checks that every in-scope repository has a recent active Snyk scan and no open, unignored critical or high Snyk finding stays open longer than the operator's remediation deadline. Reads organizations (GET /orgs), targets (GET /orgs/{org_id}/targets?exclude_empty=false), projects (GET /orgs/{org_id}/projects), and open project issues (GET /orgs/{org_id}/issues?status=open&scan_item.type=project) via Snyk REST API 2024-10-15 while recording ignored open issues in the triage trail.",
        passes_when: "All organization, target, project, and issue listings completed cleanly, every in-scope repository has a recent active scan within scan_window_days, and zero open, unignored critical or high findings exceed critical_days or high_days.",
        fails_when: "At least one open, unignored critical or high finding on an active project of an in-scope repository has been open longer than critical_days or high_days, even when another organization's listing has partial coverage.",
        insufficient_when: "The API token file is unreadable, Snyk refused the token (HTTP 401), a read permission is missing (HTTP 403, including org.project.snapshot.read on /issues), requests were rate-limited (HTTP 429), pagination stopped early or an issue references an unknown project, any in-scope repository is never scanned or has a stale scan, scan_window_days is unset, or an open unignored critical or high finding exists while its deadline parameter is unset.",
    }],
};

pub const CATALOG: [CatalogRule; 2] = [MONITORED_CATALOG, SLA_CATALOG];

/// Validates one entry of `in_scope_repositories`: no control characters, at most 256 characters,
/// and normalizable to a canonical cross-SCM repository key.
pub fn valid_in_scope_repository(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= MAX_REPOSITORY_ENTRY_LEN
        && !trimmed.chars().any(char::is_control)
        && repository_scope::normalize_repo_key(trimmed).is_some()
}

pub const SCAN_WINDOW_DAYS: Parameter = Parameter {
    key: "scan_window_days",
    label: "Scan freshness window",
    description: "The most whole days since a repository's latest Snyk scan before scan coverage is treated as stale.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const CRITICAL_DAYS: Parameter = Parameter {
    key: "critical_days",
    label: "Days to fix a critical finding",
    description: "How many whole days an open, unignored critical Snyk finding may stay open from created_at to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const HIGH_DAYS: Parameter = Parameter {
    key: "high_days",
    label: "Days to fix a high finding",
    description: "How many whole days an open, unignored high Snyk finding may stay open from created_at to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const IN_SCOPE_REPOSITORIES: Parameter = Parameter {
    key: "in_scope_repositories",
    label: "In-scope repositories",
    description: "Optional repository URLs or owner/repo names required to be monitored by Snyk. When unset or confirmed empty, uses repositories selected in connected code-host connectors, or all discovered Snyk targets if none are selected.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_in_scope_repository,
    name_hint: "repository URL or owner/repo (for example northwind/payments-api)",
    ignore_case: true,
};

pub const MONITORED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: MONITORED_RULE.id,
    parameters: &[SCAN_WINDOW_DAYS, IN_SCOPE_REPOSITORIES],
};

pub const SLA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SLA_RULE.id,
    parameters: &[
        CRITICAL_DAYS,
        HIGH_DAYS,
        SCAN_WINDOW_DAYS,
        IN_SCOPE_REPOSITORIES,
    ],
};

pub const PARAMETERS: [RuleParameters; 2] = [MONITORED_PARAMETERS, SLA_PARAMETERS];

const POSITIVE_DAYS_INPUT: ParameterInput = ParameterInput {
    control: Control::Days,
    bounds: Some(Bounds {
        min: 1,
        max: Some(MAX_DAYS as u32),
    }),
    options: &[],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: MONITORED_RULE.id,
        key: SCAN_WINDOW_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: SLA_RULE.id,
        key: CRITICAL_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: SLA_RULE.id,
        key: HIGH_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: SLA_RULE.id,
        key: SCAN_WINDOW_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
];

pub const MONITORED_JUDGE: Judge = Judge {
    rule_id: MONITORED_RULE.id,
    rule_version: MONITORED_RULE.version,
    judge: judge_monitored,
};

pub const SLA_JUDGE: Judge = Judge {
    rule_id: SLA_RULE.id,
    rule_version: SLA_RULE.version,
    judge: judge_sla,
};

pub const JUDGES: [Judge; 2] = [MONITORED_JUDGE, SLA_JUDGE];

/// Normalizes operator-supplied repository override names into deterministic, deduplicated,
/// sorted canonical repository keys.
pub fn normalize_repository_overrides(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter_map(|raw| repository_scope::normalize_repo_key(raw))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Resolved `test_settings::Settings` for both Snyk rules in one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSettings {
    pub monitored: Settings,
    pub sla: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            monitored: Settings::defaults(MONITORED_PARAMETERS.parameters),
            sla: Settings::defaults(SLA_PARAMETERS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            monitored: test_settings::resolve(connection, workspace, &MONITORED_PARAMETERS).await?,
            sla: test_settings::resolve(connection, workspace, &SLA_PARAMETERS).await?,
        })
    }

    /// Converts resolved settings into the normalized receipt [`SnykParameters`].
    /// Both `State::Unset` and `State::None` on `in_scope_repositories` map to an empty override
    /// list, deferring to automatic SCM/Snyk target discovery.
    pub fn parameters(&self) -> SnykParameters {
        SnykParameters {
            monitored: MonitoredParameters {
                scan_window_days: self.monitored.days(SCAN_WINDOW_DAYS.key),
                in_scope_repositories: normalize_repository_overrides(
                    &self
                        .monitored
                        .names(IN_SCOPE_REPOSITORIES.key)
                        .unwrap_or_default(),
                ),
            },
            sla: SlaParameters {
                critical_days: self.sla.days(CRITICAL_DAYS.key),
                high_days: self.sla.days(HIGH_DAYS.key),
                scan_window_days: self.sla.days(SCAN_WINDOW_DAYS.key),
                in_scope_repositories: normalize_repository_overrides(
                    &self
                        .sla
                        .names(IN_SCOPE_REPOSITORIES.key)
                        .unwrap_or_default(),
                ),
            },
        }
    }
}

/// Check outcome recorded on a Snyk assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnykOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub const fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

/// Where a Snyk rule's in-scope repository list came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnykScopeSource)]
pub enum ScopeSource {
    Parameter,
    ScmConnectors,
    SnykTargets,
}

/// Monitoring status established for one in-scope repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnykRepositoryStanding)]
pub enum RepositoryStanding {
    /// Matching Snyk target has at least one active project scanned within `scan_window_days`.
    MonitoredRecent,
    /// Complete listings prove the repository has no Snyk target, 0 projects, or only inactive
    /// projects.
    NeverScanned,
    /// Matching target has active project(s), but the newest scan timestamp is missing or older
    /// than `scan_window_days`.
    StaleScan,
    /// Monitoring could not be decided because `scan_window_days` is unset or listings failed.
    NotDecided,
}

impl RepositoryStanding {
    pub const fn outcome(self) -> Outcome {
        match self {
            Self::MonitoredRecent => Outcome::Passed,
            Self::NeverScanned => Outcome::Failed,
            Self::StaleScan | Self::NotDecided => Outcome::InsufficientEvidence,
        }
    }
}

/// Per-repository scan monitoring detail exposed in the assessment and connection page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnykRepositoryStatus)]
pub struct RepositoryStatus {
    pub canonical_key: String,
    pub display_name: String,
    #[schema(required = true)]
    pub web_url: Option<String>,
    #[schema(required = true)]
    pub scm_provider: Option<String>,
    pub target_ids: Vec<String>,
    pub org_ids: Vec<String>,
    pub active_projects: u32,
    pub inactive_projects: u32,
    #[schema(required = true)]
    pub last_scanned_at: Option<DateTime<Utc>>,
    pub open_critical: u32,
    pub open_high: u32,
    pub open_medium: u32,
    pub open_low: u32,
    pub ignored_count: u32,
    pub standing: RepositoryStanding,
    pub outcome: Outcome,
    pub reason: String,
}

/// Assessment of Rule 1 (`snyk.repositories-monitored@1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnykMonitoredAssessment)]
pub struct MonitoredAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub scope_source: ScopeSource,
    pub in_scope_repositories: u32,
    pub monitored_recent: u32,
    pub never_scanned: u32,
    pub stale_scan: u32,
    pub not_decided: u32,
    pub repositories: Vec<RepositoryStatus>,
}

/// One open, unignored critical or high Snyk finding on an active project of an in-scope
/// repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnykFindingSummary)]
pub struct SnykFindingSummary {
    pub id: String,
    pub org_id: String,
    pub key: String,
    pub title: String,
    pub severity: String,
    pub repository: String,
    pub project_name: String,
    pub created_at: DateTime<Utc>,
    pub age_days: u32,
    #[schema(required = true)]
    pub deadline_days: Option<u16>,
    pub overdue: bool,
    pub fix_available: bool,
    pub problem_ids: Vec<String>,
}

/// One ignored open Snyk issue on an active project of an in-scope repository, preserved for
/// auditor triage transparency without breaching SLA or auto-closing as fixed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnykIgnoredIssue)]
pub struct IgnoredIssueRecord {
    pub id: String,
    pub org_id: String,
    pub key: String,
    pub title: String,
    pub severity: String,
    #[schema(required = true)]
    pub ignore_id: Option<String>,
    pub repository: String,
    pub project_name: String,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Assessment of Rule 2 (`snyk.critical-high-within-sla@1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnykSlaAssessment)]
pub struct SlaAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub scope_source: ScopeSource,
    pub in_scope_repositories: u32,
    pub monitored_recent_repositories: u32,
    pub open_critical: u32,
    pub open_high: u32,
    pub open_medium: u32,
    pub open_low: u32,
    pub open_info: u32,
    pub overdue_critical: u32,
    pub overdue_high: u32,
    pub orphan_issue_count: u32,
    pub ignored_count: u32,
    pub ignored_critical: u32,
    pub ignored_high: u32,
    pub open_findings: Vec<SnykFindingSummary>,
    pub ignored_issues: Vec<IgnoredIssueRecord>,
}

/// Stored receipt of one Snyk collection run. Holds all observed domain inputs (never tokens or
/// secret file paths) and both rule assessments, and replays deterministically offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub monitored_rule_version: String,
    pub sla_rule_version: String,
    pub inputs: Inputs,
    pub monitored: MonitoredAssessment,
    pub sla: SlaAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let monitored = assess_monitored(&inputs);
        let sla = assess_sla(&inputs);
        Self {
            monitored_rule_version: MONITORED_RULE_VERSION.to_owned(),
            sla_rule_version: SLA_RULE_VERSION.to_owned(),
            inputs,
            monitored,
            sla,
        }
    }

    /// Replays both rules strictly offline from `self.inputs`. Returns `None` if either stored
    /// rule version is unrecognized.
    pub fn replay(&self) -> Option<(Outcome, Outcome)> {
        if self.monitored_rule_version != MONITORED_RULE_VERSION
            || self.sla_rule_version != SLA_RULE_VERSION
        {
            return None;
        }
        Some((
            assess_monitored(&self.inputs).outcome,
            assess_sla(&self.inputs).outcome,
        ))
    }

    /// Combined run-level outcome across both Snyk rules.
    pub fn overall_outcome(&self) -> Outcome {
        if self.monitored.outcome == Outcome::Failed || self.sla.outcome == Outcome::Failed {
            Outcome::Failed
        } else if self.monitored.outcome == Outcome::InsufficientEvidence
            || self.sla.outcome == Outcome::InsufficientEvidence
        {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }
    }
}

fn non_negative_age(observed_at: DateTime<Utc>, earlier: DateTime<Utc>) -> Duration {
    let delta = observed_at.signed_duration_since(earlier);
    if delta < Duration::zero() {
        Duration::zero()
    } else {
        delta
    }
}

fn target_canonical_key(target: &SnykTarget) -> String {
    target
        .url
        .as_deref()
        .and_then(repository_scope::normalize_repo_key)
        .or_else(|| repository_scope::normalize_repo_key(&target.display_name))
        .unwrap_or_else(|| format!("target:{}", target.id.to_ascii_lowercase()))
}

struct ScopeEntry {
    canonical_key: String,
    display_name: String,
    web_url: Option<String>,
    scm_provider: Option<String>,
}

fn resolve_scope(
    override_repos: &[String],
    expected_repositories: &[ExpectedRepository],
    targets: &[SnykTarget],
) -> (ScopeSource, Vec<ScopeEntry>) {
    let normalized_overrides = normalize_repository_overrides(override_repos);
    if !normalized_overrides.is_empty() {
        let mut expected_by_key: BTreeMap<String, &ExpectedRepository> = BTreeMap::new();
        for expected in expected_repositories {
            if let Some(key) = repository_scope::normalize_repo_key(&expected.canonical_slug)
                .or_else(|| {
                    expected
                        .web_url
                        .as_deref()
                        .and_then(repository_scope::normalize_repo_key)
                })
                .or_else(|| repository_scope::normalize_repo_key(&expected.display_name))
            {
                expected_by_key.entry(key).or_insert(expected);
            }
        }
        let entries = normalized_overrides
            .into_iter()
            .map(|key| {
                let matched = expected_by_key.get(&key).copied();
                ScopeEntry {
                    display_name: matched
                        .map(|repo| repo.display_name.clone())
                        .unwrap_or_else(|| key.clone()),
                    web_url: matched.and_then(|repo| repo.web_url.clone()),
                    scm_provider: matched.map(|repo| repo.provider.clone()),
                    canonical_key: key,
                }
            })
            .collect();
        return (ScopeSource::Parameter, entries);
    }

    if !expected_repositories.is_empty() {
        let mut by_key: BTreeMap<String, ScopeEntry> = BTreeMap::new();
        for expected in expected_repositories {
            let key = repository_scope::normalize_repo_key(&expected.canonical_slug)
                .or_else(|| {
                    expected
                        .web_url
                        .as_deref()
                        .and_then(repository_scope::normalize_repo_key)
                })
                .or_else(|| repository_scope::normalize_repo_key(&expected.display_name));
            if let Some(canonical_key) = key {
                by_key
                    .entry(canonical_key.clone())
                    .or_insert_with(|| ScopeEntry {
                        canonical_key,
                        display_name: expected.display_name.clone(),
                        web_url: expected.web_url.clone(),
                        scm_provider: Some(expected.provider.clone()),
                    });
            }
        }
        if !by_key.is_empty() {
            return (ScopeSource::ScmConnectors, by_key.into_values().collect());
        }
    }

    let mut by_key: BTreeMap<String, ScopeEntry> = BTreeMap::new();
    for target in targets {
        let canonical_key = target_canonical_key(target);
        by_key
            .entry(canonical_key.clone())
            .or_insert_with(|| ScopeEntry {
                canonical_key,
                display_name: target.display_name.clone(),
                web_url: target.url.clone(),
                scm_provider: target.integration_type.clone(),
            });
    }
    (ScopeSource::SnykTargets, by_key.into_values().collect())
}

#[derive(Default)]
struct RepoIssueCounts {
    open_critical: u32,
    open_high: u32,
    open_medium: u32,
    open_low: u32,
    ignored_count: u32,
}

fn issue_counts_by_repo(
    inputs: &Inputs,
    targets_by_id: &BTreeMap<&str, &SnykTarget>,
    projects_by_id: &BTreeMap<&str, &SnykProject>,
) -> BTreeMap<String, RepoIssueCounts> {
    let mut counts: BTreeMap<String, RepoIssueCounts> = BTreeMap::new();
    for issue in &inputs.issues {
        if issue.status != "open"
            || issue.scan_item_type != "project"
            || issue.project_status.as_deref() == Some("inactive")
        {
            continue;
        }
        let Some(project) = projects_by_id.get(issue.scan_item_id.as_str()) else {
            continue;
        };
        if project.status != "active" {
            continue;
        }
        let Some(target) = project
            .target_id
            .as_deref()
            .and_then(|id| targets_by_id.get(id).copied())
        else {
            continue;
        };
        let key = target_canonical_key(target);
        let entry = counts.entry(key).or_default();
        if issue.ignored {
            entry.ignored_count = entry.ignored_count.saturating_add(1);
        } else {
            match issue.effective_severity_level.as_str() {
                "critical" => entry.open_critical = entry.open_critical.saturating_add(1),
                "high" => entry.open_high = entry.open_high.saturating_add(1),
                "medium" => entry.open_medium = entry.open_medium.saturating_add(1),
                "low" => entry.open_low = entry.open_low.saturating_add(1),
                _ => {}
            }
        }
    }
    counts
}

fn monitored_coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any =
        !inputs.orgs.is_empty() || !inputs.targets.is_empty() || !inputs.projects.is_empty();
    for error in inputs.monitored_errors() {
        coverage = coverage.and(observed_any, error.coverage_reason());
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|perm| perm == PERM_VIEW_ORG || perm == PERM_VIEW_PROJECTS)
    {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    coverage
}

fn sla_coverage(inputs: &Inputs, orphan_issue_count: u32) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any = !inputs.orgs.is_empty()
        || !inputs.targets.is_empty()
        || !inputs.projects.is_empty()
        || !inputs.issues.is_empty();
    for error in inputs.all_errors() {
        coverage = coverage.and(observed_any, error.coverage_reason());
    }
    if !inputs.missing_permissions.is_empty() {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    if orphan_issue_count > 0 {
        coverage = coverage.and(true, CoverageReason::PaginationGap);
    }
    coverage
}

pub(crate) fn source_error_reason(error: SourceError, missing_permissions: &[String]) -> String {
    match error {
        SourceError::PermissionDenied if !missing_permissions.is_empty() => format!(
            "Snyk denied access (HTTP 403) because the Service Account token lacks required read-only permissions: {}.",
            missing_permissions.join(", ")
        ),
        other => other.to_string(),
    }
}

fn assess_monitored_with(
    inputs: &Inputs,
    scan_window_days: Option<u16>,
    override_repos: &[String],
) -> (MonitoredAssessment, MonitoredJudgedSummary) {
    let mut coverage = monitored_coverage(inputs);
    let (scope_source, scope_entries) = resolve_scope(
        override_repos,
        &inputs.expected_repositories,
        &inputs.targets,
    );

    let targets_by_id: BTreeMap<&str, &SnykTarget> = inputs
        .targets
        .iter()
        .map(|target| (target.id.as_str(), target))
        .collect();
    let projects_by_id: BTreeMap<&str, &SnykProject> = inputs
        .projects
        .iter()
        .map(|project| (project.id.as_str(), project))
        .collect();

    let mut targets_by_key: BTreeMap<String, Vec<&SnykTarget>> = BTreeMap::new();
    for target in &inputs.targets {
        targets_by_key
            .entry(target_canonical_key(target))
            .or_default()
            .push(target);
    }

    let mut projects_by_target: BTreeMap<&str, Vec<&SnykProject>> = BTreeMap::new();
    for project in &inputs.projects {
        if let Some(target_id) = project.target_id.as_deref() {
            projects_by_target
                .entry(target_id)
                .or_default()
                .push(project);
        }
    }

    let repo_issues = issue_counts_by_repo(inputs, &targets_by_id, &projects_by_id);
    let targets_complete = inputs.targets_complete();
    let window_duration = scan_window_days.and_then(|days| Duration::try_days(i64::from(days)));

    let mut repositories = Vec::with_capacity(scope_entries.len());
    let mut summary = MonitoredJudgedSummary::default();
    let mut monitored_recent: u32 = 0;
    let mut never_scanned: u32 = 0;
    let mut stale_scan: u32 = 0;
    let mut not_decided: u32 = 0;

    for entry in scope_entries {
        let matching_targets = targets_by_key
            .get(&entry.canonical_key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let target_ids: Vec<String> = matching_targets
            .iter()
            .map(|target| target.id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let org_ids: Vec<String> = matching_targets
            .iter()
            .map(|target| target.org_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let web_url = entry.web_url.or_else(|| {
            matching_targets
                .iter()
                .find_map(|target| target.url.clone())
        });

        let mut active_projects: u32 = 0;
        let mut inactive_projects: u32 = 0;
        let mut newest_active_scan: Option<DateTime<Utc>> = None;
        for target in matching_targets {
            if let Some(projects) = projects_by_target.get(target.id.as_str()) {
                for project in projects {
                    if project.status == "active" {
                        active_projects = active_projects.saturating_add(1);
                        if let Some(ts) = project.last_scanned_at {
                            newest_active_scan =
                                Some(newest_active_scan.map_or(ts, |prev| prev.max(ts)));
                        }
                    } else {
                        inactive_projects = inactive_projects.saturating_add(1);
                    }
                }
            }
        }

        let all_target_orgs_projects_complete = !matching_targets.is_empty()
            && matching_targets
                .iter()
                .all(|target| inputs.projects_complete_for_org(&target.org_id));

        let (standing, reason) = if matching_targets.is_empty() {
            if targets_complete {
                summary.never_scanned = summary.never_scanned.saturating_add(1);
                never_scanned = never_scanned.saturating_add(1);
                (
                    RepositoryStanding::NeverScanned,
                    "No matching Snyk target was found for this in-scope repository.".to_owned(),
                )
            } else {
                summary.undecided = summary.undecided.saturating_add(1);
                not_decided = not_decided.saturating_add(1);
                let detail = if inputs.orgs.is_empty() && inputs.orgs_error.is_none() {
                    "Undecided: Snyk returned zero accessible organizations.".to_owned()
                } else {
                    "Undecided: organization or target listings were incomplete.".to_owned()
                };
                (RepositoryStanding::NotDecided, detail)
            }
        } else if active_projects == 0 {
            if targets_complete && all_target_orgs_projects_complete {
                summary.never_scanned = summary.never_scanned.saturating_add(1);
                never_scanned = never_scanned.saturating_add(1);
                let detail = if inactive_projects > 0 {
                    format!(
                        "Repository target exists in Snyk, but all {inactive_projects} project(s) are inactive."
                    )
                } else {
                    "Repository target exists in Snyk with zero projects (never scanned)."
                        .to_owned()
                };
                (RepositoryStanding::NeverScanned, detail)
            } else {
                summary.undecided = summary.undecided.saturating_add(1);
                not_decided = not_decided.saturating_add(1);
                let detail = if !all_target_orgs_projects_complete {
                    "Undecided: project listing for this target's organization did not complete."
                        .to_owned()
                } else {
                    "Undecided: organization or target listings were incomplete across accessible organizations."
                        .to_owned()
                };
                (RepositoryStanding::NotDecided, detail)
            }
        } else {
            // At least one active project exists.
            match newest_active_scan {
                None => {
                    summary.active_missing_scan = summary.active_missing_scan.saturating_add(1);
                    if scan_window_days.is_none() {
                        not_decided = not_decided.saturating_add(1);
                        (
                            RepositoryStanding::NotDecided,
                            "Undecided: scan_window_days is not set and active project(s) report no scan timestamp."
                                .to_owned(),
                        )
                    } else {
                        stale_scan = stale_scan.saturating_add(1);
                        (
                            RepositoryStanding::StaleScan,
                            "Active project(s) exist in Snyk, but no scan timestamp was reported."
                                .to_owned(),
                        )
                    }
                }
                Some(last_scan) => {
                    summary.active_with_scan = summary.active_with_scan.saturating_add(1);
                    summary.oldest_repo_newest_scan_at = Some(
                        summary
                            .oldest_repo_newest_scan_at
                            .map_or(last_scan, |oldest| oldest.min(last_scan)),
                    );
                    match window_duration {
                        None => {
                            not_decided = not_decided.saturating_add(1);
                            (
                                RepositoryStanding::NotDecided,
                                "Undecided: operator parameter scan_window_days is not set."
                                    .to_owned(),
                            )
                        }
                        Some(window) => {
                            let age = non_negative_age(inputs.observed_at, last_scan);
                            if age <= window {
                                monitored_recent = monitored_recent.saturating_add(1);
                                (
                                    RepositoryStanding::MonitoredRecent,
                                    format!(
                                        "{active_projects} active Snyk project(s); latest scan was {} day(s) ago (within {} day window).",
                                        age.num_days(),
                                        scan_window_days.unwrap_or(0)
                                    ),
                                )
                            } else {
                                stale_scan = stale_scan.saturating_add(1);
                                (
                                    RepositoryStanding::StaleScan,
                                    format!(
                                        "Latest active Snyk scan was {} day(s) ago, exceeding the {} day scan freshness window.",
                                        age.num_days(),
                                        scan_window_days.unwrap_or(0)
                                    ),
                                )
                            }
                        }
                    }
                }
            }
        };

        let counts = repo_issues.get(&entry.canonical_key);
        repositories.push(RepositoryStatus {
            canonical_key: entry.canonical_key,
            display_name: entry.display_name,
            web_url,
            scm_provider: entry.scm_provider,
            target_ids,
            org_ids,
            active_projects,
            inactive_projects,
            last_scanned_at: newest_active_scan,
            open_critical: counts.map_or(0, |c| c.open_critical),
            open_high: counts.map_or(0, |c| c.open_high),
            open_medium: counts.map_or(0, |c| c.open_medium),
            open_low: counts.map_or(0, |c| c.open_low),
            ignored_count: counts.map_or(0, |c| c.ignored_count),
            standing,
            outcome: standing.outcome(),
            reason,
        });
    }

    let in_scope_repositories = u32::try_from(repositories.len()).unwrap_or(u32::MAX);
    summary.in_scope = in_scope_repositories;

    let primary_error = inputs.primary_monitored_error();
    let mut missing_parameters = Vec::new();
    let (outcome, reason) = if never_scanned > 0 {
        (
            Outcome::Failed,
            format!(
                "{never_scanned} of {in_scope_repositories} in-scope repository(ies) are not actively scanned by Snyk (missing target, zero projects, or only inactive projects)."
            ),
        )
    } else if let Some(error) = primary_error {
        (
            Outcome::InsufficientEvidence,
            source_error_reason(error, &inputs.missing_permissions),
        )
    } else if in_scope_repositories == 0 {
        (
            Outcome::InsufficientEvidence,
            if inputs.orgs.is_empty() {
                "Snyk returned zero accessible organizations and no repositories are in scope."
                    .to_owned()
            } else {
                "No repositories were found in scope for Snyk scan coverage.".to_owned()
            },
        )
    } else if inputs.orgs.is_empty() {
        (
            Outcome::InsufficientEvidence,
            "Snyk returned zero accessible organizations, so in-scope repository scan coverage cannot be decided."
                .to_owned(),
        )
    } else if scan_window_days.is_none() {
        missing_parameters.push(SCAN_WINDOW_DAYS.key.to_owned());
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            test_settings::missing_setting_detail(&SCAN_WINDOW_DAYS),
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Snyk organization, target, or project coverage is incomplete.".to_owned(),
        )
    } else if stale_scan > 0 || not_decided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{stale_scan} of {in_scope_repositories} in-scope repository(ies) have a stale or missing Snyk scan timestamp ({not_decided} undecided)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {monitored_recent} in-scope repository(ies) have active Snyk projects scanned within {} day(s).",
                scan_window_days.unwrap_or(0)
            ),
        )
    };

    let assessment = MonitoredAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        scope_source,
        in_scope_repositories,
        monitored_recent,
        never_scanned,
        stale_scan,
        not_decided,
        repositories,
    };
    (assessment, summary)
}

/// Pure assessment of Rule 1 (`snyk.repositories-monitored@1`).
pub fn assess_monitored(inputs: &Inputs) -> MonitoredAssessment {
    assess_monitored_with(
        inputs,
        inputs.parameters.monitored.scan_window_days,
        &inputs.parameters.monitored.in_scope_repositories,
    )
    .0
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn assess_sla_with_judged(inputs: &Inputs) -> (SlaAssessment, SlaJudged) {
    let (monitored_for_sla, monitored_summary) = assess_monitored_with(
        inputs,
        inputs.parameters.sla.scan_window_days,
        &inputs.parameters.sla.in_scope_repositories,
    );

    let in_scope_keys: BTreeSet<&str> = monitored_for_sla
        .repositories
        .iter()
        .map(|repo| repo.canonical_key.as_str())
        .collect();
    let repo_display_by_key: BTreeMap<&str, &str> = monitored_for_sla
        .repositories
        .iter()
        .map(|repo| (repo.canonical_key.as_str(), repo.display_name.as_str()))
        .collect();

    let targets_by_id: BTreeMap<&str, &SnykTarget> = inputs
        .targets
        .iter()
        .map(|target| (target.id.as_str(), target))
        .collect();
    let projects_by_id: BTreeMap<&str, &SnykProject> = inputs
        .projects
        .iter()
        .map(|project| (project.id.as_str(), project))
        .collect();

    let critical_limit = inputs
        .parameters
        .sla
        .critical_days
        .and_then(|days| Duration::try_days(i64::from(days)));
    let high_limit = inputs
        .parameters
        .sla
        .high_days
        .and_then(|days| Duration::try_days(i64::from(days)));

    let mut open_critical: u32 = 0;
    let mut open_high: u32 = 0;
    let mut open_medium: u32 = 0;
    let mut open_low: u32 = 0;
    let mut open_info: u32 = 0;
    let mut overdue_critical: u32 = 0;
    let mut overdue_high: u32 = 0;
    let mut orphan_issue_count: u32 = 0;
    let mut ignored_count: u32 = 0;
    let mut ignored_critical: u32 = 0;
    let mut ignored_high: u32 = 0;
    let mut oldest_open_critical_at: Option<DateTime<Utc>> = None;
    let mut oldest_open_high_at: Option<DateTime<Utc>> = None;
    let mut open_findings: Vec<SnykFindingSummary> = Vec::new();
    let mut ignored_issues: Vec<IgnoredIssueRecord> = Vec::new();

    for issue in &inputs.issues {
        if issue.status != "open" || issue.scan_item_type != "project" {
            continue;
        }
        if issue.project_status.as_deref() == Some("inactive") {
            continue;
        }
        let Some(project) = projects_by_id.get(issue.scan_item_id.as_str()).copied() else {
            orphan_issue_count = orphan_issue_count.saturating_add(1);
            continue;
        };
        if project.status != "active" {
            continue;
        }
        let Some(target) = project
            .target_id
            .as_deref()
            .and_then(|target_id| targets_by_id.get(target_id).copied())
        else {
            orphan_issue_count = orphan_issue_count.saturating_add(1);
            continue;
        };
        let repo_key = target_canonical_key(target);
        if !in_scope_keys.contains(repo_key.as_str()) {
            continue;
        }
        let repository = repo_display_by_key
            .get(repo_key.as_str())
            .copied()
            .unwrap_or(target.display_name.as_str())
            .to_owned();

        if issue.ignored {
            ignored_count = ignored_count.saturating_add(1);
            if issue.effective_severity_level == "critical" {
                ignored_critical = ignored_critical.saturating_add(1);
            } else if issue.effective_severity_level == "high" {
                ignored_high = ignored_high.saturating_add(1);
            }
            ignored_issues.push(IgnoredIssueRecord {
                id: issue.id.clone(),
                org_id: issue.org_id.clone(),
                key: issue.key.clone(),
                title: issue.title.clone(),
                severity: issue.effective_severity_level.clone(),
                ignore_id: issue.ignore_id.clone(),
                repository,
                project_name: project.name.clone(),
                created_at: issue.created_at,
                updated_at: issue.updated_at,
            });
            continue;
        }

        let age = non_negative_age(inputs.observed_at, issue.created_at);
        let age_days = u32::try_from(age.num_days()).unwrap_or(u32::MAX);

        match issue.effective_severity_level.as_str() {
            "critical" => {
                open_critical = open_critical.saturating_add(1);
                oldest_open_critical_at = Some(
                    oldest_open_critical_at
                        .map_or(issue.created_at, |oldest| oldest.min(issue.created_at)),
                );
                let overdue = critical_limit.is_some_and(|limit| age > limit);
                if overdue {
                    overdue_critical = overdue_critical.saturating_add(1);
                }
                open_findings.push(SnykFindingSummary {
                    id: issue.id.clone(),
                    org_id: issue.org_id.clone(),
                    key: issue.key.clone(),
                    title: issue.title.clone(),
                    severity: "critical".to_owned(),
                    repository,
                    project_name: project.name.clone(),
                    created_at: issue.created_at,
                    age_days,
                    deadline_days: inputs.parameters.sla.critical_days,
                    overdue,
                    fix_available: issue.fix_available,
                    problem_ids: issue
                        .problems
                        .iter()
                        .map(|problem| problem.id.clone())
                        .collect(),
                });
            }
            "high" => {
                open_high = open_high.saturating_add(1);
                oldest_open_high_at = Some(
                    oldest_open_high_at
                        .map_or(issue.created_at, |oldest| oldest.min(issue.created_at)),
                );
                let overdue = high_limit.is_some_and(|limit| age > limit);
                if overdue {
                    overdue_high = overdue_high.saturating_add(1);
                }
                open_findings.push(SnykFindingSummary {
                    id: issue.id.clone(),
                    org_id: issue.org_id.clone(),
                    key: issue.key.clone(),
                    title: issue.title.clone(),
                    severity: "high".to_owned(),
                    repository,
                    project_name: project.name.clone(),
                    created_at: issue.created_at,
                    age_days,
                    deadline_days: inputs.parameters.sla.high_days,
                    overdue,
                    fix_available: issue.fix_available,
                    problem_ids: issue
                        .problems
                        .iter()
                        .map(|problem| problem.id.clone())
                        .collect(),
                });
            }
            "medium" => open_medium = open_medium.saturating_add(1),
            "low" => open_low = open_low.saturating_add(1),
            _ => open_info = open_info.saturating_add(1),
        }
    }

    // Deterministic ordering: overdue first, then critical before high, then oldest first.
    open_findings.sort_by(|a, b| {
        (!a.overdue)
            .cmp(&(!b.overdue))
            .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });
    ignored_issues.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut coverage = sla_coverage(inputs, orphan_issue_count);
    let mut missing_parameters = Vec::new();
    let primary_error = inputs.primary_error();

    let (outcome, reason) = if overdue_critical > 0 || overdue_high > 0 {
        // Known overdue findings ALWAYS fail, even when another organization had partial coverage.
        (
            Outcome::Failed,
            format!(
                "{overdue_critical} critical and {overdue_high} high open unignored Snyk finding(s) exceed the operator's remediation deadline."
            ),
        )
    } else if let Some(error) = primary_error {
        (
            Outcome::InsufficientEvidence,
            source_error_reason(error, &inputs.missing_permissions),
        )
    } else if orphan_issue_count > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{orphan_issue_count} open Snyk project issue(s) referenced a project or target absent from the listings."
            ),
        )
    } else if monitored_for_sla.outcome != Outcome::Passed {
        if monitored_for_sla
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
        {
            missing_parameters.push(SCAN_WINDOW_DAYS.key.to_owned());
            if open_critical > 0 && inputs.parameters.sla.critical_days.is_none() {
                missing_parameters.push(CRITICAL_DAYS.key.to_owned());
            }
            if open_high > 0 && inputs.parameters.sla.high_days.is_none() {
                missing_parameters.push(HIGH_DAYS.key.to_owned());
            }
            let observed = coverage.state() != CoverageState::Unknown;
            coverage = coverage.and(observed, CoverageReason::SettingNotSet);
            (
                Outcome::InsufficientEvidence,
                format!(
                    "Required operator setting(s) not set: {}.",
                    missing_parameters.join(", ")
                ),
            )
        } else if monitored_for_sla.never_scanned > 0 {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "{} of {} in-scope repository(ies) are not actively scanned by Snyk; an empty or partial issue list cannot pass until every in-scope repository is actively scanned.",
                    monitored_for_sla.never_scanned, monitored_for_sla.in_scope_repositories
                ),
            )
        } else if monitored_for_sla.in_scope_repositories == 0 {
            (
                Outcome::InsufficientEvidence,
                "No in-scope repositories were found to evaluate Snyk findings.".to_owned(),
            )
        } else if inputs.orgs.is_empty() {
            (
                Outcome::InsufficientEvidence,
                "Snyk returned zero accessible organizations, so remediation deadlines cannot be decided."
                    .to_owned(),
            )
        } else {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "At least one in-scope repository has a stale or missing Snyk scan timestamp ({}).",
                    monitored_for_sla.reason
                ),
            )
        }
    } else if (open_critical > 0 && inputs.parameters.sla.critical_days.is_none())
        || (open_high > 0 && inputs.parameters.sla.high_days.is_none())
    {
        if open_critical > 0 && inputs.parameters.sla.critical_days.is_none() {
            missing_parameters.push(CRITICAL_DAYS.key.to_owned());
        }
        if open_high > 0 && inputs.parameters.sla.high_days.is_none() {
            missing_parameters.push(HIGH_DAYS.key.to_owned());
        }
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Open critical/high findings exist, but required remediation deadline setting(s) are not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else {
        let triage_note = if ignored_count > 0 {
            format!(" {ignored_count} ignored open issue(s) recorded in the triage trail.")
        } else {
            String::new()
        };
        (
            Outcome::Passed,
            format!(
                "All {} in-scope repository(ies) have recent active Snyk scans and zero open, unignored critical or high findings exceed the remediation deadline.{triage_note}",
                monitored_for_sla.in_scope_repositories
            ),
        )
    };

    let judged = SlaJudged {
        in_scope_repositories: normalize_repository_overrides(
            &inputs.parameters.sla.in_scope_repositories,
        ),
        monitored: monitored_summary,
        orphan_issue_count,
        open_critical,
        oldest_open_critical_at,
        open_high,
        oldest_open_high_at,
    };

    let assessment = SlaAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        scope_source: monitored_for_sla.scope_source,
        in_scope_repositories: monitored_for_sla.in_scope_repositories,
        monitored_recent_repositories: monitored_for_sla.monitored_recent,
        open_critical,
        open_high,
        open_medium,
        open_low,
        open_info,
        overdue_critical,
        overdue_high,
        orphan_issue_count,
        ignored_count,
        ignored_critical,
        ignored_high,
        open_findings,
        ignored_issues,
    };
    (assessment, judged)
}

/// Pure assessment of Rule 2 (`snyk.critical-high-within-sla@1`).
pub fn assess_sla(inputs: &Inputs) -> SlaAssessment {
    assess_sla_with_judged(inputs).0
}

/// Permission state for `View Organization (org.read)` inferred from one run's observed inputs.
pub fn org_permission_granted(inputs: &Inputs, failure: Option<Failure>) -> Option<bool> {
    if failure.is_some() {
        return None;
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|p| p == PERM_VIEW_ORG)
        || inputs.orgs_error == Some(SourceError::PermissionDenied)
    {
        return Some(false);
    }
    if inputs.orgs_error.is_none() || !inputs.orgs.is_empty() {
        Some(true)
    } else {
        None
    }
}

/// Permission state for `View Projects (org.project.read)` inferred from one run's observed inputs.
pub fn projects_permission_granted(inputs: &Inputs, failure: Option<Failure>) -> Option<bool> {
    if failure.is_some() {
        return None;
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|p| p == PERM_VIEW_PROJECTS)
        || inputs.org_errors.iter().any(|entry| {
            entry.targets_error == Some(SourceError::PermissionDenied)
                || entry.projects_error == Some(SourceError::PermissionDenied)
        })
    {
        return Some(false);
    }
    if inputs.orgs.is_empty() {
        return None;
    }
    if (inputs.targets_complete() && inputs.projects_complete())
        || !inputs.targets.is_empty()
        || !inputs.projects.is_empty()
    {
        Some(true)
    } else {
        None
    }
}

/// Permission state for `View Project history (org.project.snapshot.read)` inferred from one run's
/// observed inputs.
pub fn issues_permission_granted(inputs: &Inputs, failure: Option<Failure>) -> Option<bool> {
    if failure.is_some() {
        return None;
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|p| p == PERM_VIEW_PROJECT_HISTORY)
        || inputs
            .org_errors
            .iter()
            .any(|entry| entry.issues_error == Some(SourceError::PermissionDenied))
    {
        return Some(false);
    }
    if inputs.orgs.is_empty() {
        return None;
    }
    if inputs.issues_complete() || !inputs.issues.is_empty() {
        Some(true)
    } else {
        None
    }
}

fn has_orphan_active_project_issues(inputs: &Inputs) -> bool {
    let targets_by_id: BTreeSet<&str> = inputs
        .targets
        .iter()
        .map(|target| target.id.as_str())
        .collect();
    let projects_by_id: BTreeMap<&str, &SnykProject> = inputs
        .projects
        .iter()
        .map(|project| (project.id.as_str(), project))
        .collect();

    for issue in &inputs.issues {
        if issue.status != "open"
            || issue.scan_item_type != "project"
            || issue.project_status.as_deref() == Some("inactive")
        {
            continue;
        }
        let Some(project) = projects_by_id.get(issue.scan_item_id.as_str()).copied() else {
            return true;
        };
        if project.status != "active" {
            continue;
        }
        let has_target = project
            .target_id
            .as_deref()
            .is_some_and(|target_id| targets_by_id.contains(target_id));
        if !has_target {
            return true;
        }
    }
    false
}

/// Whether the run achieved full, internally consistent visibility across all accessible Snyk
/// organizations, targets, projects, and open issues, allowing complete-scan vulnerability
/// auto-closure when the workspace policy enables it.
pub fn scan_complete_for_feed(inputs: &Inputs, failure: Option<Failure>) -> bool {
    failure.is_none()
        && inputs.all_listings_complete()
        && inputs.missing_permissions.is_empty()
        && !inputs.orgs.is_empty()
        && !has_orphan_active_project_issues(inputs)
}

fn best_cvss(issue: &SnykIssue) -> (Option<&'static str>, Option<i16>, Option<String>) {
    let selected = issue
        .severities
        .iter()
        .filter(|sev| sev.score_tenths.is_some() || sev.vector.is_some())
        .min_by_key(|sev| {
            let source_rank = if sev
                .source
                .as_deref()
                .is_some_and(|src| src.eq_ignore_ascii_case("snyk"))
            {
                0u8
            } else {
                1u8
            };
            let score_rank = if sev.score_tenths.is_some() { 0u8 } else { 1u8 };
            (source_rank, score_rank)
        });
    let Some(sev) = selected else {
        return (None, None, None);
    };
    let scale = sev.version.as_deref().and_then(|version| {
        let trimmed = version.trim();
        if trimmed.starts_with('4') {
            Some("cvss_v4")
        } else if trimmed.starts_with('3') {
            Some("cvss_v3")
        } else {
            None
        }
    });
    (scale, sev.score_tenths, sev.vector.clone())
}

/// Converts all active-project open Snyk issues across all accessible organizations into
/// [`FeedFinding`] items for the IAN-121 vulnerabilities register.
///
/// Decoupled from `in_scope_repositories` so editing the test parameter never falsely closes
/// vulnerabilities from out-of-scope repositories as `fixed`. Skips `"info"` severity, resolved
/// items, non-project (`environment`) items, and inactive projects.
pub fn vulnerability_feed_findings(inputs: &Inputs) -> Vec<FeedFinding> {
    let targets_by_id: BTreeMap<&str, &SnykTarget> = inputs
        .targets
        .iter()
        .map(|target| (target.id.as_str(), target))
        .collect();
    let projects_by_id: BTreeMap<&str, &SnykProject> = inputs
        .projects
        .iter()
        .map(|project| (project.id.as_str(), project))
        .collect();

    let mut findings = Vec::new();
    for issue in &inputs.issues {
        if issue.status != "open"
            || issue.scan_item_type != "project"
            || issue.project_status.as_deref() == Some("inactive")
        {
            continue;
        }
        let project = projects_by_id.get(issue.scan_item_id.as_str()).copied();
        if let Some(proj) = project
            && proj.status != "active"
        {
            continue;
        }
        let Some(severity) = FeedSeverity::parse_snyk(&issue.effective_severity_level) else {
            continue;
        };

        let target_label = project
            .and_then(|proj| proj.target_id.as_deref())
            .and_then(|id| targets_by_id.get(id).copied())
            .map(|target| target.display_name.as_str());
        let context_header = match (target_label, project.map(|p| p.name.as_str())) {
            (Some(target), Some(project_name)) => {
                format!("Repository: {target}; Snyk project: {project_name}.")
            }
            (None, Some(project_name)) => format!("Snyk project: {project_name}."),
            (Some(target), None) => format!("Repository: {target}."),
            (None, None) => format!("Snyk issue key: {}.", issue.key),
        };
        let description = match issue.description.as_deref() {
            Some(desc) if !desc.trim().is_empty() => format!("{context_header}\n{}", desc.trim()),
            _ => context_header,
        };

        let (severity_scale, cvss_score_tenths, cvss_vector) = best_cvss(issue);
        let mut references = Vec::new();
        for problem in &issue.problems {
            if let Some(url) = &problem.url {
                references.push(url.clone());
            }
            references.push(problem.id.clone());
        }
        references.push(issue.key.clone());

        findings.push(FeedFinding {
            external_key: format!("snyk:{}:{}", issue.org_id, issue.id),
            title: issue.title.clone(),
            description,
            severity,
            severity_scale,
            cvss_score_tenths,
            cvss_vector,
            found_at: issue.created_at.date_naive(),
            references,
            ignored_upstream: issue.ignored,
        });
    }
    findings
}

// ---- Compact Judged Inputs & Offline Portable Replay ----

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MonitoredJudgedSummary {
    in_scope: u32,
    never_scanned: u32,
    active_with_scan: u32,
    oldest_repo_newest_scan_at: Option<DateTime<Utc>>,
    active_missing_scan: u32,
    undecided: u32,
}

impl MonitoredJudgedSummary {
    fn consistent(&self) -> bool {
        if (self.active_with_scan > 0) != self.oldest_repo_newest_scan_at.is_some() {
            return false;
        }
        let sum = self
            .never_scanned
            .checked_add(self.active_with_scan)
            .and_then(|n| n.checked_add(self.active_missing_scan))
            .and_then(|n| n.checked_add(self.undecided));
        sum == Some(self.in_scope)
    }

    fn outcome(
        &self,
        scan_window_days: Option<u16>,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if self.never_scanned > 0 {
            return Some(ContractOutcome::Failed);
        }
        if self.in_scope == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(days) = scan_window_days else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        if self.undecided > 0 || self.active_missing_scan > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if let Some(oldest_scan) = self.oldest_repo_newest_scan_at
            && non_negative_age(observed_at, oldest_scan) > window
        {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MonitoredJudged {
    in_scope_repositories: Vec<String>,
    #[serde(flatten)]
    summary: MonitoredJudgedSummary,
}

impl MonitoredJudged {
    fn consistent(&self, expected_overrides: &[String]) -> bool {
        self.in_scope_repositories == expected_overrides
            && self
                .in_scope_repositories
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && (self.in_scope_repositories.is_empty()
                || usize::try_from(self.summary.in_scope).ok()
                    == Some(self.in_scope_repositories.len()))
            && self.summary.consistent()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SlaJudged {
    in_scope_repositories: Vec<String>,
    monitored: MonitoredJudgedSummary,
    orphan_issue_count: u32,
    open_critical: u32,
    oldest_open_critical_at: Option<DateTime<Utc>>,
    open_high: u32,
    oldest_open_high_at: Option<DateTime<Utc>>,
}

impl SlaJudged {
    fn consistent(&self, expected_overrides: &[String]) -> bool {
        self.in_scope_repositories == expected_overrides
            && self
                .in_scope_repositories
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && (self.in_scope_repositories.is_empty()
                || usize::try_from(self.monitored.in_scope).ok()
                    == Some(self.in_scope_repositories.len()))
            && self.monitored.consistent()
            && (self.open_critical > 0) == self.oldest_open_critical_at.is_some()
            && (self.open_high > 0) == self.oldest_open_high_at.is_some()
    }

    fn outcome(
        &self,
        critical_days: Option<u16>,
        high_days: Option<u16>,
        scan_window_days: Option<u16>,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let critical_overdue = match (critical_days, self.oldest_open_critical_at) {
            (Some(days), Some(oldest)) => {
                non_negative_age(observed_at, oldest) > Duration::try_days(i64::from(days))?
            }
            _ => false,
        };
        let high_overdue = match (high_days, self.oldest_open_high_at) {
            (Some(days), Some(oldest)) => {
                non_negative_age(observed_at, oldest) > Duration::try_days(i64::from(days))?
            }
            _ => false,
        };
        if critical_overdue || high_overdue {
            return Some(ContractOutcome::Failed);
        }
        if self.orphan_issue_count > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.monitored.outcome(scan_window_days, observed_at)? != ContractOutcome::Passed {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if (self.open_critical > 0 && critical_days.is_none())
            || (self.open_high > 0 && high_days.is_none())
        {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

fn judge_monitored(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(MONITORED_PARAMETERS.parameters) {
        return None;
    }
    let expected_overrides = normalize_repository_overrides(
        &judged
            .settings
            .names(IN_SCOPE_REPOSITORIES.key)
            .unwrap_or_default(),
    );
    let parsed = serde_json::from_value::<MonitoredJudged>(judged.judged.clone())
        .ok()
        .filter(|value| value.consistent(&expected_overrides))?;
    parsed.summary.outcome(
        judged.settings.days(SCAN_WINDOW_DAYS.key),
        judged.finished_at,
    )
}

fn judge_sla(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(SLA_PARAMETERS.parameters) {
        return None;
    }
    let expected_overrides = normalize_repository_overrides(
        &judged
            .settings
            .names(IN_SCOPE_REPOSITORIES.key)
            .unwrap_or_default(),
    );
    let parsed = serde_json::from_value::<SlaJudged>(judged.judged.clone())
        .ok()
        .filter(|value| value.consistent(&expected_overrides))?;
    parsed.outcome(
        judged.settings.days(CRITICAL_DAYS.key),
        judged.settings.days(HIGH_DAYS.key),
        judged.settings.days(SCAN_WINDOW_DAYS.key),
        judged.finished_at,
    )
}

// ---- Connector Contract CheckResult Construction ----

fn target_for(inputs: &Inputs) -> Target {
    let id = match inputs.configured_org_id.as_deref() {
        Some(org_id) => format!("{}:{org_id}", inputs.region.as_str()),
        None => inputs.region.as_str().to_owned(),
    };
    let name = match inputs.configured_org_id.as_deref() {
        Some(org_id) => match inputs.orgs.iter().find(|org| org.id == org_id) {
            Some(org) => format!("Snyk {} ({})", org.name, inputs.region.as_str()),
            None => format!("Snyk {} ({org_id})", inputs.region.as_str()),
        },
        None => format!("Snyk {}", inputs.region.as_str()),
    };
    Target { id, name }
}

fn rebuilt_coverage(state: CoverageState, reasons: &[CoverageReason]) -> Coverage {
    let observed_any = state == CoverageState::Partial;
    reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
}

fn format_when(value: Option<DateTime<Utc>>) -> String {
    value.map_or_else(
        || "never".to_owned(),
        |ts| ts.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
}

fn error_observations(
    inputs: &Inputs,
    include_issues: bool,
    missing_parameters: &[String],
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let mut facts = Vec::new();
    for key in missing_parameters {
        facts.push(Observation {
            key: format!("missing-parameter-{key}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {key} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }
    for (idx, permission) in inputs.missing_permissions.iter().enumerate() {
        if !include_issues && permission == PERM_VIEW_PROJECT_HISTORY {
            continue;
        }
        facts.push(Observation {
            key: format!("missing-permission-{idx}"),
            label: "Permission not granted".to_owned(),
            detail: format!("Snyk denied access (HTTP 403) requiring {permission}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.orgs_error
        && error != SourceError::PermissionDenied
    {
        facts.push(Observation {
            key: "collection-error-orgs".to_owned(),
            label: "Collection incomplete".to_owned(),
            detail: source_error_reason(error, &inputs.missing_permissions),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Snyk server configuration".to_owned()
            } else {
                SOURCE.to_owned()
            },
            observed_at: finished_at,
        });
    }
    for (idx, org_error) in inputs.org_errors.iter().enumerate() {
        for (suffix, endpoint, maybe_err) in [
            (
                "targets",
                "GET /orgs/{org_id}/targets",
                org_error.targets_error,
            ),
            (
                "projects",
                "GET /orgs/{org_id}/projects",
                org_error.projects_error,
            ),
            (
                "issues",
                "GET /orgs/{org_id}/issues",
                if include_issues {
                    org_error.issues_error
                } else {
                    None
                },
            ),
        ] {
            if let Some(error) = maybe_err
                && error != SourceError::PermissionDenied
            {
                facts.push(Observation {
                    key: format!("collection-error-{idx}-{suffix}"),
                    label: "Collection incomplete".to_owned(),
                    detail: format!(
                        "Org {} ({endpoint}): {}",
                        org_error.org_id,
                        source_error_reason(error, &inputs.missing_permissions)
                    ),
                    source: format!("{SOURCE} ({endpoint})"),
                    observed_at: finished_at,
                });
            }
        }
    }
    facts
}

fn fit_check(workspace: &str, count: usize, keeping: impl Fn(usize) -> CheckResult) -> CheckResult {
    let whole = keeping(count);
    if count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, count);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// Builds the connector-contract [`CheckResult`] for `snyk.repositories-monitored@1`, trimming
/// per-repository observations by binary search when needed so portable exports stay within
/// [`portable::MAX_BYTES`] (64 KiB) while prioritizing failing and stale repositories.
pub fn monitored_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &MonitoredAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, summary) = assess_monitored_with(
        inputs,
        inputs.parameters.monitored.scan_window_days,
        &inputs.parameters.monitored.in_scope_repositories,
    );
    let judged = serde_json::to_value(MonitoredJudged {
        in_scope_repositories: normalize_repository_overrides(
            &inputs.parameters.monitored.in_scope_repositories,
        ),
        summary,
    })
    .unwrap_or_default();

    let mut base_facts = vec![Observation {
        key: "repositories-summary".to_owned(),
        label: "In-scope repositories".to_owned(),
        detail: format!(
            "{} of {} in-scope repository(ies) actively scanned within window; {} never scanned, {} stale, {} undecided. {}",
            assessment.monitored_recent,
            assessment.in_scope_repositories,
            assessment.never_scanned,
            assessment.stale_scan,
            assessment.not_decided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    base_facts.extend(error_observations(
        inputs,
        false,
        &assessment.missing_parameters,
        finished_at,
    ));

    let blocking_settings: Vec<&str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        assessment
            .missing_parameters
            .iter()
            .map(String::as_str)
            .collect()
    } else {
        Vec::new()
    };

    let mut ordered: Vec<&RepositoryStatus> = assessment.repositories.iter().collect();
    ordered.sort_by_key(|repo| match repo.standing {
        RepositoryStanding::NeverScanned => 0u8,
        RepositoryStanding::StaleScan => 1u8,
        RepositoryStanding::NotDecided => 2u8,
        RepositoryStanding::MonitoredRecent => 3u8,
    });

    let target = target_for(inputs);
    let keeping = |kept: usize| {
        let mut observations = base_facts.clone();
        for (idx, repo) in ordered[..kept].iter().enumerate() {
            observations.push(Observation {
                key: format!("repo-{idx}"),
                label: format!("Repository {}", repo.display_name),
                detail: format!(
                    "Active projects: {}; inactive projects: {}; latest scan: {}. {}",
                    repo.active_projects,
                    repo.inactive_projects,
                    format_when(repo.last_scanned_at),
                    repo.reason,
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        if kept < ordered.len() {
            observations.push(Observation {
                key: "repositories-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more in-scope repository(ies) are counted above and stored in the full run receipt.",
                    ordered.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: MONITORED_RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![
                        "orgs".to_owned(),
                        "targets".to_owned(),
                        "projects".to_owned(),
                    ],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "Snyk active scan monitoring across {} in-scope repository(ies) ({}).",
                assessment.in_scope_repositories,
                inputs.region.as_str()
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    fit_check(workspace, ordered.len(), keeping)
}

/// Builds the connector-contract [`CheckResult`] for `snyk.critical-high-within-sla@1`, trimming
/// per-finding and triage-trail observations by binary search when needed so portable exports stay
/// within [`portable::MAX_BYTES`] (64 KiB) while prioritizing overdue findings first.
pub fn sla_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &SlaAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, judged_struct) = assess_sla_with_judged(inputs);
    let judged = serde_json::to_value(judged_struct).unwrap_or_default();

    let mut base_facts = vec![Observation {
        key: "findings-summary".to_owned(),
        label: "Open Snyk findings in scope".to_owned(),
        detail: format!(
            "Open unignored: {} critical ({} overdue), {} high ({} overdue), {} medium, {} low; {} ignored open issue(s) in triage trail. {}",
            assessment.open_critical,
            assessment.overdue_critical,
            assessment.open_high,
            assessment.overdue_high,
            assessment.open_medium,
            assessment.open_low,
            assessment.ignored_count,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    if assessment.orphan_issue_count > 0 {
        base_facts.push(Observation {
            key: "collection-error-orphan-projects".to_owned(),
            label: "Unresolved project references".to_owned(),
            detail: format!(
                "{} open Snyk issue(s) referenced project or target IDs absent from the organization listings.",
                assessment.orphan_issue_count
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    base_facts.extend(error_observations(
        inputs,
        true,
        &assessment.missing_parameters,
        finished_at,
    ));

    let blocking_settings: Vec<&str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        assessment
            .missing_parameters
            .iter()
            .map(String::as_str)
            .collect()
    } else {
        Vec::new()
    };

    // Priority order for per-item observations: overdue critical/high -> within-SLA critical/high
    // -> ignored triage trail items.
    let mut item_observations =
        Vec::with_capacity(assessment.open_findings.len() + assessment.ignored_issues.len());
    for (idx, finding) in assessment.open_findings.iter().enumerate() {
        let deadline_note = match finding.deadline_days {
            Some(days) if finding.overdue => format!("overdue (>{days} day deadline)"),
            Some(days) => format!("within {days} day deadline"),
            None => "deadline not set".to_owned(),
        };
        item_observations.push(Observation {
            key: format!("finding-{idx}"),
            label: format!(
                "{} finding in {}",
                finding.severity.to_ascii_uppercase(),
                finding.repository
            ),
            detail: format!(
                "{} ({}) in project {}; opened {} ({} day(s) old, {}).",
                finding.title,
                finding.key,
                finding.project_name,
                format_when(Some(finding.created_at)),
                finding.age_days,
                deadline_note,
            ),
            source: format!("{SOURCE}, issue {}", finding.id),
            observed_at: finished_at,
        });
    }
    for (idx, ignored) in assessment.ignored_issues.iter().enumerate() {
        let ignore_ref = ignored
            .ignore_id
            .as_deref()
            .unwrap_or("unreferenced ignore");
        item_observations.push(Observation {
            key: format!("ignored-{idx}"),
            label: format!(
                "Ignored {} finding in {}",
                ignored.severity.to_ascii_uppercase(),
                ignored.repository
            ),
            detail: format!(
                "{} ({}) in project {}; ignored in Snyk (ignore ID {ignore_ref}, opened {}). Recorded in triage trail without breaching SLA.",
                ignored.title,
                ignored.key,
                ignored.project_name,
                format_when(Some(ignored.created_at)),
            ),
            source: format!("{SOURCE}, issue {}", ignored.id),
            observed_at: finished_at,
        });
    }

    let target = target_for(inputs);
    let keeping = |kept: usize| {
        let mut observations = base_facts.clone();
        observations.extend(item_observations[..kept].iter().cloned());
        if kept < item_observations.len() {
            observations.push(Observation {
                key: "findings-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more open or ignored Snyk finding(s) are counted above and stored in the full run receipt.",
                    item_observations.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: SLA_RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![
                        "orgs".to_owned(),
                        "targets".to_owned(),
                        "projects".to_owned(),
                        "issues".to_owned(),
                    ],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "Snyk critical and high remediation SLA across {} in-scope repository(ies) ({}).",
                assessment.in_scope_repositories,
                inputs.region.as_str()
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    fit_check(workspace, item_observations.len(), keeping)
}
