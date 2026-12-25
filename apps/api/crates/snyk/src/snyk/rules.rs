//! Snyk compliance rules as pure functions of what one run observed.
//!
//! Ships two rules:
//! - `snyk.repositories-monitored@1`: Every in-scope code repository is imported into Snyk as a
//!   target with active monitored projects all scanned within `scan_window_days`.
//! - `snyk.critical-high-within-sla@1`: Every in-scope repository has recent active Snyk scans
//!   across all active projects and no open critical or high security finding (unless accepted or
//!   marked false positive in Open Compliance) stays open longer than `critical_days` or
//!   `high_days`, with Snyk ignores recorded as informational context.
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
        SnykParameters, SnykProject, SnykTarget, SourceError, VulnerabilityDisposition,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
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
    statement: "Every in-scope code repository is imported into Snyk as a target with active monitored projects all scanned within the operator's scan window.",
};

pub const SLA_RULE: RuleIdentity = RuleIdentity {
    id: SLA_RULE_ID,
    version: SLA_RULE_VERSION,
    provider: Provider::Snyk,
    permissions: &SLA_PERMISSIONS,
    check_prefix: "snyk-sla",
    record_addressed: true,
    title: "Critical and high Snyk findings fixed within deadline",
    statement: "Every in-scope repository has recent active Snyk scans across all active projects and no open critical or high security finding (unless accepted or marked false positive in Open Compliance) stays open longer than the operator's remediation deadline.",
};

pub const RULES: [RuleIdentity; 2] = [MONITORED_RULE, SLA_RULE];

pub const MONITORED_CATALOG: CatalogRule = CatalogRule {
    rule: MONITORED_RULE,
    resource_scope: "In-scope code repositories from operator test settings, connected code-host connectors, or all discovered Snyk targets across accessible organizations.",
    how_to_fix: "Import each unlisted or empty repository into Snyk and ensure every active monitored project scans it within your scan freshness window. When evidence is insufficient, grant the Snyk Enterprise Service Account Group Viewer or a custom read-only organization role with View Organization (org.read) and View Projects (org.project.read), set the Scan freshness window on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: MONITORED_RULE_VERSION,
        checks: "Checks that every in-scope code repository is imported into Snyk and that every active project on it was scanned within the operator's freshness window. Reads accessible organizations (GET /orgs), targets including empty targets (GET /orgs/{org_id}/targets?exclude_empty=false), and projects with latest scan metadata (GET /orgs/{org_id}/projects?meta.latest_issue_counts=true&meta.latest_dependency_total=true) via Snyk REST API 2024-10-15.",
        passes_when: "Organization, target, and project listings completed with zero errors, at least one repository is in scope, and every in-scope repository matches a Snyk target with at least one active project and every active project scanned within scan_window_days.",
        fails_when: "Complete organization and target listings show an in-scope repository with no matching Snyk target, or a matching target with complete project listings has zero projects or only inactive projects while every active project of its organization names a listed target.",
        insufficient_when: "The API token file is unreadable, Snyk refused the token (HTTP 401, including wrong region or non-Enterprise plan), a read permission is missing (HTTP 403), requests were rate-limited (HTTP 429), a listing stopped early or returned invalid data, scan_window_days is unset, zero repositories are in scope, an active project names no listed target, or any active project on an in-scope repository has a missing scan timestamp or was last scanned more than scan_window_days ago.",
        ..RuleVersion::BASE
    }],
};

pub const SLA_CATALOG: CatalogRule = CatalogRule {
    rule: SLA_RULE,
    resource_scope: "Open, active-project Snyk security issues (excluding license issues) across every in-scope code repository, with Snyk ignore state shown for context and only Open Compliance dispositions (accepted or false positive) excluding findings from SLA.",
    how_to_fix: "Remediate every overdue critical or high Snyk security finding (or record an approved risk acceptance or false-positive disposition in Open Compliance's vulnerabilities register — Snyk ignores are informational only), and ensure every active project on every in-scope repository has a recent Snyk scan. When evidence is insufficient, grant the Snyk Enterprise Service Account Group Viewer or a custom read-only organization role with View Organization (org.read), View Projects (org.project.read), and View Project history (org.project.snapshot.read), set the Scan freshness window and critical/high deadlines on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: SLA_RULE_VERSION,
        checks: "Checks that every in-scope repository has recent active Snyk scans and no open critical or high security finding without an active Open Compliance disposition stays open longer than the operator's remediation deadline. Reads organizations (GET /orgs), targets (GET /orgs/{org_id}/targets?exclude_empty=false), projects (GET /orgs/{org_id}/projects), and open issues (GET /orgs/{org_id}/issues?status=open) via Snyk REST API 2024-10-15, filtering client-side to project security issues (excluding license issues) while recording Snyk ignore state as informational context.",
        passes_when: "All organization, target, project, and issue listings completed cleanly, every active project on every in-scope repository was scanned within scan_window_days, and zero open critical or high security findings without an active Open Compliance disposition (accepted or false positive) exceed critical_days or high_days.",
        fails_when: "At least one open critical or high security finding (including findings ignored in Snyk unless accepted or marked false positive in Open Compliance) on an active project of an in-scope repository has been open longer than critical_days or high_days, even when another organization's listing has partial coverage.",
        insufficient_when: "The API token file is unreadable, Snyk refused the token (HTTP 401), a read permission is missing (HTTP 403, including org.project.snapshot.read on /issues), requests were rate-limited (HTTP 429), pagination stopped early or an issue references an unknown project, an active project names no listed target, any in-scope repository is never scanned or has an active project with a missing or stale scan, scan_window_days is unset, or an open critical or high finding without an active Open Compliance disposition exists while its deadline parameter is unset.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 2] = [MONITORED_CATALOG, SLA_CATALOG];

/// Validates one entry of `in_scope_repositories`: no control characters, at most 256 characters,
/// and normalizable to a canonical cross-SCM repository key.
pub(crate) fn valid_in_scope_repository(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= MAX_REPOSITORY_ENTRY_LEN
        && !trimmed.chars().any(char::is_control)
        && repository_scope::normalize_repo_key(trimmed).is_some()
}

pub const SCAN_WINDOW_DAYS: Parameter = Parameter {
    key: "scan_window_days",
    label: "Scan freshness window",
    description: "The most whole days since any active Snyk project on an in-scope repository was last scanned before scan coverage is treated as stale.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const CRITICAL_DAYS: Parameter = Parameter {
    key: "critical_days",
    label: "Days to fix a critical finding",
    description: "How many whole days an open critical Snyk security finding (unless accepted or marked false positive in Open Compliance) may stay open from created_at to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const HIGH_DAYS: Parameter = Parameter {
    key: "high_days",
    label: "Days to fix a high finding",
    description: "How many whole days an open high Snyk security finding (unless accepted or marked false positive in Open Compliance) may stay open from created_at to the end of the run.",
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

/// Normalizes one operator-supplied repository override entry while preserving any URL host hint
/// (canonicalizing Azure DevOps cloud host aliases to `dev.azure.com`) so URLs on distinct SCM
/// providers (such as `https://github.com/acme/api` and `https://gitlab.com/acme/api`) never
/// collapse into a single key. Idempotent on already-normalized entries.
fn normalize_repository_override(raw: &str) -> Option<String> {
    let slug = repository_scope::normalize_repo_key(raw)?;
    match repository_scope::parse_url_host(raw) {
        Some(host) => {
            let canonical_host = canonicalize_host(host);
            Some(format!("https://{canonical_host}/{slug}"))
        }
        None => Some(slug),
    }
}

/// Normalizes operator-supplied repository override names into deterministic, deduplicated,
/// sorted canonical entries.
pub fn normalize_repository_overrides(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter_map(|raw| normalize_repository_override(raw))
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
    /// Matching Snyk target has at least one active project and every active project was scanned
    /// within `scan_window_days`.
    MonitoredRecent,
    /// Complete listings prove the repository has no Snyk target, 0 projects, or only inactive
    /// projects.
    NeverScanned,
    /// Matching target has active project(s), but at least one active project has a missing scan
    /// timestamp or was last scanned more than `scan_window_days` ago.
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
    /// Names of active projects whose latest scan timestamp is missing or exceeds
    /// `scan_window_days`.
    #[serde(default)]
    #[schema(required = true)]
    pub stale_projects: Vec<String>,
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

/// One open critical or high Snyk security finding on an active project of an in-scope repository
/// without an active Open Compliance disposition (`accepted` or `false_positive`).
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
    /// Whether Snyk marks this finding as ignored (informational context only; still counts toward
    /// SLA until accepted or marked false positive in Open Compliance).
    #[serde(default)]
    #[schema(required = true)]
    pub ignored_in_snyk: bool,
    #[serde(default)]
    #[schema(required = true)]
    pub ignore_id: Option<String>,
}

/// One Snyk-ignored open issue on an active project of an in-scope repository that is outside
/// active critical/high SLA counting (either excluded by an active Open Compliance disposition or
/// lower severity). Strictly disjoint from [`SlaAssessment::open_findings`].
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
    /// Active Open Compliance disposition excluding this issue from SLA, or `null` for lower
    /// severity informational Snyk ignores.
    #[serde(default)]
    #[schema(required = true)]
    pub disposition: Option<VulnerabilityDisposition>,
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

/// One-pass evaluation of both Snyk compliance rules, retaining the compact judged payloads
/// alongside the offline-replayable [`Receipt`] so persistence never re-evaluates rules.
#[derive(Clone, Debug)]
pub struct EvaluatedRun {
    pub receipt: Receipt,
    monitored_judged: MonitoredJudged,
    sla_judged: SlaJudged,
}

impl EvaluatedRun {
    /// Evaluates both rules once over `inputs`, reusing the monitored assessment inside SLA when
    /// both rules share the same `scan_window_days` and normalized `in_scope_repositories`.
    pub fn new(inputs: Inputs) -> Self {
        let (monitored, sla, monitored_judged, sla_judged) = {
            let indexed = IndexedInputs::new(&inputs);
            let monitored_overrides =
                normalize_repository_overrides(&inputs.parameters.monitored.in_scope_repositories);
            let sla_overrides =
                normalize_repository_overrides(&inputs.parameters.sla.in_scope_repositories);
            let (monitored, monitored_summary) = assess_monitored_with(
                &indexed,
                inputs.parameters.monitored.scan_window_days,
                &inputs.parameters.monitored.in_scope_repositories,
            );
            let reuse_monitored = inputs.parameters.monitored.scan_window_days
                == inputs.parameters.sla.scan_window_days
                && monitored_overrides == sla_overrides;
            let (sla, sla_judged) = if reuse_monitored {
                assess_sla_from_monitored(
                    &indexed,
                    &monitored,
                    monitored_summary.clone(),
                    sla_overrides,
                )
            } else {
                let (monitored_for_sla, sla_monitored_summary) = assess_monitored_with(
                    &indexed,
                    inputs.parameters.sla.scan_window_days,
                    &inputs.parameters.sla.in_scope_repositories,
                );
                assess_sla_from_monitored(
                    &indexed,
                    &monitored_for_sla,
                    sla_monitored_summary,
                    sla_overrides,
                )
            };
            let monitored_judged = MonitoredJudged {
                in_scope_repositories: monitored_overrides,
                summary: monitored_summary,
            };
            (monitored, sla, monitored_judged, sla_judged)
        };
        let receipt = Receipt {
            monitored_rule_version: MONITORED_RULE_VERSION.to_owned(),
            sla_rule_version: SLA_RULE_VERSION.to_owned(),
            inputs,
            monitored,
            sla,
        };
        Self {
            receipt,
            monitored_judged,
            sla_judged,
        }
    }

    /// Consumes this evaluated run into `(receipt, monitored_judged_json, sla_judged_json)` for
    /// contract check persistence without re-running rule evaluation.
    pub(crate) fn into_parts(self) -> (Receipt, serde_json::Value, serde_json::Value) {
        let monitored_judged = serde_json::to_value(self.monitored_judged).unwrap_or_default();
        let sla_judged = serde_json::to_value(self.sla_judged).unwrap_or_default();
        (self.receipt, monitored_judged, sla_judged)
    }
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        EvaluatedRun::new(inputs).receipt
    }

    /// Replays both rules strictly offline from `self.inputs`. Returns `None` if either stored
    /// rule version is unrecognized.
    pub fn replay(&self) -> Option<(Outcome, Outcome)> {
        if self.monitored_rule_version != MONITORED_RULE_VERSION
            || self.sla_rule_version != SLA_RULE_VERSION
        {
            return None;
        }
        let evaluated = EvaluatedRun::new(self.inputs.clone());
        Some((
            evaluated.receipt.monitored.outcome,
            evaluated.receipt.sla.outcome,
        ))
    }

    /// Replays both rules strictly offline from `self.inputs` under `settings` instead of the
    /// parameters captured at collection time. Returns `None` if either stored rule version is
    /// unrecognized.
    pub fn replay_assessments_with_settings(
        &self,
        settings: &RuleSettings,
    ) -> Option<(MonitoredAssessment, SlaAssessment)> {
        if self.monitored_rule_version != MONITORED_RULE_VERSION
            || self.sla_rule_version != SLA_RULE_VERSION
        {
            return None;
        }
        let mut replayed_inputs = self.inputs.clone();
        replayed_inputs.parameters = settings.parameters();
        let evaluated = EvaluatedRun::new(replayed_inputs);
        Some((evaluated.receipt.monitored, evaluated.receipt.sla))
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

/// Source-code provider family used to isolate SCM matching and reject non-SCM targets
/// (container registries, Kubernetes, IaC, serverless) from satisfying code repositories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ScmFamily {
    Github,
    Gitlab,
    Bitbucket,
    AzureDevops,
    NonScm,
    Unknown,
}

impl ScmFamily {
    const fn provider_str(self) -> Option<&'static str> {
        match self {
            Self::Github => Some("github"),
            Self::Gitlab => Some("gitlab"),
            Self::Bitbucket => Some("bitbucket"),
            Self::AzureDevops => Some("azure_devops"),
            Self::NonScm | Self::Unknown => None,
        }
    }
}

fn scm_family_from_provider(provider: &str) -> ScmFamily {
    match provider.trim().to_ascii_lowercase().as_str() {
        "github" => ScmFamily::Github,
        "gitlab" => ScmFamily::Gitlab,
        "bitbucket" => ScmFamily::Bitbucket,
        "azure_devops" | "azure-devops" | "azure-repos" => ScmFamily::AzureDevops,
        _ => ScmFamily::Unknown,
    }
}

fn scm_family_from_host(host: &str) -> ScmFamily {
    let lower = host.trim().to_ascii_lowercase();
    match lower.as_str() {
        "github.com" => ScmFamily::Github,
        "gitlab.com" => ScmFamily::Gitlab,
        "bitbucket.org" => ScmFamily::Bitbucket,
        "dev.azure.com" | "ssh.dev.azure.com" | "vs-ssh.visualstudio.com" => ScmFamily::AzureDevops,
        other if other.ends_with(".visualstudio.com") => ScmFamily::AzureDevops,
        _ => ScmFamily::Unknown,
    }
}

fn canonicalize_host(host: String) -> String {
    if scm_family_from_host(&host) == ScmFamily::AzureDevops {
        "dev.azure.com".to_owned()
    } else {
        host.to_ascii_lowercase()
    }
}

fn hosts_compatible(family: ScmFamily, a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    if family == ScmFamily::AzureDevops {
        return scm_family_from_host(a) == ScmFamily::AzureDevops
            && scm_family_from_host(b) == ScmFamily::AzureDevops;
    }
    false
}

fn target_host(target: &SnykTarget) -> Option<String> {
    target
        .url
        .as_deref()
        .and_then(repository_scope::parse_url_host)
        .or_else(|| repository_scope::parse_url_host(&target.display_name))
}

fn target_scm_family(target: &SnykTarget) -> ScmFamily {
    let integration = target
        .integration_type
        .as_deref()
        .map(|raw| raw.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    match integration.as_deref() {
        Some("github" | "github-enterprise" | "github-cloud-app" | "github-server-app") => {
            ScmFamily::Github
        }
        Some("gitlab") => ScmFamily::Gitlab,
        Some("bitbucket-cloud" | "bitbucket-server" | "bitbucket-connect-app") => {
            ScmFamily::Bitbucket
        }
        Some("azure-repos" | "azure-devops" | "azure_devops") => ScmFamily::AzureDevops,
        Some(
            "github-cr"
            | "gitlab-cr"
            | "docker-hub"
            | "ecr"
            | "acr"
            | "gcr"
            | "artifact-registry"
            | "google-artifact-registry"
            | "harbor-cr"
            | "quay-cr"
            | "digitalocean-cr"
            | "artifactory-cr"
            | "nexus-cr"
            | "kubernetes"
            | "terraform-cloud"
            | "aws-lambda"
            | "heroku"
            | "pivotal"
            | "cloudfoundry"
            | "azure-functions"
            | "ibm-cloud",
        ) => ScmFamily::NonScm,
        None | Some("cli") => target_host(target)
            .as_deref()
            .map(scm_family_from_host)
            .unwrap_or(ScmFamily::Unknown),
        Some(_) => ScmFamily::Unknown,
    }
}

fn target_raw_slug(target: &SnykTarget) -> Option<String> {
    target
        .url
        .as_deref()
        .and_then(repository_scope::normalize_repo_key)
        .or_else(|| repository_scope::normalize_repo_key(&target.display_name))
}

fn target_slug_for_entry(target: &SnykTarget, entry: &ScopeEntry) -> Option<String> {
    if let Some(url) = target.url.as_deref()
        && let Some(url_slug) = repository_scope::normalize_repo_key(url)
    {
        if let (Some(base_path), Some(entry_host), Some(t_host)) = (
            entry.base_path.as_deref(),
            entry.host.as_deref(),
            repository_scope::parse_url_host(url),
        ) && t_host.eq_ignore_ascii_case(entry_host)
        {
            let prefix = format!("{base_path}/");
            if let Some(stripped) = url_slug.strip_prefix(&prefix)
                && !stripped.is_empty()
            {
                return Some(stripped.to_owned());
            }
        }
        return Some(url_slug);
    }
    repository_scope::normalize_repo_key(&target.display_name)
}

struct ScopeEntry {
    canonical_key: String,
    slug: String,
    display_name: String,
    web_url: Option<String>,
    scm_provider: Option<String>,
    family: Option<ScmFamily>,
    snyk_target_family: Option<ScmFamily>,
    host: Option<String>,
    base_path: Option<String>,
    exact_target_id: Option<String>,
}

fn disambiguate_canonical_keys(entries: &mut [ScopeEntry]) {
    let mut slug_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut prefix_slug_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in entries.iter() {
        *slug_counts.entry(entry.slug.clone()).or_insert(0) += 1;
        let prefix = entry
            .family
            .and_then(ScmFamily::provider_str)
            .or(entry.scm_provider.as_deref())
            .or(entry.host.as_deref())
            .unwrap_or("target")
            .to_owned();
        *prefix_slug_counts
            .entry((prefix, entry.slug.clone()))
            .or_insert(0) += 1;
    }

    for entry in entries.iter_mut() {
        if slug_counts.get(&entry.slug).copied().unwrap_or(0) > 1 {
            let prefix = entry
                .family
                .and_then(ScmFamily::provider_str)
                .or(entry.scm_provider.as_deref())
                .or(entry.host.as_deref())
                .unwrap_or("target");
            let collides_with_prefix = prefix_slug_counts
                .get(&(prefix.to_owned(), entry.slug.clone()))
                .copied()
                .unwrap_or(0)
                > 1;
            if collides_with_prefix && let Some(host) = entry.host.as_deref() {
                entry.canonical_key = format!("{prefix}:{host}:{}", entry.slug);
            } else {
                entry.canonical_key = format!("{prefix}:{}", entry.slug);
            }
        } else {
            entry.canonical_key = entry.slug.clone();
        }
    }
}

fn expected_repo_slug(expected: &ExpectedRepository) -> Option<String> {
    repository_scope::normalize_repo_key(&expected.canonical_slug)
        .or_else(|| {
            expected
                .web_url
                .as_deref()
                .and_then(repository_scope::normalize_repo_key)
        })
        .or_else(|| repository_scope::normalize_repo_key(&expected.display_name))
}

fn expected_repo_host(expected: &ExpectedRepository) -> Option<String> {
    expected
        .host
        .as_deref()
        .map(|raw| canonicalize_host(raw.trim().to_owned()))
        .filter(|host| !host.is_empty())
        .or_else(|| {
            expected
                .web_url
                .as_deref()
                .and_then(repository_scope::parse_url_host)
                .map(canonicalize_host)
        })
}

fn target_group_host(family: ScmFamily, host: Option<&str>) -> Option<String> {
    let raw = host?;
    let canonical = canonicalize_host(raw.to_owned());
    let is_default_saas = matches!(
        (family, canonical.as_str()),
        (ScmFamily::Github, "github.com")
            | (ScmFamily::Gitlab, "gitlab.com")
            | (ScmFamily::Bitbucket, "bitbucket.org")
            | (ScmFamily::AzureDevops, "dev.azure.com")
    );
    (!is_default_saas).then_some(canonical)
}

fn target_matches_scope_entry(
    target: &SnykTarget,
    scope_source: ScopeSource,
    entry: &ScopeEntry,
) -> bool {
    if let Some(exact_id) = entry.exact_target_id.as_deref() {
        return target.id == exact_id;
    }
    let target_family = target_scm_family(target);
    if target_family == ScmFamily::NonScm
        && matches!(
            scope_source,
            ScopeSource::ScmConnectors | ScopeSource::Parameter
        )
    {
        return false;
    }
    if let Some(entry_family) = entry.family {
        if target_family != entry_family {
            return false;
        }
    } else if scope_source == ScopeSource::SnykTargets
        && entry
            .snyk_target_family
            .is_some_and(|expected_family| target_family != expected_family)
    {
        return false;
    }
    let t_host = target_host(target);
    if let (Some(e_host), Some(t_host)) = (entry.host.as_deref(), t_host.as_deref()) {
        let family_for_host = entry.family.unwrap_or(target_family);
        if !hosts_compatible(family_for_host, e_host, t_host) {
            return false;
        }
    }
    target_slug_for_entry(target, entry).as_deref() == Some(entry.slug.as_str())
}

fn resolve_scope(
    override_repos: &[String],
    expected_repositories: &[ExpectedRepository],
    targets: &[SnykTarget],
) -> (ScopeSource, Vec<ScopeEntry>) {
    let normalized_overrides = normalize_repository_overrides(override_repos);
    if !normalized_overrides.is_empty() {
        let mut entries: Vec<ScopeEntry> = normalized_overrides
            .into_iter()
            .map(|override_key| {
                let host = repository_scope::parse_url_host(&override_key).map(canonicalize_host);
                let slug = repository_scope::normalize_repo_key(&override_key)
                    .unwrap_or_else(|| override_key.clone());
                let family = host
                    .as_deref()
                    .map(scm_family_from_host)
                    .filter(|fam| *fam != ScmFamily::Unknown);

                let matching_expected: Vec<&ExpectedRepository> = expected_repositories
                    .iter()
                    .filter(|expected| {
                        let Some(exp_slug) = expected_repo_slug(expected) else {
                            return false;
                        };
                        let exp_family = scm_family_from_provider(&expected.provider);
                        if let Some(req_family) = family
                            && exp_family != req_family
                        {
                            return false;
                        }
                        let exp_host = expected_repo_host(expected);
                        if let (Some(req_host), Some(eh)) = (host.as_deref(), exp_host.as_deref())
                            && !hosts_compatible(family.unwrap_or(exp_family), req_host, eh)
                        {
                            return false;
                        }
                        if exp_slug == slug {
                            return true;
                        }
                        if let Some(base_path) = expected.base_path.as_deref()
                            && host.is_some()
                        {
                            let prefix = format!("{base_path}/");
                            if slug.strip_prefix(&prefix) == Some(exp_slug.as_str()) {
                                return true;
                            }
                        }
                        false
                    })
                    .collect();

                let unique_expected = (matching_expected.len() == 1).then(|| matching_expected[0]);
                let family = family.or_else(|| {
                    host.as_ref()?;
                    unique_expected
                        .map(|exp| scm_family_from_provider(&exp.provider))
                        .filter(|fam| *fam != ScmFamily::Unknown)
                });
                let (effective_slug, base_path) = if host.is_some()
                    && let Some(exp) = unique_expected
                    && let Some(bp) = exp.base_path.as_deref()
                    && let Some(exp_slug) = expected_repo_slug(exp)
                    && (slug == exp_slug
                        || slug.strip_prefix(&format!("{bp}/")) == Some(exp_slug.as_str()))
                {
                    (exp_slug, Some(bp.to_owned()))
                } else {
                    (slug, None)
                };

                let display_name = unique_expected
                    .map(|repo| repo.display_name.clone())
                    .unwrap_or_else(|| effective_slug.clone());
                let web_url = unique_expected
                    .and_then(|repo| repo.web_url.clone())
                    .or_else(|| host.as_ref().map(|_| override_key.clone()));
                let scm_provider = unique_expected
                    .map(|repo| repo.provider.clone())
                    .or_else(|| family.and_then(ScmFamily::provider_str).map(str::to_owned));

                ScopeEntry {
                    canonical_key: effective_slug.clone(),
                    slug: effective_slug,
                    display_name,
                    web_url,
                    scm_provider,
                    family,
                    snyk_target_family: None,
                    host,
                    base_path,
                    exact_target_id: None,
                }
            })
            .collect();
        disambiguate_canonical_keys(&mut entries);
        return (ScopeSource::Parameter, entries);
    }

    if !expected_repositories.is_empty() {
        let mut by_key: BTreeMap<(String, Option<String>, String), ScopeEntry> = BTreeMap::new();
        for expected in expected_repositories {
            if let Some(slug) = expected_repo_slug(expected) {
                let family = scm_family_from_provider(&expected.provider);
                let host = expected_repo_host(expected);
                let map_key = (
                    expected.provider.to_ascii_lowercase(),
                    host.clone(),
                    slug.clone(),
                );
                by_key.entry(map_key).or_insert_with(|| ScopeEntry {
                    canonical_key: slug.clone(),
                    slug,
                    display_name: expected.display_name.clone(),
                    web_url: expected.web_url.clone(),
                    scm_provider: Some(expected.provider.clone()),
                    family: (family != ScmFamily::Unknown).then_some(family),
                    snyk_target_family: None,
                    host,
                    base_path: expected.base_path.clone(),
                    exact_target_id: None,
                });
            }
        }
        if !by_key.is_empty() {
            let mut entries: Vec<ScopeEntry> = by_key.into_values().collect();
            disambiguate_canonical_keys(&mut entries);
            return (ScopeSource::ScmConnectors, entries);
        }
    }

    let mut by_key: BTreeMap<(ScmFamily, Option<String>, String), ScopeEntry> = BTreeMap::new();
    for target in targets {
        let target_family = target_scm_family(target);
        let t_host = target_host(target).map(canonicalize_host);
        let (slug, exact_target_id) = match target_raw_slug(target) {
            Some(slug) => (slug, None),
            None => (
                format!("target:{}", target.id.to_ascii_lowercase()),
                Some(target.id.clone()),
            ),
        };
        let group_host = target_group_host(target_family, t_host.as_deref());
        let map_key = (target_family, group_host, slug.clone());
        match by_key.get_mut(&map_key) {
            Some(existing) => {
                if existing.host.is_none() {
                    existing.host = t_host;
                }
                if existing.web_url.is_none() {
                    existing.web_url = target.url.clone();
                }
            }
            None => {
                let scm_family = matches!(
                    target_family,
                    ScmFamily::Github
                        | ScmFamily::Gitlab
                        | ScmFamily::Bitbucket
                        | ScmFamily::AzureDevops
                )
                .then_some(target_family);
                by_key.insert(
                    map_key,
                    ScopeEntry {
                        canonical_key: slug.clone(),
                        slug,
                        display_name: target.display_name.clone(),
                        web_url: target.url.clone(),
                        scm_provider: target.integration_type.clone(),
                        family: scm_family,
                        snyk_target_family: Some(target_family),
                        host: t_host,
                        base_path: None,
                        exact_target_id,
                    },
                );
            }
        }
    }
    let mut entries: Vec<ScopeEntry> = by_key.into_values().collect();
    disambiguate_canonical_keys(&mut entries);
    (ScopeSource::SnykTargets, entries)
}

fn is_active_open_security_issue_candidate(issue: &SnykIssue) -> bool {
    issue.status == "open"
        && issue.scan_item_type == "project"
        && issue.project_status.as_deref() != Some("inactive")
        && !issue
            .issue_type
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("license"))
}

enum ActiveProjectIssue<'a> {
    Resolved {
        issue: &'a SnykIssue,
        project: &'a SnykProject,
        target: &'a SnykTarget,
    },
    Orphan {
        issue: &'a SnykIssue,
        project: Option<&'a SnykProject>,
    },
}

struct IndexedInputs<'a> {
    inputs: &'a Inputs,
    targets_by_id: BTreeMap<&'a str, &'a SnykTarget>,
    projects_by_id: BTreeMap<&'a str, &'a SnykProject>,
    projects_by_target: BTreeMap<&'a str, Vec<&'a SnykProject>>,
    dispositions_by_key: BTreeMap<String, VulnerabilityDisposition>,
}

impl<'a> IndexedInputs<'a> {
    fn new(inputs: &'a Inputs) -> Self {
        let targets_by_id = inputs
            .targets
            .iter()
            .map(|target| (target.id.as_str(), target))
            .collect();
        let projects_by_id = inputs
            .projects
            .iter()
            .map(|project| (project.id.as_str(), project))
            .collect();
        let mut projects_by_target: BTreeMap<&'a str, Vec<&'a SnykProject>> = BTreeMap::new();
        for project in &inputs.projects {
            if let Some(target_id) = project.target_id.as_deref() {
                projects_by_target
                    .entry(target_id)
                    .or_default()
                    .push(project);
            }
        }
        let dispositions_by_key = inputs
            .register_dispositions
            .iter()
            .map(|entry| (entry.external_key.to_lowercase(), entry.disposition))
            .collect();
        Self {
            inputs,
            targets_by_id,
            projects_by_id,
            projects_by_target,
            dispositions_by_key,
        }
    }

    fn disposition_for(&self, issue: &SnykIssue) -> Option<VulnerabilityDisposition> {
        let key = format!("snyk:{}:{}", issue.org_id, issue.id).to_lowercase();
        self.dispositions_by_key.get(&key).copied()
    }

    /// Active projects that name no target, or one absent from the listing. Which repository
    /// they scan is unknown.
    fn active_projects_without_target(&self) -> impl Iterator<Item = &'a SnykProject> {
        self.inputs.projects.iter().filter(|project| {
            project.status == "active"
                && !project
                    .target_id
                    .as_deref()
                    .is_some_and(|id| self.targets_by_id.contains_key(id))
        })
    }

    fn active_open_security_issues(&self) -> impl Iterator<Item = ActiveProjectIssue<'a>> {
        self.inputs.issues.iter().filter_map(|issue| {
            if !is_active_open_security_issue_candidate(issue) {
                return None;
            }
            let Some(project) = self
                .projects_by_id
                .get(issue.scan_item_id.as_str())
                .copied()
            else {
                return Some(ActiveProjectIssue::Orphan {
                    issue,
                    project: None,
                });
            };
            if project.status != "active" {
                return None;
            }
            let Some(target) = project
                .target_id
                .as_deref()
                .and_then(|id| self.targets_by_id.get(id).copied())
            else {
                return Some(ActiveProjectIssue::Orphan {
                    issue,
                    project: Some(project),
                });
            };
            Some(ActiveProjectIssue::Resolved {
                issue,
                project,
                target,
            })
        })
    }
}

#[derive(Default)]
struct RepoIssueCounts {
    open_critical: u32,
    open_high: u32,
    open_medium: u32,
    open_low: u32,
    ignored_count: u32,
}

impl RepoIssueCounts {
    fn add_from(&mut self, other: &Self) {
        self.open_critical = self.open_critical.saturating_add(other.open_critical);
        self.open_high = self.open_high.saturating_add(other.open_high);
        self.open_medium = self.open_medium.saturating_add(other.open_medium);
        self.open_low = self.open_low.saturating_add(other.open_low);
        self.ignored_count = self.ignored_count.saturating_add(other.ignored_count);
    }
}

fn issue_counts_by_target<'a>(indexed: &IndexedInputs<'a>) -> BTreeMap<&'a str, RepoIssueCounts> {
    let mut counts: BTreeMap<&'a str, RepoIssueCounts> = BTreeMap::new();
    for item in indexed.active_open_security_issues() {
        let ActiveProjectIssue::Resolved { issue, target, .. } = item else {
            continue;
        };
        let entry = counts.entry(target.id.as_str()).or_default();
        if issue.ignored {
            entry.ignored_count = entry.ignored_count.saturating_add(1);
        }
        // Only Open Compliance dual-control dispositions (accepted unexpired / false_positive)
        // exclude findings from open counts; Snyk ignores are informational only.
        if indexed.disposition_for(issue).is_none() {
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

/// The refused source-control connectors whose repositories this scope lacks. A scope the
/// operator lists in `in_scope_repositories` does not depend on the connectors.
fn refused_scms_missing_from(inputs: &Inputs, scope_source: ScopeSource) -> &[String] {
    match scope_source {
        ScopeSource::Parameter => &[],
        ScopeSource::ScmConnectors | ScopeSource::SnykTargets => &inputs.refused_scms,
    }
}

/// How a person names a source-control connector in a reason; an id this release does not know
/// stays as it is.
fn scm_name(provider: &str) -> &str {
    match provider {
        "github" => "GitHub",
        "azure_devops" => "Azure DevOps",
        "bitbucket" => "Bitbucket Cloud",
        "gitlab" => "GitLab",
        other => other,
    }
}

fn refused_scms_reason(refused_scms: &[String]) -> String {
    let names: Vec<&str> = refused_scms.iter().map(|id| scm_name(id)).collect();
    format!(
        "The settings of the source-control connector(s) {} were refused at startup, so their repositories are not in scope. Fix the setting and restart the server, or list the in-scope repositories in the test's settings.",
        names.join(", ")
    )
}

/// The most projects without a listed target that one result names.
const MAX_LISTED_UNPLACED_PROJECTS: usize = 10;

fn projects_without_target_reason(count: u32) -> String {
    format!(
        "{count} active Snyk project(s) name no listed target, so which repository they scan is unknown."
    )
}

fn assess_monitored_with(
    indexed: &IndexedInputs<'_>,
    scan_window_days: Option<u16>,
    override_repos: &[String],
) -> (MonitoredAssessment, MonitoredJudgedSummary) {
    let inputs = indexed.inputs;
    let mut coverage = monitored_coverage(inputs);
    let (scope_source, scope_entries) = resolve_scope(
        override_repos,
        &inputs.expected_repositories,
        &inputs.targets,
    );
    let refused_scms = refused_scms_missing_from(inputs, scope_source);
    let mut projects_without_target: u32 = 0;
    let mut orgs_with_unplaced_project: BTreeSet<&str> = BTreeSet::new();
    for project in indexed.active_projects_without_target() {
        projects_without_target = projects_without_target.saturating_add(1);
        orgs_with_unplaced_project.insert(project.org_id.as_str());
    }

    let counts_by_target = issue_counts_by_target(indexed);
    let targets_complete = inputs.targets_complete();
    let window_duration = scan_window_days.and_then(|days| Duration::try_days(i64::from(days)));

    let mut repositories = Vec::with_capacity(scope_entries.len());
    let mut summary = MonitoredJudgedSummary {
        scope_incomplete: !refused_scms.is_empty(),
        projects_without_target,
        ..MonitoredJudgedSummary::default()
    };
    let mut monitored_recent: u32 = 0;
    let mut never_scanned: u32 = 0;
    let mut stale_scan: u32 = 0;
    let mut not_decided: u32 = 0;

    for entry in scope_entries {
        let matching_targets: Vec<&SnykTarget> = inputs
            .targets
            .iter()
            .filter(|target| target_matches_scope_entry(target, scope_source, &entry))
            .collect();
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
        let mut oldest_present_scan: Option<DateTime<Utc>> = None;
        let mut any_missing_scan = false;
        let mut stale_project_names: BTreeSet<String> = BTreeSet::new();
        for target in &matching_targets {
            if let Some(projects) = indexed.projects_by_target.get(target.id.as_str()) {
                for project in projects {
                    if project.status == "active" {
                        active_projects = active_projects.saturating_add(1);
                        match project.last_scanned_at {
                            None => {
                                any_missing_scan = true;
                                if window_duration.is_some() {
                                    stale_project_names.insert(project.name.clone());
                                }
                            }
                            Some(ts) => {
                                oldest_present_scan =
                                    Some(oldest_present_scan.map_or(ts, |prev| prev.min(ts)));
                                if let Some(window) = window_duration
                                    && non_negative_age(inputs.observed_at, ts) > window
                                {
                                    stale_project_names.insert(project.name.clone());
                                }
                            }
                        }
                    } else {
                        inactive_projects = inactive_projects.saturating_add(1);
                    }
                }
            }
        }
        let stale_projects: Vec<String> = stale_project_names.into_iter().collect();
        let reported_last_scanned_at = if active_projects == 0 || any_missing_scan {
            None
        } else {
            oldest_present_scan
        };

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
            let may_hold_unplaced_project = matching_targets
                .iter()
                .any(|target| orgs_with_unplaced_project.contains(target.org_id.as_str()));
            if targets_complete && all_target_orgs_projects_complete && !may_hold_unplaced_project {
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
                } else if may_hold_unplaced_project {
                    "Undecided: an active project in this target's organization names no listed target and may belong to it."
                        .to_owned()
                } else {
                    "Undecided: organization or target listings were incomplete across accessible organizations."
                        .to_owned()
                };
                (RepositoryStanding::NotDecided, detail)
            }
        } else if any_missing_scan {
            summary.active_missing_scan = summary.active_missing_scan.saturating_add(1);
            if scan_window_days.is_none() {
                not_decided = not_decided.saturating_add(1);
                (
                    RepositoryStanding::NotDecided,
                    "Undecided: scan_window_days is not set and at least one active project reports no scan timestamp."
                        .to_owned(),
                )
            } else {
                stale_scan = stale_scan.saturating_add(1);
                (
                    RepositoryStanding::StaleScan,
                    format!(
                        "Active project(s) have a missing or stale Snyk scan: {} (scan window: {} day(s)).",
                        stale_projects.join(", "),
                        scan_window_days.unwrap_or(0)
                    ),
                )
            }
        } else if let Some(oldest_scan) = oldest_present_scan {
            summary.active_with_scan = summary.active_with_scan.saturating_add(1);
            summary.oldest_active_project_scan_at = Some(
                summary
                    .oldest_active_project_scan_at
                    .map_or(oldest_scan, |oldest| oldest.min(oldest_scan)),
            );
            match window_duration {
                None => {
                    not_decided = not_decided.saturating_add(1);
                    (
                        RepositoryStanding::NotDecided,
                        "Undecided: operator parameter scan_window_days is not set.".to_owned(),
                    )
                }
                Some(window) => {
                    let age = non_negative_age(inputs.observed_at, oldest_scan);
                    if stale_projects.is_empty() && age <= window {
                        monitored_recent = monitored_recent.saturating_add(1);
                        (
                            RepositoryStanding::MonitoredRecent,
                            format!(
                                "All {active_projects} active Snyk project(s) scanned within {} day window (oldest active scan {} day(s) ago).",
                                scan_window_days.unwrap_or(0),
                                age.num_days()
                            ),
                        )
                    } else {
                        stale_scan = stale_scan.saturating_add(1);
                        (
                            RepositoryStanding::StaleScan,
                            format!(
                                "Stale Snyk scan on active project(s): {} (oldest active scan {} day(s) ago, exceeding the {} day scan freshness window).",
                                stale_projects.join(", "),
                                age.num_days(),
                                scan_window_days.unwrap_or(0)
                            ),
                        )
                    }
                }
            }
        } else {
            summary.active_missing_scan = summary.active_missing_scan.saturating_add(1);
            not_decided = not_decided.saturating_add(1);
            (
                RepositoryStanding::NotDecided,
                "Undecided: active project scan timestamps were unavailable.".to_owned(),
            )
        };

        let mut counts = RepoIssueCounts::default();
        for target_id in &target_ids {
            if let Some(target_counts) = counts_by_target.get(target_id.as_str()) {
                counts.add_from(target_counts);
            }
        }
        repositories.push(RepositoryStatus {
            canonical_key: entry.canonical_key,
            display_name: entry.display_name,
            web_url,
            scm_provider: entry.scm_provider,
            target_ids,
            org_ids,
            active_projects,
            inactive_projects,
            last_scanned_at: reported_last_scanned_at,
            stale_projects,
            open_critical: counts.open_critical,
            open_high: counts.open_high,
            open_medium: counts.open_medium,
            open_low: counts.open_low,
            ignored_count: counts.ignored_count,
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
    } else if !refused_scms.is_empty() {
        (
            Outcome::InsufficientEvidence,
            refused_scms_reason(refused_scms),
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
    } else if projects_without_target > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
        (
            Outcome::InsufficientEvidence,
            projects_without_target_reason(projects_without_target),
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
                "{stale_scan} of {in_scope_repositories} in-scope repository(ies) have an active project with a stale or missing Snyk scan timestamp ({not_decided} undecided)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {monitored_recent} in-scope repository(ies) have every active Snyk project scanned within {} day(s).",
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

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

struct SlaSeverityBucket {
    severity: &'static str,
    deadline_days: Option<u16>,
    limit: Option<Duration>,
    open: u32,
    overdue: u32,
    oldest_open_at: Option<DateTime<Utc>>,
}

impl SlaSeverityBucket {
    fn new(severity: &'static str, deadline_days: Option<u16>) -> Self {
        Self {
            severity,
            deadline_days,
            limit: deadline_days.and_then(|days| Duration::try_days(i64::from(days))),
            open: 0,
            overdue: 0,
            oldest_open_at: None,
        }
    }

    fn record(
        &mut self,
        issue: &SnykIssue,
        project: &SnykProject,
        repository: &str,
        age: Duration,
        open_findings: &mut Vec<SnykFindingSummary>,
    ) {
        let age_days = u32::try_from(age.num_days()).unwrap_or(u32::MAX);
        self.open = self.open.saturating_add(1);
        self.oldest_open_at = Some(
            self.oldest_open_at
                .map_or(issue.created_at, |oldest| oldest.min(issue.created_at)),
        );
        let overdue = self.limit.is_some_and(|limit| age > limit);
        if overdue {
            self.overdue = self.overdue.saturating_add(1);
        }
        open_findings.push(SnykFindingSummary {
            id: issue.id.clone(),
            org_id: issue.org_id.clone(),
            key: issue.key.clone(),
            title: issue.title.clone(),
            severity: self.severity.to_owned(),
            repository: repository.to_owned(),
            project_name: project.name.clone(),
            created_at: issue.created_at,
            age_days,
            deadline_days: self.deadline_days,
            overdue,
            fix_available: issue.fix_available,
            problem_ids: issue
                .problems
                .iter()
                .map(|problem| problem.id.clone())
                .collect(),
            ignored_in_snyk: issue.ignored,
            ignore_id: issue.ignore_id.clone(),
        });
    }
}

fn assess_sla_from_monitored(
    indexed: &IndexedInputs<'_>,
    monitored_for_sla: &MonitoredAssessment,
    monitored_summary: MonitoredJudgedSummary,
    sla_overrides: Vec<String>,
) -> (SlaAssessment, SlaJudged) {
    let inputs = indexed.inputs;
    let mut repo_display_by_target_id: BTreeMap<&str, &str> = BTreeMap::new();
    for repo in &monitored_for_sla.repositories {
        for target_id in &repo.target_ids {
            repo_display_by_target_id
                .entry(target_id.as_str())
                .or_insert(repo.display_name.as_str());
        }
    }

    let mut critical_bucket =
        SlaSeverityBucket::new("critical", inputs.parameters.sla.critical_days);
    let mut high_bucket = SlaSeverityBucket::new("high", inputs.parameters.sla.high_days);
    let mut open_medium: u32 = 0;
    let mut open_low: u32 = 0;
    let mut open_info: u32 = 0;
    let mut orphan_issue_count: u32 = 0;
    let mut unknown_severity_count: u32 = 0;
    let mut ignored_count: u32 = 0;
    let mut ignored_critical: u32 = 0;
    let mut ignored_high: u32 = 0;
    let mut open_findings: Vec<SnykFindingSummary> = Vec::new();
    let mut ignored_issues: Vec<IgnoredIssueRecord> = Vec::new();

    for item in indexed.active_open_security_issues() {
        let ActiveProjectIssue::Resolved {
            issue,
            project,
            target,
        } = item
        else {
            orphan_issue_count = orphan_issue_count.saturating_add(1);
            continue;
        };
        let Some(&repository) = repo_display_by_target_id.get(target.id.as_str()) else {
            continue;
        };

        if issue.ignored {
            ignored_count = ignored_count.saturating_add(1);
            if issue.effective_severity_level == "critical" {
                ignored_critical = ignored_critical.saturating_add(1);
            } else if issue.effective_severity_level == "high" {
                ignored_high = ignored_high.saturating_add(1);
            }
        }

        if let Some(disposition) = indexed.disposition_for(issue) {
            if issue.ignored {
                ignored_issues.push(IgnoredIssueRecord {
                    id: issue.id.clone(),
                    org_id: issue.org_id.clone(),
                    key: issue.key.clone(),
                    title: issue.title.clone(),
                    severity: issue.effective_severity_level.clone(),
                    ignore_id: issue.ignore_id.clone(),
                    disposition: Some(disposition),
                    repository: repository.to_owned(),
                    project_name: project.name.clone(),
                    created_at: issue.created_at,
                    updated_at: issue.updated_at,
                });
            }
            continue;
        }

        let age = non_negative_age(inputs.observed_at, issue.created_at);

        match issue.effective_severity_level.as_str() {
            "critical" => {
                critical_bucket.record(issue, project, repository, age, &mut open_findings)
            }
            "high" => high_bucket.record(issue, project, repository, age, &mut open_findings),
            other => {
                match other {
                    "medium" | "moderate" => open_medium = open_medium.saturating_add(1),
                    "low" => open_low = open_low.saturating_add(1),
                    "info" => open_info = open_info.saturating_add(1),
                    // It may be critical or high, which count even when ignored in Snyk, so
                    // the result cannot pass.
                    _ => unknown_severity_count = unknown_severity_count.saturating_add(1),
                }
                if issue.ignored {
                    ignored_issues.push(IgnoredIssueRecord {
                        id: issue.id.clone(),
                        org_id: issue.org_id.clone(),
                        key: issue.key.clone(),
                        title: issue.title.clone(),
                        severity: issue.effective_severity_level.clone(),
                        ignore_id: issue.ignore_id.clone(),
                        disposition: None,
                        repository: repository.to_owned(),
                        project_name: project.name.clone(),
                        created_at: issue.created_at,
                        updated_at: issue.updated_at,
                    });
                }
            }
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

    let open_critical = critical_bucket.open;
    let open_high = high_bucket.open;
    let overdue_critical = critical_bucket.overdue;
    let overdue_high = high_bucket.overdue;

    let mut coverage = sla_coverage(inputs, orphan_issue_count);
    if unknown_severity_count > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    let mut missing_parameters = Vec::new();
    let primary_error = inputs.primary_error();

    let (outcome, reason) = if overdue_critical > 0 || overdue_high > 0 {
        // Known overdue findings ALWAYS fail, even when another organization had partial coverage.
        (
            Outcome::Failed,
            format!(
                "{overdue_critical} critical and {overdue_high} high open Snyk security finding(s) exceed the operator's remediation deadline."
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
    } else if unknown_severity_count > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{unknown_severity_count} open Snyk issue(s) have a severity this check does not know."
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
        } else if !refused_scms_missing_from(inputs, monitored_for_sla.scope_source).is_empty() {
            (
                Outcome::InsufficientEvidence,
                refused_scms_reason(inputs.refused_scms.as_slice()),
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
        } else if monitored_summary.projects_without_target > 0 {
            coverage = coverage.and(true, CoverageReason::NotStated);
            (
                Outcome::InsufficientEvidence,
                projects_without_target_reason(monitored_summary.projects_without_target),
            )
        } else {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "At least one in-scope repository has an active project with a stale or missing Snyk scan timestamp ({}).",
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
            format!(" {ignored_count} Snyk-ignored open issue(s) recorded for context.")
        } else {
            String::new()
        };
        (
            Outcome::Passed,
            format!(
                "All {} in-scope repository(ies) have recent active Snyk scans and zero open critical or high security findings without an active Open Compliance disposition exceed the remediation deadline.{triage_note}",
                monitored_for_sla.in_scope_repositories
            ),
        )
    };

    let judged = SlaJudged {
        in_scope_repositories: sla_overrides,
        monitored: monitored_summary,
        orphan_issue_count,
        unknown_severity_count,
        open_critical,
        oldest_open_critical_at: critical_bucket.oldest_open_at,
        open_high,
        oldest_open_high_at: high_bucket.oldest_open_at,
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

fn assess_sla_with_judged(inputs: &Inputs) -> (SlaAssessment, SlaJudged) {
    let indexed = IndexedInputs::new(inputs);
    let sla_overrides =
        normalize_repository_overrides(&inputs.parameters.sla.in_scope_repositories);
    let (monitored_for_sla, monitored_summary) = assess_monitored_with(
        &indexed,
        inputs.parameters.sla.scan_window_days,
        &inputs.parameters.sla.in_scope_repositories,
    );
    assess_sla_from_monitored(
        &indexed,
        &monitored_for_sla,
        monitored_summary,
        sla_overrides,
    )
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
    let indexed = IndexedInputs::new(inputs);
    indexed
        .active_open_security_issues()
        .any(|item| matches!(item, ActiveProjectIssue::Orphan { .. }))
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
        // The feed leaves out a severity it cannot place, so closing on it would be wrong.
        && !has_unplaced_severity(inputs)
}

/// Whether an open issue the feed reads states a severity it neither records nor knows to leave
/// out.
fn has_unplaced_severity(inputs: &Inputs) -> bool {
    inputs.issues.iter().any(|issue| {
        is_active_open_security_issue_candidate(issue)
            && FeedSeverity::parse_snyk(&issue.effective_severity_level).is_none()
            && issue.effective_severity_level != "info"
    })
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

/// Converts all active-project open Snyk security issues across all accessible organizations into
/// [`FeedFinding`] items for the IAN-121 vulnerabilities register.
///
/// Decoupled from `in_scope_repositories` so editing the test parameter never falsely closes
/// vulnerabilities from out-of-scope repositories as `fixed`. Skips `"info"` severity, `"license"`
/// issues, resolved items, non-project (`environment`) items, and inactive projects. Pre-ignored
/// Snyk findings are included (`ignored_upstream = true`, `upstream_ignore_id`) so they enter
/// `/vulnerabilities` as `open` with informational Snyk ignore history.
pub fn vulnerability_feed_findings(inputs: &Inputs) -> Vec<FeedFinding> {
    let indexed = IndexedInputs::new(inputs);
    let mut findings = Vec::new();
    for item in indexed.active_open_security_issues() {
        let (issue, project, target) = match item {
            ActiveProjectIssue::Resolved {
                issue,
                project,
                target,
            } => (issue, Some(project), Some(target)),
            ActiveProjectIssue::Orphan { issue, project } => (issue, project, None),
        };
        let Some(severity) = FeedSeverity::parse_snyk(&issue.effective_severity_level) else {
            continue;
        };

        let context_header = match (
            target.map(|t| t.display_name.as_str()),
            project.map(|p| p.name.as_str()),
        ) {
            (Some(target_label), Some(project_name)) => {
                format!("Repository: {target_label}; Snyk project: {project_name}.")
            }
            (None, Some(project_name)) => format!("Snyk project: {project_name}."),
            (Some(target_label), None) => format!("Repository: {target_label}."),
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
            upstream_ignore_id: issue.ignore_id.clone(),
            last_seen_at: project.and_then(|p| p.last_scanned_at),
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
    oldest_active_project_scan_at: Option<DateTime<Utc>>,
    active_missing_scan: u32,
    undecided: u32,
    /// A source-control connector set up for this workspace was refused, so the scope lacks its
    /// repositories.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scope_incomplete: bool,
    /// Active projects that name no listed target. Absent from older records.
    #[serde(default, skip_serializing_if = "is_zero")]
    projects_without_target: u32,
}

impl MonitoredJudgedSummary {
    fn consistent(&self) -> bool {
        if (self.active_with_scan > 0) != self.oldest_active_project_scan_at.is_some() {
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
        if self.scope_incomplete || self.in_scope == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(days) = scan_window_days else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        if self.undecided > 0 || self.active_missing_scan > 0 || self.projects_without_target > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if let Some(oldest_scan) = self.oldest_active_project_scan_at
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
    /// Open issues whose severity is none of Snyk's known values. Absent from older records.
    #[serde(default, skip_serializing_if = "is_zero")]
    unknown_severity_count: u32,
    open_critical: u32,
    oldest_open_critical_at: Option<DateTime<Utc>>,
    open_high: u32,
    oldest_open_high_at: Option<DateTime<Utc>>,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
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
        if self.orphan_issue_count > 0 || self.unknown_severity_count > 0 {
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

fn resource(kind: &str, id: &str, name: &str) -> Option<FailingResource> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(FailingResource::named_or_id(
        format!("{kind}/{id}"),
        Some(name),
        id,
    ))
}

/// While one exists, the resources a failed check names are not known to be all of them.
fn has_projects_without_target(inputs: &Inputs) -> bool {
    IndexedInputs::new(inputs)
        .active_projects_without_target()
        .next()
        .is_some()
}

fn failed_projects(
    inputs: &Inputs,
    assessment: &MonitoredAssessment,
) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.stale_scan != 0
        || assessment.not_decided != 0
        || !refused_scms_missing_from(inputs, assessment.scope_source).is_empty()
        || has_projects_without_target(inputs)
    {
        return None;
    }
    let mut targets = BTreeSet::new();
    for repo in &assessment.repositories {
        if repo.outcome == Outcome::Failed {
            // A missing target or a repository without projects has no project ID to accept.
            if repo.inactive_projects == 0 {
                return None;
            }
            targets.extend(repo.target_ids.iter().map(String::as_str));
        }
    }
    inputs
        .projects
        .iter()
        .filter(|project| {
            project
                .target_id
                .as_deref()
                .is_some_and(|id| targets.contains(id))
        })
        .map(|project| resource("project", &project.id, &project.name))
        .collect()
}

fn overdue_issues(inputs: &Inputs, assessment: &SlaAssessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.monitored_recent_repositories != assessment.in_scope_repositories
        || !refused_scms_missing_from(inputs, assessment.scope_source).is_empty()
        || has_projects_without_target(inputs)
        || assessment
            .open_findings
            .iter()
            .any(|finding| finding.deadline_days.is_none())
    {
        return None;
    }
    assessment
        .open_findings
        .iter()
        .filter(|finding| finding.overdue)
        .map(|finding| resource("issue", &finding.id, &finding.title))
        .collect()
}

/// The deactivated projects, whose scans the monitoring test passes over. A failure that names projects
/// is about repositories without an active one, and a pass means each has one again, so these names
/// match none of its own. They keep a pass from proving any other failure fixed, such as a stale scan.
fn deactivated_projects(inputs: &Inputs) -> Vec<String> {
    inputs
        .projects
        .iter()
        .filter(|project| project.status != "active")
        .map(|project| format!("deactivated-project/{}", project.id))
        .collect()
}

/// The open issues the deadline test passes over because their project is deactivated, named as its
/// failures name them.
fn issues_of_inactive_projects(inputs: &Inputs) -> Vec<String> {
    let inactive: BTreeSet<&str> = inputs
        .projects
        .iter()
        .filter(|project| project.status != "active")
        .map(|project| project.id.as_str())
        .collect();
    inputs
        .issues
        .iter()
        .filter(|issue| {
            issue.status == "open"
                && (issue.project_status.as_deref() == Some("inactive")
                    || inactive.contains(issue.scan_item_id.as_str()))
        })
        .map(|issue| format!("issue/{}", issue.id))
        .collect()
}

/// Builds the connector-contract [`CheckResult`] for `snyk.repositories-monitored@1` using a
/// pre-evaluated compact judged payload so `store::write_run` never re-runs rule evaluation.
pub(crate) fn monitored_result_with_judged(
    workspace: &str,
    inputs: &Inputs,
    assessment: &MonitoredAssessment,
    judged: &serde_json::Value,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;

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
    let without_target: Vec<&str> = IndexedInputs::new(inputs)
        .active_projects_without_target()
        .map(|project| project.name.as_str())
        .collect();
    if !without_target.is_empty() {
        let listed = &without_target[..without_target.len().min(MAX_LISTED_UNPLACED_PROJECTS)];
        base_facts.push(Observation {
            key: "projects-without-target".to_owned(),
            label: "Projects without a listed target".to_owned(),
            detail: format!(
                "{} of {} listed here: {}.",
                listed.len(),
                without_target.len(),
                listed.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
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
            let scan_text = if repo.active_projects > 0 && repo.last_scanned_at.is_none() {
                "missing".to_owned()
            } else {
                format_when(repo.last_scanned_at, "never")
            };
            observations.push(Observation {
                key: format!("repo-{idx}"),
                label: format!("Repository {}", repo.display_name),
                detail: format!(
                    "Active projects: {}; inactive projects: {}; oldest active scan: {}. {}",
                    repo.active_projects, repo.inactive_projects, scan_text, repo.reason,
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

    let result = portable::fit_check(workspace, ordered.len(), keeping);
    portable::without_unfit_resources(
        workspace,
        result.with_failing_resources(failed_projects(inputs, assessment)),
    )
    .passing_over(deactivated_projects(inputs))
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
    let indexed = IndexedInputs::new(inputs);
    let (_, summary) = assess_monitored_with(
        &indexed,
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
    monitored_result_with_judged(workspace, inputs, assessment, &judged, settings, started_at)
}

/// Builds the connector-contract [`CheckResult`] for `snyk.critical-high-within-sla@1` using a
/// pre-evaluated compact judged payload so `store::write_run` never re-runs rule evaluation.
pub(crate) fn sla_result_with_judged(
    workspace: &str,
    inputs: &Inputs,
    assessment: &SlaAssessment,
    judged: &serde_json::Value,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;

    let mut base_facts = vec![Observation {
        key: "findings-summary".to_owned(),
        label: "Open Snyk findings in scope".to_owned(),
        detail: format!(
            "Open security findings (excluding Open Compliance dispositions): {} critical ({} overdue), {} high ({} overdue), {} medium, {} low; {} marked ignored in Snyk. {}",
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
    // -> disjoint ignored/disposed records.
    let mut item_observations =
        Vec::with_capacity(assessment.open_findings.len() + assessment.ignored_issues.len());
    for (idx, finding) in assessment.open_findings.iter().enumerate() {
        let deadline_note = match finding.deadline_days {
            Some(days) if finding.overdue => format!("overdue (>{days} day deadline)"),
            Some(days) => format!("within {days} day deadline"),
            None => "deadline not set".to_owned(),
        };
        let snyk_ignore_note = if finding.ignored_in_snyk {
            let ignore_ref = finding
                .ignore_id
                .as_deref()
                .unwrap_or("unreferenced ignore");
            format!(
                "; ignored in Snyk (ignore ID {ignore_ref}) — counts toward SLA until accepted or marked false positive in Open Compliance"
            )
        } else {
            String::new()
        };
        item_observations.push(Observation {
            key: format!("finding-{idx}"),
            label: format!(
                "{} finding in {}",
                finding.severity.to_ascii_uppercase(),
                finding.repository
            ),
            detail: format!(
                "{} ({}) in project {}; opened {} ({} day(s) old, {}){snyk_ignore_note}.",
                finding.title,
                finding.key,
                finding.project_name,
                format_when(Some(finding.created_at), "never"),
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
        let disposition_note = match ignored.disposition {
            Some(disp) => format!(
                "Excluded from SLA by Open Compliance disposition ({}).",
                disp.as_str()
            ),
            None => "Informational Snyk ignore record (lower severity; outside critical/high SLA)."
                .to_owned(),
        };
        item_observations.push(Observation {
            key: format!("ignored-{idx}"),
            label: format!(
                "Ignored {} finding in {}",
                ignored.severity.to_ascii_uppercase(),
                ignored.repository
            ),
            detail: format!(
                "{} ({}) in project {}; ignored in Snyk (ignore ID {ignore_ref}, opened {}). {disposition_note}",
                ignored.title,
                ignored.key,
                ignored.project_name,
                format_when(Some(ignored.created_at), "never"),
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

    let result = portable::fit_check(workspace, item_observations.len(), keeping);
    portable::without_unfit_resources(
        workspace,
        result.with_failing_resources(overdue_issues(inputs, assessment)),
    )
    .passing_over(issues_of_inactive_projects(inputs))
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
    let (_, judged_struct) = assess_sla_with_judged(inputs);
    let judged = serde_json::to_value(judged_struct).unwrap_or_default();
    sla_result_with_judged(workspace, inputs, assessment, &judged, settings, started_at)
}
