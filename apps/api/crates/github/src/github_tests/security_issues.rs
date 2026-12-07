//! Security issues resolved within the operator's time: GitHub issues carrying the operator's
//! security label in each selected repository, timed from `created_at` to `closed_at` (or to the
//! end of the run while still open) against the operator's resolution days.
//!
//! None of the parameters has a default: no published source states an organization's security
//! label, resolution time, audit period, or tracking repositories. Pull requests (entries with a
//! `pull_request` key) are skipped, and issue bodies and comments are never read or recorded.
//! Missing `issues` permission, disabled Issues (`has_issues: false` or HTTP 410), incomplete
//! listings, unset required settings, or zero matching issues on an unconfirmed repository always
//! record insufficient evidence, never a pass.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    evaluate::{Gap, RepositoryFacts, unread},
    rules::SECURITY_ISSUES_RESOLVED,
    run,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

const COLLECTOR_VERSION: &str = "github-settings-collector@1";
const SOURCE: &str = "GitHub REST API";
const SECONDS_PER_DAY: i64 = 86_400;

/// The longest owner GitHub allows: an account name has at most 39 characters.
/// https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication
const OWNER_MAX: usize = 39;
/// The longest repository name GitHub allows: 100 characters.
/// https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository
const NAME_MAX: usize = 100;

/// Whether `name` can be a repository's full name: an owner and a repository name, each of the
/// letters, digits and punctuation GitHub allows in them, within GitHub's lengths, and neither
/// `.` nor `..`.
fn repository_full_name(name: &str) -> bool {
    let allowed = |part: &str, longest: usize| {
        !part.is_empty()
            && part.len() <= longest
            && !matches!(part, "." | "..")
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    matches!(
        name.split_once('/'),
        Some((owner, repository)) if allowed(owner, OWNER_MAX) && allowed(repository, NAME_MAX)
    )
}

/// The GitHub issue label used to track security findings or incidents.
pub const SECURITY_LABEL: Parameter = Parameter {
    key: "security_label",
    label: "Security issue label",
    description: "The GitHub issue label that marks security findings or incidents to track against the resolution time.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Whole days a security issue may remain open before it fails the rule.
pub const RESOLUTION_DAYS: Parameter = Parameter {
    key: "resolution_days",
    label: "Days to resolve a security issue",
    description: "How many days an issue carrying the security label may stay open, from when GitHub opened it until it was closed or the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Audit period lookback window in days (`since` filter for closed issues).
pub const LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Audit period in days",
    description: "How many days back from the run time to include closed security issues in the audit period; open security issues are always checked regardless of age.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Selected repositories where the operator confirmed security findings are tracked as GitHub
/// issues with the security label, allowing zero matching issues in the period to pass.
pub const CONFIRMED_TRACKING_REPOSITORIES: Parameter = Parameter {
    key: "confirmed_issue_tracking_repositories",
    label: "Repositories confirmed to track security issues",
    description: "Full names of repositories where security findings are tracked as GitHub issues with the security label, such as northwind/payments-api. Required for a repository with zero matching issues in the period to pass.",
    kind: Kind::Names,
    default: None,
    valid_name: repository_full_name,
    name_hint: "Repository full name, owner/name",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SECURITY_ISSUES_RESOLVED.id,
    parameters: &[
        SECURITY_LABEL,
        RESOLUTION_DAYS,
        LOOKBACK_DAYS,
        CONFIRMED_TRACKING_REPOSITORIES,
    ],
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: SECURITY_ISSUES_RESOLVED,
    resource_scope: "Every repository selected for the GitHub connection.",
    how_to_fix: "Resolve or close each listed security issue open longer than the days set, and label security issues consistently so the test can find them. Set the security issue label, days to resolve, and audit period on this test's page, and add any repository with zero findings in the period to the confirmed tracking list when security findings are tracked there as GitHub issues. When evidence is insufficient, turn on Issues for the repository and accept the Issues (read) permission for the GitHub App.",
    versions: &[RuleVersion {
        version: SECURITY_ISSUES_RESOLVED.version,
        checks: "Whether Issues is enabled on the repository and every open issue plus every closed issue updated during the audit period carrying the operator's security label, listed through every page with Issues (read). Pull requests are left out, and closed issues already resolved before the audit period began are left out. Each matching issue is timed from created_at to closed_at (when closed) or to the end of the run (when still open) against the operator's resolution days. Only issue number, title, labels, state, state reason, created_at, closed_at and html_url are recorded, never issue bodies or comments.",
        passes_when: "Issues is enabled, every page of both listings was read in full, the security label, resolution days and audit period are set, no matching issue stayed open longer than the resolution days, and either at least one matching issue exists in the period or the operator confirmed this repository tracks security findings as GitHub issues.",
        fails_when: "Issues is enabled, every page of both listings was read in full, the security label, resolution days and audit period are set, and at least one matching issue stayed open longer than the resolution days (still open past the deadline or closed late).",
        insufficient_when: "Issues is turned off for the repository, the GitHub App has not been granted Issues (read), a listing could not be read in full, the security label, resolution days or audit period is not set, or no matching issue exists in the period and this repository is not on the operator's confirmed tracking list.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: SECURITY_ISSUES_RESOLVED.id,
    rule_version: SECURITY_ISSUES_RESOLVED.version,
    judge,
};

/// One GitHub issue carrying only the metadata needed to judge security-issue resolution time.
/// Issue bodies and comments are never read or stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityIssue {
    pub number: u64,
    pub title: String,
    pub labels: Vec<String>,
    pub state: String,
    pub state_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub html_url: Option<String>,
}

fn parse_timestamp(value: &Value) -> Option<DateTime<Utc>> {
    value
        .as_str()
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|parsed| parsed.with_timezone(&Utc))
}

/// Parses one GitHub REST issue object. Entries with a `pull_request` key, missing or invalid
/// required fields, undocumented states, or impossible `closed_at` values return `None`.
/// Issue bodies and comments are ignored and never read.
/// https://docs.github.com/en/rest/issues/issues#list-repository-issues
pub fn parse_issue(record: &Value) -> Option<SecurityIssue> {
    if record.get("pull_request").is_some() {
        return None;
    }
    let number = record
        .get("number")
        .and_then(Value::as_u64)
        .filter(|number| *number > 0)?;
    let title = record
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|title| !title.is_empty())?
        .to_owned();
    let raw_labels = record.get("labels").and_then(Value::as_array)?;
    let mut labels = Vec::with_capacity(raw_labels.len());
    for label in raw_labels {
        let name = match label {
            Value::Object(object) => object.get("name").and_then(Value::as_str)?,
            Value::String(name) => name.as_str(),
            _ => return None,
        };
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        labels.push(trimmed.to_owned());
    }
    let state = match record.get("state").and_then(Value::as_str)? {
        "open" => "open",
        "closed" => "closed",
        _ => return None,
    };
    let state_reason = match record.get("state_reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(reason)) => {
            let trimmed = reason.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return None,
    };
    let created_at = parse_timestamp(record.get("created_at")?)?;
    let closed_at = match (state, record.get("closed_at")) {
        ("open", None | Some(Value::Null)) => None,
        ("open", Some(_)) => return None,
        ("closed", Some(value)) => {
            let closed = parse_timestamp(value)?;
            if closed < created_at {
                return None;
            }
            Some(closed)
        }
        ("closed", None) => return None,
        _ => return None,
    };
    let html_url = match record.get("html_url") {
        None | Some(Value::Null) => None,
        Some(Value::String(url)) => {
            let trimmed = url.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return None,
    };
    Some(SecurityIssue {
        number,
        title,
        labels,
        state: state.to_owned(),
        state_reason,
        created_at,
        closed_at,
        html_url,
    })
}

fn days_duration(days: u16) -> Option<Duration> {
    let seconds = i64::from(days).checked_mul(SECONDS_PER_DAY)?;
    Duration::try_seconds(seconds)
}

fn window_start(reference: DateTime<Utc>, lookback_days: u16) -> Option<DateTime<Utc>> {
    reference.checked_sub_signed(days_duration(lookback_days)?)
}

/// The normalized security issue label and audit period start (`since`) to query GitHub with,
/// when both settings are set. Returns `None` while either is unset so the collector skips the
/// `/issues` calls.
pub fn query_params(
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> Option<(String, DateTime<Utc>)> {
    let label = settings.label(SECURITY_LABEL.key)?;
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lookback = settings.days(LOOKBACK_DAYS.key)?;
    let since = window_start(started_at, lookback)?;
    Some((trimmed.to_owned(), since))
}

/// Whether Issues is enabled on the repository, as the record keeps it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum IssuesFeature {
    Enabled,
    Disabled,
    Unread,
}

/// Opening and closing times of the closed matching issue that stayed open longest.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClosedSpan {
    created_at: DateTime<Utc>,
    closed_at: DateTime<Utc>,
}

/// Compact sufficient inputs the rule judges, recorded for deterministic offline replay without
/// exceeding export size limits regardless of issue volume.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityIssuesInputs {
    repository: String,
    issues_feature: IssuesFeature,
    listed: bool,
    window_from: Option<DateTime<Utc>>,
    matching_count: usize,
    open_count: usize,
    closed_count: usize,
    oldest_open_created_at: Option<DateTime<Utc>>,
    longest_closed: Option<ClosedSpan>,
}

/// Whether `repository` is on `names`; GitHub repository names are compared case-insensitively.
fn repo_listed(names: &[String], repository: &str) -> bool {
    names
        .iter()
        .any(|name| name.eq_ignore_ascii_case(repository))
}

/// Whether an open issue created at `created_at` has remained open longer than `days` by
/// `finished_at`, using checked arithmetic.
fn overdue_open(created_at: DateTime<Utc>, finished_at: DateTime<Utc>, days: u16) -> Option<bool> {
    let deadline = created_at.checked_add_signed(days_duration(days)?)?;
    Some(finished_at > deadline)
}

/// Whether a closed issue stayed open longer than `days` between `created_at` and `closed_at`,
/// using checked arithmetic and refusing impossible `closed_at < created_at`.
fn overdue_closed(created_at: DateTime<Utc>, closed_at: DateTime<Utc>, days: u16) -> Option<bool> {
    if closed_at < created_at {
        return None;
    }
    let deadline = created_at.checked_add_signed(days_duration(days)?)?;
    Some(closed_at > deadline)
}

fn outcome(
    inputs: &SecurityIssuesInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Option<Outcome> {
    if inputs.issues_feature != IssuesFeature::Enabled || !inputs.listed {
        return Some(Outcome::InsufficientEvidence);
    }
    if settings.label(SECURITY_LABEL.key).is_none() || settings.days(LOOKBACK_DAYS.key).is_none() {
        return Some(Outcome::InsufficientEvidence);
    }
    let Some(resolution_days) = settings.days(RESOLUTION_DAYS.key) else {
        return Some(Outcome::InsufficientEvidence);
    };
    let open_late = match inputs.oldest_open_created_at {
        Some(oldest) => overdue_open(oldest, finished_at, resolution_days)?,
        None => false,
    };
    let closed_late = match inputs.longest_closed {
        Some(span) => overdue_closed(span.created_at, span.closed_at, resolution_days)?,
        None => false,
    };
    if open_late || closed_late {
        return Some(Outcome::Failed);
    }
    if inputs.matching_count > 0 {
        return Some(Outcome::Passed);
    }
    let confirmed = settings
        .names(CONFIRMED_TRACKING_REPOSITORIES.key)
        .is_some_and(|names| repo_listed(&names, &inputs.repository));
    Some(if confirmed {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    })
}

/// Replays a recorded check strictly from its recorded inputs and settings, never live settings.
/// Refuses tampered, inconsistent, or overflowing counts and timestamps.
fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    let inputs: SecurityIssuesInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    if !repository_full_name(&inputs.repository) || !judged.settings.conforms(PARAMETERS.parameters)
    {
        return None;
    }
    if inputs.open_count.checked_add(inputs.closed_count) != Some(inputs.matching_count) {
        return None;
    }
    if (inputs.open_count > 0) != inputs.oldest_open_created_at.is_some()
        || (inputs.closed_count > 0) != inputs.longest_closed.is_some()
    {
        return None;
    }
    if inputs.listed {
        if inputs.issues_feature != IssuesFeature::Enabled {
            return None;
        }
        let window_from = inputs.window_from?;
        if window_from > judged.finished_at {
            return None;
        }
        if judged.settings.label(SECURITY_LABEL.key).is_none()
            || judged.settings.days(LOOKBACK_DAYS.key).is_none()
        {
            return None;
        }
        if let Some(span) = inputs.longest_closed
            && (span.closed_at < span.created_at || span.closed_at < window_from)
        {
            return None;
        }
    } else if inputs.matching_count != 0
        || inputs.open_count != 0
        || inputs.closed_count != 0
        || inputs.oldest_open_created_at.is_some()
        || inputs.longest_closed.is_some()
        || inputs.window_from.is_some()
    {
        return None;
    }
    outcome(&inputs, &judged.settings, judged.finished_at)
}

fn valid_issue(issue: &SecurityIssue) -> bool {
    if issue.number == 0 || issue.title.trim().is_empty() {
        return false;
    }
    match issue.state.as_str() {
        "open" => issue.closed_at.is_none(),
        "closed" => issue
            .closed_at
            .is_some_and(|closed| closed >= issue.created_at),
        _ => false,
    }
}

fn has_label(issue: &SecurityIssue, target_label: &str) -> bool {
    issue
        .labels
        .iter()
        .any(|label| label.trim().eq_ignore_ascii_case(target_label))
}

fn in_period(issue: &SecurityIssue, window_from: DateTime<Utc>) -> bool {
    match issue.state.as_str() {
        "open" => true,
        "closed" => issue.closed_at.is_some_and(|closed| closed >= window_from),
        _ => false,
    }
}

fn clean_inline(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn fact(key: String, label: &str, detail: String) -> (String, String, String) {
    (key, label.to_owned(), detail)
}

fn day_text(days: u16) -> String {
    test_settings::value_text(&test_settings::Value::Days { days })
}

fn timestamp_text(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn left_out(count: usize) -> (String, String, String) {
    fact(
        "security-issues-not-listed".to_owned(),
        "Not listed",
        format!("{count} more of the security issues named above are counted and not listed here."),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IssueStanding {
    OverdueOpen,
    OverdueClosed,
    WaitingForResolutionDays,
    OpenWithinSla,
    ClosedWithinSla,
}

impl IssueStanding {
    fn order(self) -> u8 {
        match self {
            Self::OverdueOpen | Self::OverdueClosed => 0,
            Self::WaitingForResolutionDays => 1,
            Self::OpenWithinSla => 2,
            Self::ClosedWithinSla => 3,
        }
    }

    fn is_overdue(self) -> bool {
        matches!(self, Self::OverdueOpen | Self::OverdueClosed)
    }
}

fn issue_detail(
    issue: &SecurityIssue,
    standing: IssueStanding,
    resolution_days: Option<u16>,
) -> String {
    let title = clean_inline(&issue.title);
    let labels = issue
        .labels
        .iter()
        .map(|label| clean_inline(label))
        .collect::<Vec<_>>()
        .join(", ");
    let state = match &issue.state_reason {
        Some(reason) => format!("{} ({})", issue.state, clean_inline(reason)),
        None => issue.state.clone(),
    };
    let closed = match issue.closed_at {
        Some(closed_at) => format!("closed {}", timestamp_text(closed_at)),
        None => "still open".to_owned(),
    };
    let status = match (standing, resolution_days) {
        (IssueStanding::OverdueOpen, Some(days)) => {
            format!("open longer than {}", day_text(days))
        }
        (IssueStanding::OverdueClosed, Some(days)) => {
            format!("closed after {}", day_text(days))
        }
        (IssueStanding::OpenWithinSla, Some(days)) => {
            format!("open within {}", day_text(days))
        }
        (IssueStanding::ClosedWithinSla, Some(days)) => {
            format!("closed within {}", day_text(days))
        }
        _ => format!("waiting for {}", RESOLUTION_DAYS.label),
    };
    let mut parts = vec![
        title,
        format!("labels: [{labels}]"),
        format!("state: {state}"),
        format!("created {}", timestamp_text(issue.created_at)),
        closed,
        status,
    ];
    if let Some(url) = issue
        .html_url
        .as_deref()
        .map(clean_inline)
        .filter(|url| !url.is_empty())
    {
        parts.push(url);
    }
    format!("{}.", parts.join("; "))
}

/// Evaluates the security-issue resolution rule on one repository, recording the settings and
/// compact judged inputs so offline replay reproduces the exact outcome without live settings.
pub fn result(
    workspace: &str,
    target: Target,
    facts: Result<&RepositoryFacts, Gap>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let repository = facts.map_or_else(|_| target.name.clone(), |facts| facts.full_name.clone());
    let security_label = settings
        .label(SECURITY_LABEL.key)
        .map(|label| label.trim().to_owned())
        .filter(|label| !label.is_empty());
    let resolution_days = settings.days(RESOLUTION_DAYS.key);
    let lookback_days = settings.days(LOOKBACK_DAYS.key);
    let confirmed_repos = settings.names(CONFIRMED_TRACKING_REPOSITORIES.key);
    let computed_window = lookback_days
        .and_then(|days| window_start(started_at, days))
        .filter(|start| *start <= finished_at);

    let mut gaps: Vec<Gap> = Vec::new();
    let mut detail: Vec<(String, String, String)> = Vec::new();

    let mut issues_feature = match facts {
        Err(_) => IssuesFeature::Unread,
        Ok(facts) => match (facts.has_issues, &facts.security_issues) {
            (Some(false), _) => IssuesFeature::Disabled,
            (_, Some(Err(gap))) if gap.answer.is_some() => IssuesFeature::Disabled,
            (Some(true), _) | (None, Some(Ok(_))) => IssuesFeature::Enabled,
            (None, _) => IssuesFeature::Unread,
        },
    };

    let mut raw_issues: Option<&[SecurityIssue]> = None;
    match facts {
        Err(gap) => {
            gaps.push(gap);
            detail.push(fact("repository".to_owned(), "Repository", unread(&gap)));
        }
        Ok(facts) => {
            let feature_text = match (issues_feature, &facts.security_issues) {
                (IssuesFeature::Enabled, _) => "Issues is enabled for the repository.".to_owned(),
                (IssuesFeature::Disabled, Some(Err(gap))) if gap.answer.is_some() => unread(gap),
                (IssuesFeature::Disabled, _) => {
                    "Issues is turned off for the repository, so no issue list shows it free of overdue security issues.".to_owned()
                }
                (IssuesFeature::Unread, _) => {
                    "Repository metadata did not report whether Issues is enabled.".to_owned()
                }
            };
            detail.push(fact(
                "repository-issues".to_owned(),
                "Repository issues",
                feature_text,
            ));

            match (issues_feature, &facts.security_issues) {
                (IssuesFeature::Disabled, Some(Err(gap))) if gap.answer.is_some() => {
                    gaps.push(*gap);
                    detail.push(fact(
                        "security-issues".to_owned(),
                        "Security issues",
                        unread(gap),
                    ));
                }
                (IssuesFeature::Disabled, _) => {
                    detail.push(fact(
                        "security-issues".to_owned(),
                        "Security issues",
                        "Not listed: Issues is turned off for the repository.".to_owned(),
                    ));
                }
                (_, Some(Err(gap))) => {
                    gaps.push(*gap);
                    detail.push(fact(
                        "security-issues".to_owned(),
                        "Security issues",
                        unread(gap),
                    ));
                }
                (_, None) => {
                    detail.push(fact(
                        "security-issues".to_owned(),
                        "Security issues",
                        "Not listed: security issue label or audit period is not set.".to_owned(),
                    ));
                }
                (_, Some(Ok(issues))) => {
                    if security_label.is_some() && computed_window.is_some() {
                        raw_issues = Some(issues.as_slice());
                    } else if lookback_days.is_some() && computed_window.is_none() {
                        let gap = Gap::because(CoverageReason::SourceUnavailable);
                        gaps.push(gap);
                        detail.push(fact(
                            "security-issues".to_owned(),
                            "Security issues",
                            unread(&gap),
                        ));
                    } else {
                        detail.push(fact(
                            "security-issues".to_owned(),
                            "Security issues",
                            "Not listed: security issue label or audit period is not set."
                                .to_owned(),
                        ));
                    }
                }
            }
        }
    }

    // Deduplicate, validate, and evaluate matching in-period issues.
    let mut named: Vec<(String, String, String)> = Vec::new();
    let mut inputs = SecurityIssuesInputs {
        repository: repository.clone(),
        issues_feature,
        listed: false,
        window_from: None,
        matching_count: 0,
        open_count: 0,
        closed_count: 0,
        oldest_open_created_at: None,
        longest_closed: None,
    };

    if let (Some(issues), Some(label), Some(window_from)) =
        (raw_issues, security_label.as_deref(), computed_window)
    {
        let mut deduped: BTreeMap<u64, &SecurityIssue> = BTreeMap::new();
        let mut listing_valid = true;
        for issue in issues {
            if !valid_issue(issue) {
                listing_valid = false;
                break;
            }
            deduped
                .entry(issue.number)
                .and_modify(|existing| {
                    if existing.state == "open" && issue.state == "closed" {
                        *existing = issue;
                    }
                })
                .or_insert(issue);
        }

        let mut matching: Vec<(&SecurityIssue, IssueStanding)> = Vec::new();
        let mut open_count: usize = 0;
        let mut closed_count: usize = 0;
        let mut oldest_open: Option<DateTime<Utc>> = None;
        let mut longest_closed: Option<(Duration, ClosedSpan)> = None;

        if listing_valid {
            for issue in deduped.values().copied() {
                if !has_label(issue, label) || !in_period(issue, window_from) {
                    continue;
                }
                let standing = match (issue.state.as_str(), issue.closed_at, resolution_days) {
                    ("open", None, Some(days)) => {
                        match overdue_open(issue.created_at, finished_at, days) {
                            Some(true) => IssueStanding::OverdueOpen,
                            Some(false) => IssueStanding::OpenWithinSla,
                            None => {
                                listing_valid = false;
                                break;
                            }
                        }
                    }
                    ("open", None, None) => IssueStanding::WaitingForResolutionDays,
                    ("closed", Some(closed_at), Some(days)) => {
                        match overdue_closed(issue.created_at, closed_at, days) {
                            Some(true) => IssueStanding::OverdueClosed,
                            Some(false) => IssueStanding::ClosedWithinSla,
                            None => {
                                listing_valid = false;
                                break;
                            }
                        }
                    }
                    ("closed", Some(_), None) => IssueStanding::WaitingForResolutionDays,
                    _ => {
                        listing_valid = false;
                        break;
                    }
                };
                match issue.state.as_str() {
                    "open" => {
                        let Some(next) = open_count.checked_add(1) else {
                            listing_valid = false;
                            break;
                        };
                        open_count = next;
                        oldest_open = Some(match oldest_open {
                            Some(current) => current.min(issue.created_at),
                            None => issue.created_at,
                        });
                    }
                    "closed" => {
                        let Some(closed_at) = issue.closed_at else {
                            listing_valid = false;
                            break;
                        };
                        let Some(next) = closed_count.checked_add(1) else {
                            listing_valid = false;
                            break;
                        };
                        closed_count = next;
                        let elapsed = closed_at.signed_duration_since(issue.created_at);
                        let span = ClosedSpan {
                            created_at: issue.created_at,
                            closed_at,
                        };
                        longest_closed = Some(match longest_closed {
                            Some((best_elapsed, best_span)) if best_elapsed >= elapsed => {
                                (best_elapsed, best_span)
                            }
                            _ => (elapsed, span),
                        });
                    }
                    _ => {
                        listing_valid = false;
                        break;
                    }
                }
                matching.push((issue, standing));
            }
        }

        let matching_count = open_count.checked_add(closed_count);
        let candidate = matching_count.map(|matching_count| SecurityIssuesInputs {
            repository: repository.clone(),
            issues_feature: IssuesFeature::Enabled,
            listed: true,
            window_from: Some(window_from),
            matching_count,
            open_count,
            closed_count,
            oldest_open_created_at: oldest_open,
            longest_closed: longest_closed.map(|(_, span)| span),
        });

        let checked_outcome = candidate
            .as_ref()
            .filter(|_| listing_valid)
            .and_then(|candidate| outcome(candidate, settings, finished_at));

        if let (Some(candidate), Some(_)) = (candidate, checked_outcome) {
            issues_feature = IssuesFeature::Enabled;
            inputs = candidate;
            let overdue_count = matching
                .iter()
                .filter(|(_, standing)| standing.is_overdue())
                .count();
            detail.push(fact(
                "security-issues".to_owned(),
                "Security issues",
                format!(
                    "{} unique repository issues read through every page (pull requests excluded).",
                    deduped.len()
                ),
            ));
            let period_detail = match resolution_days {
                Some(days) => format!(
                    "{} matching issues carrying label \"{}\" in the period since {} ({} open, {} closed, {} overdue past {}).",
                    inputs.matching_count,
                    clean_inline(label),
                    timestamp_text(window_from),
                    inputs.open_count,
                    inputs.closed_count,
                    overdue_count,
                    day_text(days),
                ),
                None => format!(
                    "{} matching issues carrying label \"{}\" in the period since {} ({} open, {} closed); {} is not set.",
                    inputs.matching_count,
                    clean_inline(label),
                    timestamp_text(window_from),
                    inputs.open_count,
                    inputs.closed_count,
                    RESOLUTION_DAYS.label,
                ),
            };
            detail.push(fact(
                "security-issues-period".to_owned(),
                "Security issues in period",
                period_detail,
            ));

            if inputs.matching_count == 0 {
                let tracking_detail = match &confirmed_repos {
                    None => format!(
                        "No issue carrying label \"{}\" was found in the period, and {} is not set.",
                        clean_inline(label),
                        CONFIRMED_TRACKING_REPOSITORIES.label,
                    ),
                    Some(names) if repo_listed(names, &repository) => format!(
                        "No issue carrying label \"{}\" was found in the period; {} is on the confirmed tracking list.",
                        clean_inline(label),
                        repository,
                    ),
                    Some(names) if names.is_empty() => format!(
                        "No issue carrying label \"{}\" was found in the period, and the operator confirmed no repositories track security findings as GitHub issues.",
                        clean_inline(label),
                    ),
                    Some(_) => format!(
                        "No issue carrying label \"{}\" was found in the period, and {} is not on the confirmed tracking list.",
                        clean_inline(label),
                        repository,
                    ),
                };
                detail.push(fact(
                    "issue-tracking-confirmation".to_owned(),
                    "Issue tracking confirmation",
                    tracking_detail,
                ));
            }

            matching.sort_by_key(|(issue, standing)| {
                (standing.order(), issue.created_at, issue.number)
            });
            for (issue, standing) in matching {
                named.push(fact(
                    format!("security-issue-{}", issue.number),
                    &format!("Issue #{}", issue.number),
                    issue_detail(issue, standing, resolution_days),
                ));
            }
        } else {
            let gap = Gap::because(CoverageReason::SourceUnavailable);
            gaps.push(gap);
            detail.push(fact(
                "security-issues".to_owned(),
                "Security issues",
                unread(&gap),
            ));
        }
    }

    let decided = outcome(&inputs, settings, finished_at).unwrap_or(Outcome::InsufficientEvidence);

    let mut waiting: Vec<String> = Vec::new();
    if decided == Outcome::InsufficientEvidence
        && gaps.is_empty()
        && issues_feature != IssuesFeature::Disabled
    {
        if security_label.is_none() {
            waiting.push(format!("{} is not set.", SECURITY_LABEL.label));
        }
        if resolution_days.is_none() {
            waiting.push(format!("{} is not set.", RESOLUTION_DAYS.label));
        }
        if lookback_days.is_none() {
            waiting.push(format!("{} is not set.", LOOKBACK_DAYS.label));
        }
        if waiting.is_empty()
            && inputs.listed
            && inputs.matching_count == 0
            && confirmed_repos.is_none()
        {
            waiting.push(format!(
                "{} is not set, and no matching security issue was found in the period.",
                CONFIRMED_TRACKING_REPOSITORIES.label
            ));
        }
    }

    let coverage = gaps.iter().fold(Coverage::complete(), |coverage, gap| {
        coverage.and(false, gap.reason)
    });
    let observation = |(key, label, detail): (String, String, String)| Observation {
        key,
        label,
        detail,
        source: format!("{SOURCE}, {}", target.name),
        observed_at: finished_at,
    };
    let missing: Vec<Observation> = gaps
        .iter()
        .filter_map(|gap| {
            gap.permission.map(|permission| {
                observation((
                    format!("{}{permission}", run::MISSING_PERMISSION_KEY),
                    "Permission to accept".to_owned(),
                    permission.to_owned(),
                ))
            })
        })
        .collect();
    let judged = serde_json::to_value(&inputs).unwrap_or_default();

    let keeping = |kept: usize| {
        let mut observations: Vec<Observation> = detail
            .iter()
            .cloned()
            .chain(named[..kept].iter().cloned())
            .map(&observation)
            .collect();
        if kept < named.len() {
            observations.push(observation(left_out(named.len() - kept)));
        }
        observations.extend(missing.iter().cloned());
        let mut result = CheckResult::new(
            Collection {
                rule: SECURITY_ISSUES_RESOLVED,
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: inputs.window_from,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                target: target.clone(),
                coverage: coverage.clone(),
            },
            decided,
            observations,
            format!("{} on {}.", SECURITY_ISSUES_RESOLVED.title, target.name),
        );
        if !waiting.is_empty() {
            result = result.undecided(vec![Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: format!(
                    "The verdict depends on it: {} Set it on this test's page.",
                    waiting.join(" ")
                ),
                source: "Open Compliance test settings".to_owned(),
                observed_at: finished_at,
            }]);
        }
        result
            .with_judged(judged.clone())
            .with_settings(settings.clone())
    };
    run::fitting(workspace, named.len(), keeping)
}
