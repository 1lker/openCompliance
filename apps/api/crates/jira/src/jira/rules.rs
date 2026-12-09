//! Jira Cloud and Jira Service Management change and access approval rule as pure functions of
//! what one run read.
//!
//! A stored receipt carries every normalized ticket input (metadata, status transitions, JSM
//! approval records, and sanitized linked pull request URLs — never descriptions, comments, or
//! credentials) and the operator parameters used. Each recorded check also carries its operator
//! settings and compact judged counts (`JudgedInputs`), so both [`Receipt::replay`] and
//! `connector_contract::portable::verify_judged` reproduce the verdict offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
        settle,
    },
    limits,
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings,
    },
};

/// Schema version recorded on [`Receipt`].
pub const SCHEMA_VERSION: u32 = 1;

/// Read issues, status changelogs, and remote pull request links in Jira Cloud.
pub const WORK_SCOPE: &str = "read:jira-work";
/// Read Jira Service Management approval records on customer requests.
pub const SERVICEDESK_SCOPE: &str = "read:servicedesk-request";
/// Read requester and approver account identities (`accountId`, `displayName`).
pub const USER_SCOPE: &str = "read:jira-user";
/// Every Atlassian scope the connector uses; strictly read-only.
pub const SCOPES: [&str; 3] = [WORK_SCOPE, SERVICEDESK_SCOPE, USER_SCOPE];

pub const RULE_ID: &str = "jira.change-and-access-approvals";
pub const RULE_VERSION: &str = "jira.change-and-access-approvals@1";
pub const SOURCE: &str = "Jira Cloud and Jira Service Management API";
pub const COLLECTOR_VERSION: &str = "jira-collector@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Jira,
    permissions: &SCOPES,
    check_prefix: "jira-change-and-access-approvals",
    record_addressed: true,
    title: "Jira Cloud change and access request approvals",
    statement: "Each sampled change or access request in Jira Cloud and Jira Service Management has an approval by someone other than the requester before its implemented status.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Implemented change and access request tickets in the operator-configured Jira Cloud projects within the audit period.",
    how_to_fix: "Require a Jira Service Management approval step before tickets transition to an implemented status, and ensure someone other than the ticket requester approves the change before implementation. When evidence is insufficient, grant the read-only Jira scopes (read:jira-work, read:servicedesk-request, read:jira-user), confirm Browse projects and issue security level access, verify the projects use Jira Service Management approvals, configure this test's settings, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists issues in the configured Jira Cloud projects (GET /rest/api/3/search/jql), reads status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records (GET /rest/servicedeskapi/request/{key}/approval), and reads linked pull requests (GET /rest/api/3/issue/{key}/remotelink). Verifies that each ticket implemented within the audit period has a completed approval by an account other than the requester before its implemented status.",
        passes_when: "All required settings are configured, every listing, changelog, approval, and remote link read completed in full, at least one implemented ticket was sampled in the audit period, and every sampled ticket has an independent Jira Service Management approval completed at or before implementation.",
        fails_when: "At least one sampled ticket was self-approved by its requester, implemented without a completed approval (no approval recorded, pending, or declined), or approved only after reaching an implemented status.",
        insufficient_when: "Required test settings are unset or invalid, the token is unreadable or refused (HTTP 401), a read scope is missing (HTTP 403), Jira rate-limits requests (HTTP 429) or is unavailable, pagination is incomplete or inconsistent, a ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero implemented tickets were sampled in the audit period.",
    }],
};

/// Validates a Jira project key: starts with an ASCII letter followed by ASCII letters, digits, or
/// underscores, bounded by `limits::EXTERNAL_CODE_MAX` (64).
pub fn valid_project_key(value: &str) -> bool {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= limits::EXTERNAL_CODE_MAX
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Jira project keys containing change and access requests. Starts unset.
pub const PROJECT_KEYS: Parameter = Parameter {
    key: "project_keys",
    label: "Jira project keys",
    description: "Jira Cloud project keys holding change and access requests to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_project_key,
    name_hint: "Jira project key (for example CHG or IT)",
    ignore_case: true,
};

/// Validates a Jira issue type or workflow status name: admits non-empty printable names without
/// control characters or Unicode line/paragraph separators (`U+2028`, `U+2029`).
pub fn valid_jira_name(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && test_settings::any_name(value)
        && !value
            .chars()
            .any(|ch| matches!(ch, '\u{2028}' | '\u{2029}'))
}

/// Issue types treated as change or access requests. Starts unset; confirming empty includes all
/// issue types in the configured projects.
pub const ISSUE_TYPES: Parameter = Parameter {
    key: "issue_types",
    label: "Change and access issue types",
    description: "Jira issue type names to sample; confirm none to include every issue type in the configured projects.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira issue type name (for example Change or Access Request)",
    ignore_case: true,
};

/// Workflow statuses representing implementation of a change or access request. Starts unset.
pub const IMPLEMENTED_STATUSES: Parameter = Parameter {
    key: "implemented_statuses",
    label: "Implemented statuses",
    description: "Jira workflow status names that mark a change or access request as implemented.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Done or Implemented)",
    ignore_case: true,
};

/// Audit period in whole positive days (`1..=MAX_DAYS`). Starts unset.
pub const LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Audit period in days",
    description: "Whole number of days back from the run time to sample implemented change and access requests.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// All operator parameters of the Jira Cloud change and access approval rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        PROJECT_KEYS,
        ISSUE_TYPES,
        IMPLEMENTED_STATUSES,
        LOOKBACK_DAYS,
    ],
};

/// Explicit numeric bounds for `lookback_days` (`1..=MAX_DAYS`).
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: LOOKBACK_DAYS.key,
    input: ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds {
            min: 1,
            max: Some(MAX_DAYS as u32),
        }),
        options: &[],
    },
}];

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_tickets,
};

/// Why a Jira Cloud or Jira Service Management API call did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraSourceError)]
pub enum SourceError {
    /// HTTP 401: invalid, expired, or revoked token. Never classified as `MissingPermission`.
    Authentication,
    /// HTTP 403: token lacks a required read scope (`read:jira-work`, `read:servicedesk-request`,
    /// or `read:jira-user`).
    ScopeDenied,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A paginated response had missing/contradictory completion flags, a repeated token,
    /// non-advancing offset, `size != values.len()`, deadline expiry, or a later-page error.
    PaginationGap,
    /// Network error, timeout, 404 on listing, or 5xx from Atlassian.
    Unavailable,
    /// Malformed JSON, oversized body, missing required fields, or unknown `finalDecision`.
    InvalidResponse,
}

/// Maps a Jira API error to a contract [`CoverageReason`]. HTTP 401 (`Authentication`) maps to
/// `SourceUnavailable` and is never classified as `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication | SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Normalized operator parameters for [`PARAMETERS`]. All parameters start unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraParameters)]
pub struct Parameters {
    /// Normalized lowercase Jira project keys (`None` while unset).
    #[schema(required = true)]
    pub project_keys: Option<Vec<String>>,
    /// Normalized lowercase issue type names (`None` while unset; `Some([])` includes all types).
    #[schema(required = true)]
    pub issue_types: Option<Vec<String>>,
    /// Normalized lowercase implemented workflow statuses (`None` while unset).
    #[schema(required = true)]
    pub implemented_statuses: Option<Vec<String>>,
    /// Audit period in positive whole days (`1..=65535`); null while unset.
    #[schema(required = true)]
    pub lookback_days: Option<u32>,
}

fn normalize_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalize_token(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let project_keys = settings
            .names(PROJECT_KEYS.key)
            .map(|names| normalize_names(&names));
        let issue_types = settings
            .names(ISSUE_TYPES.key)
            .map(|names| normalize_names(&names));
        let implemented_statuses = settings
            .names(IMPLEMENTED_STATUSES.key)
            .map(|names| normalize_names(&names));
        let lookback_days = settings
            .days(LOOKBACK_DAYS.key)
            .filter(|&days| days >= 1)
            .map(u32::from);
        Self {
            project_keys,
            issue_types,
            implemented_statuses,
            lookback_days,
        }
    }

    /// Returns an equivalent `Parameters` with all name lists trimmed, lowercased, sorted, and
    /// deduplicated, and `lookback_days` clamped to valid positive `u16` range.
    pub fn normalized(&self) -> Self {
        Self {
            project_keys: self.project_keys.as_deref().map(normalize_names),
            issue_types: self.issue_types.as_deref().map(normalize_names),
            implemented_statuses: self.implemented_statuses.as_deref().map(normalize_names),
            lookback_days: self
                .lookback_days
                .filter(|&days| days >= 1 && days <= u32::from(MAX_DAYS)),
        }
    }

    /// Parameter keys that are unset or invalid and block deciding.
    pub fn blocking_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        let project_keys_ok = self
            .project_keys
            .as_deref()
            .is_some_and(|keys| !keys.is_empty() && keys.iter().all(|k| valid_project_key(k)));
        if !project_keys_ok {
            missing.push(PROJECT_KEYS.key);
        }
        let issue_types_ok = self
            .issue_types
            .as_deref()
            .is_some_and(|types| types.iter().all(|item| valid_jira_name(item)));
        if !issue_types_ok {
            missing.push(ISSUE_TYPES.key);
        }
        let statuses_ok = self
            .implemented_statuses
            .as_deref()
            .is_some_and(|statuses| {
                !statuses.is_empty() && statuses.iter().all(|status| valid_jira_name(status))
            });
        if !statuses_ok {
            missing.push(IMPLEMENTED_STATUSES.key);
        }
        if self
            .lookback_days
            .is_none_or(|days| days == 0 || days > u32::from(MAX_DAYS))
        {
            missing.push(LOOKBACK_DAYS.key);
        }
        missing
    }

    /// Whether a completed collection run under `self` collected every upstream scope required by
    /// `requested` (so replaying the stored receipt under `requested` cannot silently skip a newly
    /// added project, issue type, implemented status, or wider audit window).
    pub fn covers(&self, requested: &Self) -> bool {
        let stored = self.normalized();
        let req = requested.normalized();
        if !stored.blocking_keys().is_empty() || !req.blocking_keys().is_empty() {
            return false;
        }
        let stored_projects: BTreeSet<&str> = stored
            .project_keys
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        if !req
            .project_keys
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .all(|key| stored_projects.contains(key.as_str()))
        {
            return false;
        }
        let stored_types = stored.issue_types.as_deref().unwrap_or(&[]);
        let req_types = req.issue_types.as_deref().unwrap_or(&[]);
        if !stored_types.is_empty() {
            if req_types.is_empty() {
                return false;
            }
            let stored_type_set: BTreeSet<&str> = stored_types.iter().map(String::as_str).collect();
            if !req_types
                .iter()
                .all(|item| stored_type_set.contains(item.as_str()))
            {
                return false;
            }
        }
        let stored_statuses: BTreeSet<&str> = stored
            .implemented_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        if !req
            .implemented_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .all(|status| stored_statuses.contains(status.as_str()))
        {
            return false;
        }
        matches!(
            (stored.lookback_days, req.lookback_days),
            (Some(stored_days), Some(req_days)) if req_days <= stored_days
        )
    }
}

/// An Atlassian user account identity (immutable `accountId` plus display name).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraActor)]
pub struct Actor {
    pub account_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
}

/// One status transition read from `GET /rest/api/3/issue/{key}/changelog`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraStatusTransition)]
pub struct StatusTransition {
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub from_status: Option<String>,
    #[schema(required = true)]
    pub to_status: Option<String>,
    #[schema(required = true)]
    pub author: Option<Actor>,
}

/// Sanitized HTTPS link to a pull or merge request read from `/remotelink`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraLinkedPullRequest)]
pub struct LinkedPullRequest {
    pub url: String,
    #[schema(required = true)]
    pub title: Option<String>,
}

/// Normalized Jira Service Management approval decision value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Declined,
    Pending,
}

/// One approver entry on a Jira Service Management approval record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproverEntry {
    pub actor: Option<Actor>,
    pub decision: Option<ApprovalDecision>,
}

/// One Jira Service Management approval record from `GET /rest/servicedeskapi/request/{key}/approval`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalRecord {
    pub id: Option<String>,
    pub name: Option<String>,
    pub final_decision: ApprovalDecision,
    pub created_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub approvers: Vec<ApproverEntry>,
}

/// Result of reading one ticket's status changelog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangelogFetch {
    Ok { transitions: Vec<StatusTransition> },
    Error { error: SourceError },
}

/// Result of reading one ticket's JSM approval records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalFetch {
    NotRequested,
    Ok { records: Vec<ApprovalRecord> },
    NotServiceDeskRequest,
    Error { error: SourceError },
}

/// Result of reading one ticket's remote pull request links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteLinksFetch {
    NotRequested,
    Ok { links: Vec<LinkedPullRequest> },
    Error { error: SourceError },
}

/// Everything read for one Jira issue (metadata only; never descriptions, comments, or secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedTicket {
    pub issue_id: String,
    pub key: String,
    pub project_key: String,
    pub issue_type: String,
    pub title: String,
    pub current_status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub requester: Option<Actor>,
    pub changelog: ChangelogFetch,
    pub approvals: ApprovalFetch,
    pub remote_links: RemoteLinksFetch,
}

/// Everything one run read from Jira Cloud and JSM. Stored in `jira_runs.receipt` for offline
/// replay. Never contains tokens, headers, descriptions, or comments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    /// True once at least one request was issued to Jira Cloud; false when skipped before calling
    /// Jira (for example when required test settings were unset or the token file was unreadable).
    pub queried: bool,
    pub listing_error: Option<SourceError>,
    /// Atlassian scopes explicitly refused with HTTP 403 during this run.
    pub missing_scopes: Vec<String>,
    pub tickets: Vec<ObservedTicket>,
}

/// Outcome of a Jira approval check run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// What the rule established for one sampled ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraTicketStanding)]
pub enum TicketStanding {
    /// Approved by an account other than the requester at or before implementation.
    Approved,
    /// Approved by the requester (either before or after implementation).
    SelfApproved,
    /// Readable JSM request with no completed approval (empty list, pending, or declined).
    Unapproved,
    /// Approved by an independent approver only after implementation.
    ApprovedAfterImplementation,
    /// JSM `/approval` endpoint returned HTTP 404 (non-JSM project or plan without approvals).
    ApprovalRecordUnavailable,
    /// Status transition changelog could not be read in full or had a timestamp anomaly.
    UnreadableHistory,
    /// JSM approval endpoint failed with 401/403/429/5xx, pagination gap, or unknown decision.
    UnreadableApproval,
    /// Requester `accountId` is missing or empty, so separation of duties cannot be verified.
    MissingRequester,
    /// An approved JSM record lacks a completion timestamp or approving `accountId`.
    ApproverIdentityMissing,
}

impl TicketStanding {
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::SelfApproved | Self::Unapproved | Self::ApprovedAfterImplementation
        )
    }

    pub fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::ApprovalRecordUnavailable
                | Self::UnreadableHistory
                | Self::UnreadableApproval
                | Self::MissingRequester
                | Self::ApproverIdentityMissing
        )
    }
}

/// Per-ticket evaluation result stored in the receipt and returned by `GET /api/connectors/jira`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraTicketResult)]
pub struct TicketResult {
    pub key: String,
    pub issue_id: String,
    pub project_key: String,
    pub issue_type: String,
    pub title: String,
    pub current_status: String,
    #[schema(required = true)]
    pub requester: Option<Actor>,
    #[schema(required = true)]
    pub approver: Option<Actor>,
    #[schema(required = true)]
    pub approval_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub implemented_at: Option<DateTime<Utc>>,
    pub transitions: Vec<StatusTransition>,
    pub linked_pull_requests: Vec<LinkedPullRequest>,
    pub standing: TicketStanding,
    pub reason: String,
}

/// Full assessment stored in the receipt and returned on the Jira connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Parameter keys of unset or invalid settings blocking deciding.
    pub missing_parameters: Vec<String>,
    pub sampled_tickets: u32,
    pub approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_implementation: u32,
    pub undecided: u32,
    pub tickets: Vec<TicketResult>,
    /// Sorted keys of sampled tickets that failed approval checks.
    pub tickets_without_approval: Vec<String>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any ticket volume while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub sampled_tickets: u32,
    pub approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_implementation: u32,
    pub undecided: u32,
}

impl JudgedInputs {
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.sampled_tickets == 0
                && self.approved == 0
                && self.self_approved == 0
                && self.unapproved == 0
                && self.approved_after_implementation == 0
                && self.undecided == 0;
        }
        let Some(sum) = self
            .approved
            .checked_add(self.self_approved)
            .and_then(|n| n.checked_add(self.unapproved))
            .and_then(|n| n.checked_add(self.approved_after_implementation))
            .and_then(|n| n.checked_add(self.undecided))
        else {
            return false;
        };
        sum == self.sampled_tickets
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized settings.
    pub fn outcome(&self, parameters: &Parameters) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        let normalized = parameters.normalized();
        if !normalized.blocking_keys().is_empty() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.self_approved > 0 || self.unapproved > 0 || self.approved_after_implementation > 0 {
            return Some(ContractOutcome::Failed);
        }
        if self.undecided > 0 || self.sampled_tickets == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

/// Why offline replay of a stored [`Receipt`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// Receipt carries an unsupported `schema_version`, `rule_id`, or `rule_version`.
    UnsupportedVersion,
    /// Ticket counts or timestamp arithmetic overflowed.
    CountOverflow,
    /// Re-evaluated assessment or outcome diverged from the stored receipt.
    Diverged,
}

/// Derives connection health from one Jira run. HTTP 401 (`Authentication`) and unreadable token
/// files always record `HealthState::Revoked` with `reason: None` — never `MissingPermission`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if matches!(
        failure,
        Some(Failure::TokenUnreadable | Failure::TokenRefused)
    ) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }

    let mut errors = Vec::new();
    if let Some(error) = inputs.listing_error {
        errors.push(error);
    }
    let mut has_not_service_desk = false;
    for ticket in &inputs.tickets {
        if let ChangelogFetch::Error { error } = ticket.changelog {
            errors.push(error);
        }
        match ticket.approvals {
            ApprovalFetch::Error { error } => errors.push(error),
            ApprovalFetch::NotServiceDeskRequest => has_not_service_desk = true,
            ApprovalFetch::NotRequested | ApprovalFetch::Ok { .. } => {}
        }
        if let RemoteLinksFetch::Error { error } = ticket.remote_links {
            errors.push(error);
        }
    }

    if errors.contains(&SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&SourceError::ScopeDenied) || !inputs.missing_scopes.is_empty() {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if failure == Some(Failure::RateLimited) || errors.contains(&SourceError::RateLimited) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        };
    }
    if errors.contains(&SourceError::PaginationGap) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::PaginationGap),
        };
    }
    if failure == Some(Failure::Unavailable) || !errors.is_empty() || has_not_service_desk {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    if !inputs.queried {
        return HealthChange {
            state: HealthState::Configured,
            reason: None,
        };
    }
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Returns true when the chronologically earliest status transition(s) start from an implemented
/// status without an entering transition from a non-implemented status at that same timestamp,
/// proving the ticket was created directly in an implemented status.
fn created_in_implemented_status(
    transitions: &[StatusTransition],
    implemented_statuses: &BTreeSet<String>,
) -> bool {
    let Some(earliest_at) = transitions.iter().map(|t| t.created_at).min() else {
        return false;
    };
    let earliest_from_impl = transitions.iter().any(|t| {
        t.created_at == earliest_at
            && t.from_status
                .as_deref()
                .is_some_and(|status| implemented_statuses.contains(&normalize_token(status)))
    });
    let entered_from_non_impl = transitions.iter().any(|t| {
        t.created_at == earliest_at
            && t.to_status
                .as_deref()
                .is_some_and(|status| implemented_statuses.contains(&normalize_token(status)))
            && t.from_status
                .as_deref()
                .is_none_or(|status| !implemented_statuses.contains(&normalize_token(status)))
    });
    earliest_from_impl && !entered_from_non_impl
}

/// Finds when a ticket first entered one of `implemented_statuses` from its complete status
/// transitions, returning `created_at` when the ticket was created directly in an implemented
/// status (whether it stayed there or later moved out and back).
pub(crate) fn determine_implemented_at(
    transitions: &[StatusTransition],
    current_status: &str,
    created_at: Option<DateTime<Utc>>,
    implemented_statuses: &BTreeSet<String>,
) -> Option<DateTime<Utc>> {
    if created_in_implemented_status(transitions, implemented_statuses) {
        return created_at;
    }
    let mut earliest: Option<DateTime<Utc>> = None;
    for transition in transitions {
        if let Some(to_status) = transition.to_status.as_deref()
            && implemented_statuses.contains(&normalize_token(to_status))
        {
            earliest = Some(match earliest {
                Some(current) => current.min(transition.created_at),
                None => transition.created_at,
            });
        }
    }
    if earliest.is_some() {
        return earliest;
    }
    if implemented_statuses.contains(&normalize_token(current_status)) {
        return created_at;
    }
    None
}

fn has_implemented_status_or_transition(
    transitions: &[StatusTransition],
    current_status: &str,
    implemented_statuses: &BTreeSet<String>,
) -> bool {
    created_in_implemented_status(transitions, implemented_statuses)
        || transitions.iter().any(|transition| {
            transition
                .to_status
                .as_deref()
                .is_some_and(|status| implemented_statuses.contains(&normalize_token(status)))
        })
        || implemented_statuses.contains(&normalize_token(current_status))
}

fn deduplicated_tickets(tickets: &[ObservedTicket]) -> Vec<&ObservedTicket> {
    let mut by_id: BTreeMap<&str, &ObservedTicket> = BTreeMap::new();
    for ticket in tickets {
        let id_key = if ticket.issue_id.trim().is_empty() {
            ticket.key.as_str()
        } else {
            ticket.issue_id.as_str()
        };
        by_id.insert(id_key, ticket);
    }
    let mut list: Vec<&ObservedTicket> = by_id.into_values().collect();
    list.sort_by(|a, b| (&a.key, &a.issue_id).cmp(&(&b.key, &b.issue_id)));
    list
}

fn approved_actors(record: &ApprovalRecord) -> Vec<&Actor> {
    record
        .approvers
        .iter()
        .filter(|entry| entry.decision == Some(ApprovalDecision::Approved))
        .filter_map(|entry| entry.actor.as_ref())
        .filter(|actor| !actor.account_id.trim().is_empty())
        .collect()
}

fn evaluate_jsm_approvals(
    records: &[ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
) -> (TicketStanding, Option<Actor>, Option<DateTime<Utc>>, String) {
    let approved_records: Vec<&ApprovalRecord> = records
        .iter()
        .filter(|record| record.final_decision == ApprovalDecision::Approved)
        .collect();

    // 1. Valid independent approval at or before implementation.
    let mut independent_before: Vec<(DateTime<Utc>, &Actor)> = Vec::new();
    for record in &approved_records {
        if let Some(completed_at) = record.completed_at
            && completed_at <= implemented_at
        {
            for actor in approved_actors(record) {
                if actor.account_id.trim() != requester_id {
                    independent_before.push((completed_at, actor));
                }
            }
        }
    }
    independent_before.sort_by(|a, b| (a.0, &a.1.account_id).cmp(&(b.0, &b.1.account_id)));
    if let Some((completed_at, actor)) = independent_before.first() {
        return (
            TicketStanding::Approved,
            Some((*actor).clone()),
            Some(*completed_at),
            "Approved in Jira Service Management by someone other than the requester before implementation."
                .to_owned(),
        );
    }

    // 2. Pre-implementation self-approved.
    let mut self_before: Vec<(DateTime<Utc>, &Actor)> = Vec::new();
    for record in &approved_records {
        if let Some(completed_at) = record.completed_at
            && completed_at <= implemented_at
        {
            for actor in approved_actors(record) {
                if actor.account_id.trim() == requester_id {
                    self_before.push((completed_at, actor));
                }
            }
        }
    }
    self_before.sort_by(|a, b| (a.0, &a.1.account_id).cmp(&(b.0, &b.1.account_id)));
    if let Some((completed_at, actor)) = self_before.first() {
        return (
            TicketStanding::SelfApproved,
            Some((*actor).clone()),
            Some(*completed_at),
            "Self-approved by the ticket requester before implementation; an independent approver is required."
                .to_owned(),
        );
    }

    // 3. Missing completion timestamp or approver identity on an approved record.
    if approved_records
        .iter()
        .any(|record| record.completed_at.is_none() || approved_actors(record).is_empty())
    {
        return (
            TicketStanding::ApproverIdentityMissing,
            None,
            None,
            "A Jira Service Management approval record has finalDecision=approved but lacks a completion timestamp or approving accountId."
                .to_owned(),
        );
    }

    // 4 & 5. Approved only after implementation (self-approved vs independent).
    let mut post_impl_records: Vec<(DateTime<Utc>, Vec<&Actor>)> = Vec::new();
    for record in &approved_records {
        if let Some(completed_at) = record.completed_at
            && completed_at > implemented_at
        {
            post_impl_records.push((completed_at, approved_actors(record)));
        }
    }
    if !post_impl_records.is_empty() {
        post_impl_records.sort_by_key(|(completed_at, _)| *completed_at);
        let all_self = post_impl_records.iter().all(|(_, actors)| {
            !actors.is_empty()
                && actors
                    .iter()
                    .all(|actor| actor.account_id.trim() == requester_id)
        });
        if all_self {
            let (completed_at, actors) = &post_impl_records[0];
            return (
                TicketStanding::SelfApproved,
                actors.first().map(|actor| (*actor).clone()),
                Some(*completed_at),
                "Self-approved by the ticket requester after implementation; independent pre-implementation approval is required."
                    .to_owned(),
            );
        }
        let mut independent_after: Vec<(DateTime<Utc>, &Actor)> = Vec::new();
        for (completed_at, actors) in &post_impl_records {
            for actor in actors {
                if actor.account_id.trim() != requester_id {
                    independent_after.push((*completed_at, *actor));
                }
            }
        }
        independent_after.sort_by(|a, b| (a.0, &a.1.account_id).cmp(&(b.0, &b.1.account_id)));
        let (completed_at, actor) = independent_after[0];
        return (
            TicketStanding::ApprovedAfterImplementation,
            Some(actor.clone()),
            Some(completed_at),
            "Approved by an independent approver only after the ticket reached an implemented status."
                .to_owned(),
        );
    }

    // 6. Unapproved: empty list, pending, or declined.
    let has_declined = records
        .iter()
        .any(|record| record.final_decision == ApprovalDecision::Declined);
    let has_pending = records
        .iter()
        .any(|record| record.final_decision == ApprovalDecision::Pending);
    let reason = if has_declined {
        "The Jira Service Management approval for this ticket was declined before implementation."
            .to_owned()
    } else if has_pending {
        "The Jira Service Management approval for this ticket is still pending after implementation."
            .to_owned()
    } else {
        "No Jira Service Management approval was recorded before implementation.".to_owned()
    };
    (TicketStanding::Unapproved, None, None, reason)
}

fn approval_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            "Jira Cloud refused the token (HTTP 401) while reading JSM approvals.".to_owned()
        }
        SourceError::ScopeDenied => {
            "Jira Cloud returned HTTP 403 while reading JSM approvals; grant read:servicedesk-request."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Jira Cloud rate-limited (HTTP 429) the JSM approval request beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "JSM approval pagination stopped early or returned inconsistent page metadata."
                .to_owned()
        }
        SourceError::InvalidResponse => {
            "JSM approval response was unreadable or carried an unrecognized finalDecision."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Jira Service Management could not be reached while reading approval records."
                .to_owned()
        }
    }
}

fn changelog_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            "Jira Cloud refused the token (HTTP 401) while reading issue status history.".to_owned()
        }
        SourceError::ScopeDenied => {
            "Jira Cloud returned HTTP 403 while reading issue status history; grant read:jira-work."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Jira Cloud rate-limited (HTTP 429) the issue changelog request beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "Issue changelog pagination stopped early or returned inconsistent totals.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Issue changelog response was malformed or carried an unreadable status timestamp."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Jira Cloud could not be reached while reading issue status history.".to_owned()
        }
    }
}

fn apply_remote_links(
    remote_links: &RemoteLinksFetch,
    coverage: Coverage,
) -> (Vec<LinkedPullRequest>, Coverage) {
    match remote_links {
        RemoteLinksFetch::Ok { links } => (links.clone(), coverage),
        RemoteLinksFetch::NotRequested => (Vec::new(), coverage),
        RemoteLinksFetch::Error { error } => {
            (Vec::new(), coverage.and(true, coverage_reason(*error)))
        }
    }
}

fn checked_inc(counter: &mut u32) -> Result<(), ReplayError> {
    *counter = counter.checked_add(1).ok_or(ReplayError::CountOverflow)?;
    Ok(())
}

fn evaluate_checked(
    inputs: &Inputs,
    parameters: &Parameters,
) -> Result<(Assessment, JudgedInputs), ReplayError> {
    let normalized = parameters.normalized();
    let missing_parameters: Vec<String> = normalized
        .blocking_keys()
        .into_iter()
        .map(str::to_owned)
        .collect();

    if !missing_parameters.is_empty() {
        let observed_any = !inputs.tickets.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(error) = inputs.listing_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        return Ok((
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters,
                sampled_tickets: 0,
                approved: 0,
                self_approved: 0,
                unapproved: 0,
                approved_after_implementation: 0,
                undecided: 0,
                tickets: Vec::new(),
                tickets_without_approval: Vec::new(),
            },
            JudgedInputs::default(),
        ));
    }

    if let Some(error) = inputs.listing_error
        && inputs.tickets.is_empty()
    {
        let coverage = Coverage::interrupted(false, coverage_reason(error));
        return Ok((
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters: Vec::new(),
                sampled_tickets: 0,
                approved: 0,
                self_approved: 0,
                unapproved: 0,
                approved_after_implementation: 0,
                undecided: 0,
                tickets: Vec::new(),
                tickets_without_approval: Vec::new(),
            },
            JudgedInputs::default(),
        ));
    }

    let lookback_days = normalized.lookback_days.ok_or(ReplayError::CountOverflow)?;
    let window = Duration::try_days(i64::from(lookback_days)).ok_or(ReplayError::CountOverflow)?;
    let window_start = inputs
        .observed_at
        .checked_sub_signed(window)
        .ok_or(ReplayError::CountOverflow)?;

    let project_set: BTreeSet<String> = normalized
        .project_keys
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let type_set: BTreeSet<String> = normalized
        .issue_types
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let implemented_set: BTreeSet<String> = normalized
        .implemented_statuses
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();

    let mut coverage = match inputs.listing_error {
        Some(error) => Coverage::interrupted(true, coverage_reason(error)),
        None => Coverage::complete(),
    };

    let mut judged = JudgedInputs {
        judged: true,
        ..JudgedInputs::default()
    };
    let mut ticket_results: Vec<TicketResult> = Vec::new();
    let mut tickets_without_approval: Vec<String> = Vec::new();

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !project_set.contains(&normalize_token(&ticket.project_key)) {
            continue;
        }
        if !type_set.is_empty() && !type_set.contains(&normalize_token(&ticket.issue_type)) {
            continue;
        }

        let transitions = match &ticket.changelog {
            ChangelogFetch::Ok { transitions } => {
                let mut sorted = transitions.clone();
                sorted.sort_by(|a, b| {
                    (a.created_at, &a.from_status, &a.to_status).cmp(&(
                        b.created_at,
                        &b.from_status,
                        &b.to_status,
                    ))
                });
                sorted
            }
            ChangelogFetch::Error { error } => {
                let (linked_pull_requests, next) =
                    apply_remote_links(&ticket.remote_links, coverage);
                coverage = next.and(true, coverage_reason(*error));
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
                ticket_results.push(TicketResult {
                    key: ticket.key.clone(),
                    issue_id: ticket.issue_id.clone(),
                    project_key: ticket.project_key.clone(),
                    issue_type: ticket.issue_type.clone(),
                    title: ticket.title.clone(),
                    current_status: ticket.current_status.clone(),
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    transitions: Vec::new(),
                    linked_pull_requests,
                    standing: TicketStanding::UnreadableHistory,
                    reason: changelog_error_reason(*error),
                });
                continue;
            }
        };

        if !has_implemented_status_or_transition(
            &transitions,
            &ticket.current_status,
            &implemented_set,
        ) {
            continue;
        }

        let Some(implemented_at) = determine_implemented_at(
            &transitions,
            &ticket.current_status,
            ticket.created_at,
            &implemented_set,
        ) else {
            let (linked_pull_requests, next) = apply_remote_links(&ticket.remote_links, coverage);
            coverage = next.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: "Ticket is in an implemented status but lacks both a status transition and a readable created timestamp."
                    .to_owned(),
            });
            continue;
        };

        if implemented_at < window_start {
            continue;
        }
        let (linked_pull_requests, next) = apply_remote_links(&ticket.remote_links, coverage);
        coverage = next;
        if implemented_at > inputs.observed_at {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(implemented_at),
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: "Ticket implementation timestamp is after the run observation time (clock anomaly)."
                    .to_owned(),
            });
            continue;
        }

        checked_inc(&mut judged.sampled_tickets)?;

        let requester_id = ticket
            .requester
            .as_ref()
            .map(|actor| actor.account_id.trim())
            .filter(|id| !id.is_empty());

        let Some(requester_id) = requester_id else {
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(implemented_at),
                transitions,
                linked_pull_requests,
                standing: TicketStanding::MissingRequester,
                reason: "Ticket lacks a requester accountId (reporter or creator), so separation of duties cannot be verified."
                    .to_owned(),
            });
            continue;
        };

        let (standing, approver, approval_at, reason) = match &ticket.approvals {
            ApprovalFetch::Ok { records } => {
                evaluate_jsm_approvals(records, requester_id, implemented_at)
            }
            ApprovalFetch::NotServiceDeskRequest => {
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                (
                    TicketStanding::ApprovalRecordUnavailable,
                    None,
                    None,
                    "Jira Service Management returned HTTP 404 for this ticket's approval record (not a JSM customer request or the site's JSM plan does not expose /approval)."
                        .to_owned(),
                )
            }
            ApprovalFetch::Error { error } => {
                coverage = coverage.and(true, coverage_reason(*error));
                (
                    TicketStanding::UnreadableApproval,
                    None,
                    None,
                    approval_error_reason(*error),
                )
            }
            ApprovalFetch::NotRequested => {
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                (
                    TicketStanding::UnreadableApproval,
                    None,
                    None,
                    "Jira Service Management approval records were not collected for this ticket."
                        .to_owned(),
                )
            }
        };

        match standing {
            TicketStanding::Approved => checked_inc(&mut judged.approved)?,
            TicketStanding::SelfApproved => {
                checked_inc(&mut judged.self_approved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::Unapproved => {
                checked_inc(&mut judged.unapproved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::ApprovedAfterImplementation => {
                checked_inc(&mut judged.approved_after_implementation)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::ApprovalRecordUnavailable
            | TicketStanding::UnreadableHistory
            | TicketStanding::UnreadableApproval
            | TicketStanding::MissingRequester
            | TicketStanding::ApproverIdentityMissing => {
                checked_inc(&mut judged.undecided)?;
            }
        }

        ticket_results.push(TicketResult {
            key: ticket.key.clone(),
            issue_id: ticket.issue_id.clone(),
            project_key: ticket.project_key.clone(),
            issue_type: ticket.issue_type.clone(),
            title: ticket.title.clone(),
            current_status: ticket.current_status.clone(),
            requester: ticket.requester.clone(),
            approver,
            approval_at,
            implemented_at: Some(implemented_at),
            transitions,
            linked_pull_requests,
            standing,
            reason,
        });
    }

    tickets_without_approval.sort();
    tickets_without_approval.dedup();

    let evaluated = judged
        .outcome(&normalized)
        .ok_or(ReplayError::CountOverflow)?;
    let settled = settle(&coverage, evaluated);

    Ok((
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: judged.approved_after_implementation,
            undecided: judged.undecided,
            tickets: ticket_results,
            tickets_without_approval,
        },
        judged,
    ))
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    assess_parameters(inputs, &parameters)
}

pub(crate) fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate_checked(inputs, parameters)
        .map(|(assessment, _)| assessment)
        .unwrap_or_else(|_| Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: CoverageState::Unknown,
            coverage_reasons: vec![CoverageReason::SourceUnavailable],
            missing_parameters: Vec::new(),
            sampled_tickets: 0,
            approved: 0,
            self_approved: 0,
            unapproved: 0,
            approved_after_implementation: 0,
            undecided: 0,
            tickets: Vec::new(),
            tickets_without_approval: Vec::new(),
        })
}

fn judge_tickets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

fn rebuilt_coverage(assessment: &Assessment) -> Coverage {
    let observed_any = assessment.coverage == CoverageState::Partial;
    assessment
        .coverage_reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
}

fn when(value: Option<DateTime<Utc>>) -> String {
    value.map_or_else(
        || "none".to_owned(),
        |value| value.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
}

fn actor_text(actor: Option<&Actor>) -> String {
    match actor {
        Some(actor) => match actor
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            Some(name) => format!("{name} ({})", actor.account_id),
            None => actor.account_id.clone(),
        },
        None => "unknown".to_owned(),
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

fn ticket_observation(ticket: &TicketResult, observed_at: DateTime<Utc>) -> Observation {
    let pr_text = if ticket.linked_pull_requests.is_empty() {
        "none".to_owned()
    } else {
        ticket
            .linked_pull_requests
            .iter()
            .map(|pr| pr.url.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let label_title = truncate_chars(&ticket.title, limits::TITLE_MAX);
    let label = if label_title.is_empty() {
        ticket.key.clone()
    } else {
        format!("{} — {label_title}", ticket.key)
    };
    let obs_key = if ticket.issue_id.trim().is_empty() {
        format!("ticket-{}", ticket.key)
    } else {
        format!("ticket-{}-{}", ticket.key, ticket.issue_id)
    };
    Observation {
        key: obs_key,
        label,
        detail: format!(
            "Requester {}; approver {}; approved {}; implemented {}; {} status transitions; linked PRs: {pr_text}. {}",
            actor_text(ticket.requester.as_ref()),
            actor_text(ticket.approver.as_ref()),
            when(ticket.approval_at),
            when(ticket.implemented_at),
            ticket.transitions.len(),
            ticket.reason,
        ),
        source: format!("{SOURCE}, issue {}", ticket.key),
        observed_at,
    }
}

fn listing_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "Jira Cloud refused the configured API token (HTTP 401), so change and access tickets could not be read."
        }
        SourceError::ScopeDenied => {
            "Jira Cloud returned HTTP 403 on GET /rest/api/3/search/jql: grant the read:jira-work scope."
        }
        SourceError::RateLimited => {
            "Jira Cloud returned HTTP 429 beyond the retry budget, so tickets could not be read in full."
        }
        SourceError::PaginationGap => {
            "The Jira Cloud ticket listing stopped before its final page or returned an inconsistent pagination token, so coverage is incomplete."
        }
        SourceError::Unavailable => {
            "Jira Cloud could not be reached, so change and access tickets could not be read."
        }
        SourceError::InvalidResponse => "Jira Cloud returned an unreadable issue search response.",
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, and `.with_blocking_settings(...)`, and binary-searching per-ticket
/// observations (failing first, then undecided, then approved) so `portable::fits` stays within
/// `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = Parameters::from_settings(settings);
    let (_, judged_inputs) = evaluate_checked(inputs, &parameters)
        .unwrap_or_else(|_| (assessment.clone(), JudgedInputs::default()));
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let window_from = parameters
        .lookback_days
        .and_then(|days| Duration::try_days(i64::from(days)))
        .and_then(|window| finished_at.checked_sub_signed(window));

    let summary_detail = if !assessment.missing_parameters.is_empty() {
        "Required Jira approval test settings are unset or invalid, so tickets could not be judged."
            .to_owned()
    } else if let Some(error) = inputs.listing_error
        && assessment.sampled_tickets == 0
    {
        listing_error_detail(error).to_owned()
    } else if assessment.sampled_tickets == 0 {
        "No implemented change or access tickets were sampled in the configured projects and audit period; empty listings stay insufficient evidence because Browse projects or issue security levels can hide issues."
            .to_owned()
    } else {
        format!(
            "{} of {} sampled Jira tickets have independent pre-implementation JSM approval; {} self-approved, {} unapproved, {} approved after implementation, {} undecided.",
            assessment.approved,
            assessment.sampled_tickets,
            assessment.self_approved,
            assessment.unapproved,
            assessment.approved_after_implementation,
            assessment.undecided,
        )
    };

    let mut facts = vec![Observation {
        key: "tickets".to_owned(),
        label: "Sampled change and access tickets".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let seen_scopes: BTreeSet<&str> = inputs.missing_scopes.iter().map(String::as_str).collect();
    for scope in seen_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("Jira Cloud refused a read request that requires {scope}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        let detail = PARAMETERS
            .parameters
            .iter()
            .find(|parameter| parameter.key == key)
            .map(test_settings::missing_setting_detail)
            .unwrap_or_else(|| format!("{key} is not set. Set it on this test's Settings page."));
        facts.push(Observation {
            key: format!("parameter-{key}"),
            label: "Parameter not set".to_owned(),
            detail,
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let mut listed: Vec<&TicketResult> = assessment.tickets.iter().collect();
    listed.sort_by_key(|ticket| {
        let priority = if ticket.standing.is_failure() {
            0u8
        } else if ticket.standing.is_undecided() {
            1u8
        } else {
            2u8
        };
        (priority, ticket.key.as_str(), ticket.issue_id.as_str())
    });

    let description = if !assessment.missing_parameters.is_empty()
        || (inputs.listing_error.is_some() && assessment.sampled_tickets == 0)
    {
        "Jira Cloud change and access approvals could not be judged because required settings were unset or the ticket listing was unreadable."
            .to_owned()
    } else {
        format!(
            "Jira Cloud and JSM change and access approvals across {} sampled implemented tickets.",
            assessment.sampled_tickets
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|ticket| ticket_observation(ticket, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "tickets-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more tickets are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "issues".to_owned(),
                        "changelog".to_owned(),
                        "jsm_approvals".to_owned(),
                        "remotelink".to_owned(),
                    ],
                    window_from,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(assessment.missing_parameters.iter().cloned())
    };

    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed.len());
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

/// Stored record of one Jira run: schema version, rule identity, collector version, observation
/// timestamp, normalized parameters, normalized ticket inputs, and full assessment. Never holds
/// tokens, authorization headers, issue descriptions, or comments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u32,
    pub rule_id: String,
    pub rule_version: String,
    pub collector_version: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let observed_at = inputs.observed_at;
        let assessment = assess_parameters(&inputs, &parameters);
        Self {
            schema_version: SCHEMA_VERSION,
            rule_id: RULE_ID.to_owned(),
            rule_version: RULE_VERSION.to_owned(),
            collector_version: COLLECTOR_VERSION.to_owned(),
            observed_at,
            parameters,
            inputs,
            assessment,
        }
    }

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline using checked
    /// arithmetic, returning `Err` if schema/rule/collector metadata is unrecognized, stored
    /// parameters are unnormalized, counts overflow, or the replayed assessment diverges from the
    /// stored assessment.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || self.rule_version != RULE_VERSION
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.observed_at != self.inputs.observed_at
            || self.parameters != self.parameters.normalized()
        {
            return Err(ReplayError::Diverged);
        }
        let (replayed, _) = evaluate_checked(&self.inputs, &self.parameters)?;
        if replayed != self.assessment || replayed.outcome != self.assessment.outcome {
            return Err(ReplayError::Diverged);
        }
        Ok(replayed)
    }

    /// Re-evaluates the stored inputs offline under a caller-supplied [`Settings`] snapshot
    /// (for example to check whether the latest run still decides under updated settings).
    pub fn replay_with_settings(&self, settings: &Settings) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || self.rule_version != RULE_VERSION
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = Parameters::from_settings(settings);
        evaluate_checked(&self.inputs, &parameters).map(|(assessment, _)| assessment)
    }

    /// Whether this receipt's stored collection scope covers `settings` and replaying the receipt
    /// under `settings` reaches a decided outcome (`passed` or `failed`).
    pub fn decided_under(&self, settings: &Settings) -> bool {
        let requested = Parameters::from_settings(settings);
        if !self.parameters.covers(&requested) {
            return false;
        }
        self.replay_with_settings(settings)
            .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
    }
}
