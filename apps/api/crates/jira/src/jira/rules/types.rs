//! Serialized Jira Cloud + JSM rule inputs, parameter sets, assessments, compact judged
//! summaries, and connection health derivation.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::catalog::{
    ACCESS_APPROVED_STATUSES, ACCESS_ISSUE_TYPES, ACCESS_LOOKBACK_DAYS, ACCESS_PARAMETERS,
    ACCESS_PROJECT_KEYS, APPROVED_STATUSES, EMERGENCY_LABEL, GRANTED_STATUSES,
    IMPLEMENTED_STATUSES, ISSUE_TYPES, LOOKBACK_DAYS, PARAMETERS, PROJECT_KEYS,
    RETROSPECTIVE_APPROVAL_DAYS, valid_jira_name, valid_project_key,
};
use crate::{
    connector_contract::{
        Coverage, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::{HealthChange, HealthState},
    },
    jira::Failure,
    test_settings::{MAX_DAYS, Settings},
    ticketing_approval::{
        self, AccessJudgedCounts, AccessOutcomeContext, ApprovalRuleCounts, ChangeJudgedCounts,
        ChangeOutcomeContext, SharedStanding, TicketingActor, TicketingOverflow,
        WorkflowTransition, normalize_names, normalize_optional_label, normalize_token,
        overlapping_tokens,
    },
};

/// Why a Jira Cloud or Jira Service Management API call did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraSourceError)]
pub enum SourceError {
    /// HTTP 401: invalid, expired, or revoked token. Never classified as `MissingPermission`.
    Authentication,
    /// HTTP 403: token lacks a required read scope (`read:jira-work` or
    /// `read:servicedesk-request`).
    ScopeDenied,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A paginated response had missing/contradictory completion flags, a repeated token,
    /// non-advancing offset, `size != values.len()`, deadline expiry, or a later-page error.
    PaginationGap,
    /// Network error, timeout, 404 on listing, or 5xx from Atlassian.
    Unavailable,
    /// Malformed JSON, missing required fields, or unknown `finalDecision`.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a Jira API error to a contract [`CoverageReason`]. HTTP 401 (`Authentication`) maps to
/// `CredentialRefused` and is never classified as `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

fn covers_common_scope(
    stored_projects: Option<&[String]>,
    req_projects: Option<&[String]>,
    stored_types: Option<&[String]>,
    req_types: Option<&[String]>,
    stored_targets: Option<&[String]>,
    req_targets: Option<&[String]>,
) -> bool {
    let stored_project_set: BTreeSet<&str> = stored_projects
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    if !req_projects
        .unwrap_or(&[])
        .iter()
        .all(|key| stored_project_set.contains(key.as_str()))
    {
        return false;
    }
    let stored_types = stored_types.unwrap_or(&[]);
    let req_types = req_types.unwrap_or(&[]);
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
    let stored_target_set: BTreeSet<&str> = stored_targets
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    req_targets
        .unwrap_or(&[])
        .iter()
        .all(|status| stored_target_set.contains(status.as_str()))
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
    /// Normalized lowercase approved workflow statuses for non-Service Management projects
    /// (`None` while unset; must be disjoint from `implemented_statuses`).
    #[serde(default)]
    #[schema(required = true)]
    pub approved_statuses: Option<Vec<String>>,
    /// Normalized lowercase implemented workflow statuses (`None` while unset).
    #[schema(required = true)]
    pub implemented_statuses: Option<Vec<String>>,
    /// Audit period in positive whole days (`1..=65535`); null while unset.
    #[schema(required = true)]
    pub lookback_days: Option<u32>,
    /// Normalized lowercase Jira issue label marking an emergency change eligible for
    /// retrospective approval (`None` while unset).
    #[serde(default)]
    #[schema(required = true)]
    pub emergency_label: Option<String>,
    /// Whole days after implementation in which a labeled emergency ticket must receive
    /// independent retrospective approval (`0..=65535`); null while unset.
    #[serde(default)]
    #[schema(required = true)]
    pub retrospective_approval_days: Option<u32>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let project_keys = settings
            .names(PROJECT_KEYS.key)
            .map(|names| normalize_names(&names));
        let issue_types = settings
            .names(ISSUE_TYPES.key)
            .map(|names| normalize_names(&names));
        let approved_statuses = settings
            .names(APPROVED_STATUSES.key)
            .map(|names| normalize_names(&names));
        let implemented_statuses = settings
            .names(IMPLEMENTED_STATUSES.key)
            .map(|names| normalize_names(&names));
        let lookback_days = settings
            .days(LOOKBACK_DAYS.key)
            .filter(|&days| days >= 1)
            .map(u32::from);
        let emergency_label = settings
            .label(EMERGENCY_LABEL.key)
            .map(|label| normalize_token(&label));
        let retrospective_approval_days = settings
            .days(RETROSPECTIVE_APPROVAL_DAYS.key)
            .map(u32::from);
        Self {
            project_keys,
            issue_types,
            approved_statuses,
            implemented_statuses,
            lookback_days,
            emergency_label,
            retrospective_approval_days,
        }
    }

    /// Returns an equivalent `Parameters` with all name lists trimmed, lowercased, sorted, and
    /// deduplicated, `emergency_label` trimmed and lowercased, and `lookback_days` clamped to valid
    /// positive `u16` range.
    pub fn normalized(&self) -> Self {
        Self {
            project_keys: self.project_keys.as_deref().map(normalize_names),
            issue_types: self.issue_types.as_deref().map(normalize_names),
            approved_statuses: self.approved_statuses.as_deref().map(normalize_names),
            implemented_statuses: self.implemented_statuses.as_deref().map(normalize_names),
            lookback_days: self
                .lookback_days
                .filter(|&days| days >= 1 && days <= u32::from(MAX_DAYS)),
            emergency_label: normalize_optional_label(self.emergency_label.as_deref()),
            retrospective_approval_days: self.retrospective_approval_days,
        }
    }

    /// Normalized status names present in both `approved_statuses` and `implemented_statuses`.
    pub fn overlapping_statuses(&self) -> Vec<String> {
        overlapping_tokens(
            self.approved_statuses.as_deref(),
            self.implemented_statuses.as_deref(),
        )
    }

    /// Upstream JQL lookback window in days, widened by `retrospective_approval_days` when both
    /// `emergency_label` and `retrospective_approval_days` are configured so expired emergency
    /// tickets remain collected even when `retrospective_approval_days >= lookback_days`.
    pub fn effective_collection_days(&self) -> Option<u32> {
        let normalized = self.normalized();
        ticketing_approval::effective_collection_days(
            normalized.lookback_days,
            normalized.emergency_label.as_deref(),
            normalized.retrospective_approval_days,
        )
    }

    /// Whether `approved_statuses` contains at least one valid Jira status name.
    pub fn has_approved_statuses(&self) -> bool {
        self.approved_statuses.as_deref().is_some_and(|statuses| {
            !statuses.is_empty() && statuses.iter().all(|status| valid_jira_name(status))
        })
    }

    /// Parameter keys that are unset or invalid and block deciding. Leaving `approved_statuses`
    /// unset or empty does not block Service Management (`service_desk`) projects; instead it
    /// produces `SettingNotSet` whenever a non-`service_desk` ticket is sampled.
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
        if let Some(statuses) = self.approved_statuses.as_deref()
            && !statuses.iter().all(|status| valid_jira_name(status))
        {
            missing.push(APPROVED_STATUSES.key);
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
        if let Some(label) = self.emergency_label.as_deref()
            && !valid_jira_name(label)
        {
            missing.push(EMERGENCY_LABEL.key);
        }
        if let Some(days) = self.retrospective_approval_days
            && days > u32::from(MAX_DAYS)
        {
            missing.push(RETROSPECTIVE_APPROVAL_DAYS.key);
        }
        missing
    }

    /// Whether a completed collection run under `self` collected every upstream scope required by
    /// `requested` (so replaying the stored receipt under `requested` cannot silently skip a newly
    /// added project, issue type, implemented status, emergency label, or wider audit window).
    pub fn covers(&self, requested: &Self) -> bool {
        let stored = self.normalized();
        let req = requested.normalized();
        if !stored.blocking_keys().is_empty()
            || !req.blocking_keys().is_empty()
            || !stored.overlapping_statuses().is_empty()
            || !req.overlapping_statuses().is_empty()
        {
            return false;
        }
        if !covers_common_scope(
            stored.project_keys.as_deref(),
            req.project_keys.as_deref(),
            stored.issue_types.as_deref(),
            req.issue_types.as_deref(),
            stored.implemented_statuses.as_deref(),
            req.implemented_statuses.as_deref(),
        ) {
            return false;
        }
        matches!(
            (stored.lookback_days, req.lookback_days),
            (Some(stored_days), Some(req_days))
                if ticketing_approval::parameters_cover_window(
                    stored_days,
                    stored.emergency_label.as_deref(),
                    stored.retrospective_approval_days,
                    req_days,
                    req.emergency_label.as_deref(),
                    req.retrospective_approval_days,
                )
        )
    }
}

/// Normalized operator parameters for the separate Jira Cloud access-request approval rule
/// (`jira.access-request-approvals`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraAccessParameters)]
pub struct AccessParameters {
    #[schema(required = true)]
    pub project_keys: Option<Vec<String>>,
    #[schema(required = true)]
    pub issue_types: Option<Vec<String>>,
    #[schema(required = true)]
    pub approved_statuses: Option<Vec<String>>,
    #[schema(required = true)]
    pub granted_statuses: Option<Vec<String>>,
    #[schema(required = true)]
    pub lookback_days: Option<u32>,
}

impl AccessParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let project_keys = settings
            .names(ACCESS_PROJECT_KEYS.key)
            .map(|names| normalize_names(&names));
        let issue_types = settings
            .names(ACCESS_ISSUE_TYPES.key)
            .map(|names| normalize_names(&names));
        let approved_statuses = settings
            .names(ACCESS_APPROVED_STATUSES.key)
            .map(|names| normalize_names(&names));
        let granted_statuses = settings
            .names(GRANTED_STATUSES.key)
            .map(|names| normalize_names(&names));
        let lookback_days = settings
            .days(ACCESS_LOOKBACK_DAYS.key)
            .filter(|&days| days >= 1)
            .map(u32::from);
        Self {
            project_keys,
            issue_types,
            approved_statuses,
            granted_statuses,
            lookback_days,
        }
    }

    pub fn normalized(&self) -> Self {
        Self {
            project_keys: self.project_keys.as_deref().map(normalize_names),
            issue_types: self.issue_types.as_deref().map(normalize_names),
            approved_statuses: self.approved_statuses.as_deref().map(normalize_names),
            granted_statuses: self.granted_statuses.as_deref().map(normalize_names),
            lookback_days: self
                .lookback_days
                .filter(|&days| days >= 1 && days <= u32::from(MAX_DAYS)),
        }
    }

    /// Normalized status names present in both `approved_statuses` and `granted_statuses`.
    pub fn overlapping_statuses(&self) -> Vec<String> {
        overlapping_tokens(
            self.approved_statuses.as_deref(),
            self.granted_statuses.as_deref(),
        )
    }

    /// Whether `approved_statuses` contains at least one valid Jira status name.
    pub fn has_approved_statuses(&self) -> bool {
        self.approved_statuses.as_deref().is_some_and(|statuses| {
            !statuses.is_empty() && statuses.iter().all(|status| valid_jira_name(status))
        })
    }

    /// Parameter keys that are unset or invalid and block deciding. Leaving `approved_statuses`
    /// unset or empty does not block Service Management (`service_desk`) projects; instead it
    /// produces `SettingNotSet` whenever a non-`service_desk` ticket is sampled.
    pub fn blocking_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        let project_keys_ok = self
            .project_keys
            .as_deref()
            .is_some_and(|keys| !keys.is_empty() && keys.iter().all(|k| valid_project_key(k)));
        if !project_keys_ok {
            missing.push(ACCESS_PROJECT_KEYS.key);
        }
        let issue_types_ok = self
            .issue_types
            .as_deref()
            .is_some_and(|types| types.iter().all(|item| valid_jira_name(item)));
        if !issue_types_ok {
            missing.push(ACCESS_ISSUE_TYPES.key);
        }
        if let Some(statuses) = self.approved_statuses.as_deref()
            && !statuses.iter().all(|status| valid_jira_name(status))
        {
            missing.push(ACCESS_APPROVED_STATUSES.key);
        }
        let statuses_ok = self.granted_statuses.as_deref().is_some_and(|statuses| {
            !statuses.is_empty() && statuses.iter().all(|status| valid_jira_name(status))
        });
        if !statuses_ok {
            missing.push(GRANTED_STATUSES.key);
        }
        if self
            .lookback_days
            .is_none_or(|days| days == 0 || days > u32::from(MAX_DAYS))
        {
            missing.push(ACCESS_LOOKBACK_DAYS.key);
        }
        missing
    }

    /// Whether a completed collection run under `self` collected every upstream scope required by
    /// `requested`.
    pub fn covers(&self, requested: &Self) -> bool {
        let stored = self.normalized();
        let req = requested.normalized();
        if !stored.blocking_keys().is_empty()
            || !req.blocking_keys().is_empty()
            || !stored.overlapping_statuses().is_empty()
            || !req.overlapping_statuses().is_empty()
        {
            return false;
        }
        if !covers_common_scope(
            stored.project_keys.as_deref(),
            req.project_keys.as_deref(),
            stored.issue_types.as_deref(),
            req.issue_types.as_deref(),
            stored.granted_statuses.as_deref(),
            req.granted_statuses.as_deref(),
        ) {
            return false;
        }
        matches!(
            (stored.lookback_days, req.lookback_days),
            (Some(stored_days), Some(req_days)) if req_days <= stored_days
        )
    }
}

/// Resolved settings for both Jira Cloud rules evaluated in one run.
#[derive(Clone, Debug)]
pub struct RuleSettings {
    pub change: Settings,
    pub access: Settings,
}

impl Default for RuleSettings {
    fn default() -> Self {
        Self {
            change: Settings::defaults(PARAMETERS.parameters),
            access: Settings::defaults(ACCESS_PARAMETERS.parameters),
        }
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

impl TicketingActor for Actor {
    fn actor_id(&self) -> &str {
        &self.account_id
    }

    fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }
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

impl StatusTransition {
    pub(crate) fn as_workflow_transition(&self) -> WorkflowTransition<'_, Actor> {
        WorkflowTransition {
            created_at: self.created_at,
            from_state: self.from_status.as_deref(),
            to_state: self.to_status.as_deref(),
            actor: self.author.as_ref(),
        }
    }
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

/// Which approval rule evaluated a sampled Jira ticket, determined by its project's
/// `projectTypeKey` (`service_desk` vs other Jira project types).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraApprovalRule)]
pub enum ApprovalRule {
    JsmApprovalRecord,
    WorkflowStatusTransition,
}

/// Result of reading one ticket's remote pull request links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteLinksFetch {
    NotRequested,
    Ok { links: Vec<LinkedPullRequest> },
    IssueLinkingDisabled,
    Error { error: SourceError },
}

/// Everything read for one Jira issue (metadata only; never descriptions, comments, or secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedTicket {
    pub issue_id: String,
    pub key: String,
    pub project_key: String,
    #[serde(default)]
    pub project_type_key: Option<String>,
    pub issue_type: String,
    #[serde(default)]
    pub labels: Vec<String>,
    pub title: String,
    pub current_status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub requester: Option<Actor>,
    pub changelog: ChangelogFetch,
    pub approvals: ApprovalFetch,
    pub remote_links: RemoteLinksFetch,
}

impl ObservedTicket {
    /// Determines which approval rule applies to this ticket from its Jira Cloud `projectTypeKey`.
    /// Returns `None` when `projectTypeKey` is absent or blank so evaluation fails closed.
    pub fn approval_rule(&self) -> Option<ApprovalRule> {
        let normalized = self
            .project_type_key
            .as_deref()
            .map(normalize_token)
            .filter(|value| !value.is_empty())?;
        if normalized == "service_desk" {
            Some(ApprovalRule::JsmApprovalRecord)
        } else {
            Some(ApprovalRule::WorkflowStatusTransition)
        }
    }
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
    /// Configured project keys Jira does not list for this account. Jira leaves their issues out
    /// of a search without an error, so the listing cannot be complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unseen_projects: Vec<String>,
    /// Names in the test's settings that Jira does not have. Their tickets are left out without an error,
    /// so the test must not pass and the list of failures is not complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_names: Vec<String>,
    /// Why Jira could not be asked whether every name in the test's settings exists. The test must not
    /// pass then. It says nothing about the connection, whose own reads worked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names_unread: Option<SourceError>,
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
    /// Labeled emergency ticket approved by an account other than the requester after
    /// implementation within `retrospective_approval_days`.
    RetrospectivelyApproved,
    /// Approved by the requester (either before or after implementation).
    SelfApproved,
    /// Readable JSM request with no completed approval (empty list, pending, or declined).
    Unapproved,
    /// Approved by an independent approver only after implementation (or after the retrospective
    /// approval deadline for an emergency ticket).
    ApprovedAfterImplementation,
    /// Access request approved by an independent approver only after reaching an access-granted
    /// status.
    ApprovedAfterGrant,
    /// Labeled emergency ticket without independent approval yet while still inside
    /// `retrospective_approval_days`.
    EmergencyApprovalPending,
    /// JSM `/approval` endpoint returned HTTP 404 (non-JSM project or plan without approvals).
    ApprovalRecordUnavailable,
    /// Status transition changelog could not be read in full or had a timestamp anomaly.
    UnreadableHistory,
    /// JSM approval endpoint failed with 401/403/429/5xx, pagination gap, or unknown decision.
    UnreadableApproval,
    /// Requester `accountId` is missing or empty, so separation of duties cannot be verified.
    MissingRequester,
    /// An approved JSM record or latest workflow approval transition lacks a completion timestamp
    /// or approving `accountId`.
    ApproverIdentityMissing,
    /// Required project or emergency setting (`approved_statuses`, `emergency_label`, or
    /// `retrospective_approval_days`) is unset for this ticket.
    SettingNotSet,
}

impl TicketStanding {
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::SelfApproved
                | Self::Unapproved
                | Self::ApprovedAfterImplementation
                | Self::ApprovedAfterGrant
        )
    }

    pub fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::EmergencyApprovalPending
                | Self::ApprovalRecordUnavailable
                | Self::UnreadableHistory
                | Self::UnreadableApproval
                | Self::MissingRequester
                | Self::ApproverIdentityMissing
                | Self::SettingNotSet
        )
    }

    pub(crate) fn from_shared(standing: SharedStanding) -> Self {
        match standing {
            SharedStanding::Approved => Self::Approved,
            SharedStanding::RetrospectivelyApproved => Self::RetrospectivelyApproved,
            SharedStanding::SelfApproved => Self::SelfApproved,
            SharedStanding::Unapproved => Self::Unapproved,
            SharedStanding::ApprovedAfterImplementation => Self::ApprovedAfterImplementation,
            SharedStanding::ApprovedAfterGrant => Self::ApprovedAfterGrant,
            SharedStanding::EmergencyApprovalPending => Self::EmergencyApprovalPending,
            SharedStanding::UnreadableHistory => Self::UnreadableHistory,
            SharedStanding::ApproverIdentityMissing => Self::ApproverIdentityMissing,
            SharedStanding::SettingNotSet => Self::SettingNotSet,
        }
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
    #[serde(default)]
    pub labels: Vec<String>,
    pub title: String,
    pub current_status: String,
    #[serde(default)]
    #[schema(required = true)]
    pub approval_rule: Option<ApprovalRule>,
    #[schema(required = true)]
    pub requester: Option<Actor>,
    #[schema(required = true)]
    pub approver: Option<Actor>,
    #[schema(required = true)]
    pub approval_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub implemented_at: Option<DateTime<Utc>>,
    /// Configured emergency label matched on this ticket, if any.
    #[serde(default)]
    #[schema(required = true)]
    pub emergency_label_matched: Option<String>,
    /// Retrospective approval deadline applied to this emergency ticket, if any.
    #[serde(default)]
    #[schema(required = true)]
    pub retrospective_deadline: Option<DateTime<Utc>>,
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
    /// Sampled emergency tickets that passed only through retrospective approval.
    #[serde(default)]
    pub retrospectively_approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_implementation: u32,
    /// Sampled access requests approved by an independent approver only after access was granted.
    #[serde(default)]
    pub approved_after_grant: u32,
    /// Sampled emergency tickets still inside their retrospective approval window.
    #[serde(default)]
    pub emergency_pending: u32,
    pub undecided: u32,
    /// True when Jira Cloud returned HTTP 403 on `/remotelink` because global Issue Linking is
    /// disabled on the site.
    #[serde(default)]
    pub issue_linking_disabled: bool,
    pub tickets: Vec<TicketResult>,
    /// Sorted keys of sampled tickets that failed approval checks.
    pub tickets_without_approval: Vec<String>,
    /// Sorted keys of sampled emergency tickets that passed only through retrospective approval.
    #[serde(default)]
    pub tickets_retrospectively_approved: Vec<String>,
}

impl Assessment {
    pub(crate) fn empty(coverage: Coverage, missing_parameters: Vec<String>) -> Self {
        Self {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            sampled_tickets: 0,
            approved: 0,
            retrospectively_approved: 0,
            self_approved: 0,
            unapproved: 0,
            approved_after_implementation: 0,
            approved_after_grant: 0,
            emergency_pending: 0,
            undecided: 0,
            issue_linking_disabled: false,
            tickets: Vec::new(),
            tickets_without_approval: Vec::new(),
            tickets_retrospectively_approved: Vec::new(),
        }
    }

    pub(crate) fn overflow_fallback() -> Self {
        Self::empty(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Vec::new(),
        )
    }
}

/// Compact `O(1)` judged summary attached to [`crate::connector_contract::CheckResult`] so
/// portable exports always fit within `portable::MAX_BYTES` (64 KiB) for any ticket volume while
/// replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub sampled_tickets: u32,
    pub approved: u32,
    #[serde(default)]
    pub retrospectively_approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_implementation: u32,
    #[serde(default)]
    pub emergency_pending: u32,
    pub undecided: u32,
    #[serde(default)]
    pub jsm_approval_tickets: u32,
    #[serde(default)]
    pub workflow_transition_tickets: u32,
}

impl JudgedInputs {
    fn to_shared(&self) -> ChangeJudgedCounts {
        ChangeJudgedCounts {
            judged: self.judged,
            sampled_tickets: self.sampled_tickets,
            approved: self.approved,
            retrospectively_approved: self.retrospectively_approved,
            self_approved: self.self_approved,
            unapproved: self.unapproved,
            approved_after_implementation: self.approved_after_implementation,
            emergency_pending: self.emergency_pending,
            undecided: self.undecided,
            rule_counts: Some(ApprovalRuleCounts {
                jsm_approval_tickets: self.jsm_approval_tickets,
                workflow_transition_tickets: self.workflow_transition_tickets,
            }),
        }
    }

    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        ticketing_approval::judged_change_consistent(&self.to_shared())
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized settings.
    pub fn outcome(&self, parameters: &Parameters) -> Option<ContractOutcome> {
        let normalized = parameters.normalized();
        ticketing_approval::judged_change_outcome(
            &self.to_shared(),
            ChangeOutcomeContext {
                has_blocking_or_overlap: !normalized.blocking_keys().is_empty()
                    || !normalized.overlapping_statuses().is_empty(),
                emergency_label_set: normalized.emergency_label.is_some(),
                retrospective_days_set: normalized.retrospective_approval_days.is_some(),
                has_approved_workflow_states: normalized.has_approved_statuses(),
            },
        )
    }
}

/// Compact `O(1)` judged summary attached to [`crate::connector_contract::CheckResult`] for
/// `jira.access-request-approvals` so portable exports stay within `portable::MAX_BYTES` (64 KiB)
/// while replaying offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessJudgedInputs {
    pub judged: bool,
    pub sampled_tickets: u32,
    pub approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_grant: u32,
    pub undecided: u32,
    #[serde(default)]
    pub jsm_approval_tickets: u32,
    #[serde(default)]
    pub workflow_transition_tickets: u32,
}

impl AccessJudgedInputs {
    fn to_shared(&self) -> AccessJudgedCounts {
        AccessJudgedCounts {
            judged: self.judged,
            sampled_tickets: self.sampled_tickets,
            approved: self.approved,
            self_approved: self.self_approved,
            unapproved: self.unapproved,
            approved_after_grant: self.approved_after_grant,
            undecided: self.undecided,
            rule_counts: Some(ApprovalRuleCounts {
                jsm_approval_tickets: self.jsm_approval_tickets,
                workflow_transition_tickets: self.workflow_transition_tickets,
            }),
        }
    }

    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        ticketing_approval::judged_access_consistent(&self.to_shared())
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized access
    /// settings.
    pub fn outcome(&self, parameters: &AccessParameters) -> Option<ContractOutcome> {
        let normalized = parameters.normalized();
        ticketing_approval::judged_access_outcome(
            &self.to_shared(),
            AccessOutcomeContext {
                has_blocking_or_overlap: !normalized.blocking_keys().is_empty()
                    || !normalized.overlapping_statuses().is_empty(),
                has_approved_workflow_states: normalized.has_approved_statuses(),
            },
        )
    }
}

/// Why offline replay of a stored [`super::Receipt`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// Receipt carries an unsupported `schema_version`, `rule_id`, or `rule_version`.
    UnsupportedVersion,
    /// Ticket counts or timestamp arithmetic overflowed.
    CountOverflow,
    /// Re-evaluated assessment or outcome diverged from the stored receipt.
    Diverged,
}

impl From<TicketingOverflow> for ReplayError {
    fn from(_: TicketingOverflow) -> Self {
        Self::CountOverflow
    }
}

/// Derives connection health across both the change-approval and access-request-approval inputs
/// collected during one Jira run. Configuring only one check while leaving the other unset still
/// reaches `HealthState::Verified` when the configured check queried cleanly.
pub fn run_health_all(
    change: &Inputs,
    access: Option<&Inputs>,
    failure: Option<Failure>,
) -> HealthChange {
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
    let mut missing_scopes = false;
    let mut unseen_projects = false;
    let mut has_not_service_desk = false;
    let mut has_missing_project_type = false;
    let mut any_queried = false;

    for inputs in std::iter::once(change).chain(access) {
        any_queried |= inputs.queried;
        if !inputs.missing_scopes.is_empty() {
            missing_scopes = true;
        }
        unseen_projects |= !inputs.unseen_projects.is_empty();
        if let Some(error) = inputs.listing_error {
            errors.push(error);
        }
        for ticket in &inputs.tickets {
            if ticket.approval_rule().is_none() {
                has_missing_project_type = true;
            }
            if let ChangelogFetch::Error { error } = ticket.changelog {
                errors.push(error);
            }
            match ticket.approvals {
                ApprovalFetch::Error { error } => errors.push(error),
                ApprovalFetch::NotServiceDeskRequest => has_not_service_desk = true,
                ApprovalFetch::NotRequested | ApprovalFetch::Ok { .. } => {}
            }
            match ticket.remote_links {
                RemoteLinksFetch::Error { error } => errors.push(error),
                RemoteLinksFetch::NotRequested
                | RemoteLinksFetch::Ok { .. }
                | RemoteLinksFetch::IssueLinkingDisabled => {}
            }
        }
    }

    if errors.contains(&SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&SourceError::ScopeDenied) || missing_scopes || unseen_projects {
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
    if failure == Some(Failure::Unavailable)
        || !errors.is_empty()
        || has_not_service_desk
        || has_missing_project_type
    {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    if !any_queried {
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
