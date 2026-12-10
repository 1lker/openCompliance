//! Jira Cloud and Jira Service Management change and access approval rule as pure functions of
//! what one run read.
//!
//! A stored receipt carries every normalized ticket input (metadata, status transitions, JSM
//! approval records, and sanitized linked pull request URLs — never descriptions, comments, or
//! credentials) and the operator parameters used. Each recorded check also carries its operator
//! settings and compact judged counts (`JudgedInputs`), so both [`Receipt::replay`] and
//! `connector_contract::portable::verify_judged` reproduce the verdict offline.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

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
pub const RULE_VERSION_V1: &str = "jira.change-and-access-approvals@1";
pub const RULE_VERSION: &str = "jira.change-and-access-approvals@2";
pub const ACCESS_RULE_ID: &str = "jira.access-request-approvals";
pub const ACCESS_RULE_VERSION: &str = "jira.access-request-approvals@1";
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
    statement: "Each sampled change or access request in Jira Cloud and Jira Service Management has an independent approval before implementation, or is an emergency change approved retrospectively within the operator's window.",
};

/// Historical `@1` rule identity retained for offline replay of previously exported bundles.
pub const RULE_V1: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION_V1,
    provider: Provider::Jira,
    permissions: &SCOPES,
    check_prefix: "jira-change-and-access-approvals",
    record_addressed: true,
    title: "Jira Cloud change and access request approvals",
    statement: "Each sampled change or access request in Jira Cloud and Jira Service Management has an approval by someone other than the requester before its implemented status.",
};

/// Separate access-request approval rule reading only operator-filtered access-request tickets.
pub const ACCESS_RULE: RuleIdentity = RuleIdentity {
    id: ACCESS_RULE_ID,
    version: ACCESS_RULE_VERSION,
    provider: Provider::Jira,
    permissions: &SCOPES,
    check_prefix: "jira-access-request-approvals",
    record_addressed: true,
    title: "Jira Cloud access request approvals",
    statement: "Each sampled access request in Jira Cloud and Jira Service Management has an approval by someone other than the requester before access is granted.",
};

/// Current Jira Cloud rules evaluated by this connector.
pub const RULES: [RuleIdentity; 2] = [RULE, ACCESS_RULE];

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Implemented change and access request tickets in the operator-configured Jira Cloud projects within the audit period.",
    how_to_fix: "For Jira Service Management (service_desk) projects, require every JSM approval gate to be independently approved before tickets transition to an implemented status. For other Jira project types (such as Jira Software or Business), configure approved_statuses and require an independent workflow transition into an approved status before implementation. For emergency changes approved afterwards, configure both emergency_label and retrospective_approval_days and ensure each labeled emergency ticket receives independent approval within that window. When evidence is insufficient, grant the read-only Jira scopes needed for your project types (read:jira-work and read:jira-user, plus read:servicedesk-request for service_desk projects), confirm Browse projects and issue security level access, configure this test's settings, and run the check again.",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Verifies that each sampled Jira ticket has independent pre-implementation approval, or retrospective emergency approval within the configured window. Lists issues and labels in configured Jira Cloud projects (GET /rest/api/3/search/jql), reads native status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval), evaluates workflow status transitions against approved_statuses for other project types, applies emergency_label and retrospective_approval_days to post-implementation approvals on emergency tickets, and reads linked pull requests (GET /rest/api/3/issue/{key}/remotelink).",
            passes_when: "All required settings are configured (with approved_statuses disjoint from implemented_statuses), every listing, changelog, required approval, and remote link read completed in full (or Jira Issue Linking is disabled on the site), at least one implemented ticket was sampled in the audit period, and every sampled ticket received independent pre-implementation approval under its project type's rule or (when both emergency_label and retrospective_approval_days are configured) carries emergency_label and received independent retrospective approval within retrospective_approval_days of implementation.",
            fails_when: "At least one sampled ticket was self-approved by its requester, implemented without a completed independent approval (no approval recorded, pending, or unsuperseded declined gate on service_desk projects; no qualifying transition into approved_statuses on other projects), approved only after reaching an implemented status without qualifying under emergency retrospective approval, or is a labeled emergency ticket whose retrospective approval window expired without independent approval.",
            insufficient_when: "Required test settings are unset, invalid, or overlapping (including approved_statuses unset when sampling non-service_desk projects, or only one of emergency_label and retrospective_approval_days set when evaluating a ticket without pre-implementation approval), a labeled emergency ticket is still inside its retrospective approval window awaiting independent approval, the token is unreadable or refused (HTTP 401), a required read scope is missing (HTTP 403), Jira rate-limits requests (HTTP 429) or is unavailable (including HTTP 404 on remote links or missing projectTypeKey), pagination is incomplete or inconsistent, a service_desk ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero implemented tickets were sampled in the audit period.",
        },
        RuleVersion {
            version: RULE_VERSION_V1,
            checks: "Verifies that each sampled Jira ticket implemented within the audit period received independent approval before implementation. Lists issues in configured Jira Cloud projects (GET /rest/api/3/search/jql), reads native status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval), evaluates workflow status transitions against approved_statuses for other project types, and reads linked pull requests (GET /rest/api/3/issue/{key}/remotelink).",
            passes_when: "All required settings are configured (with approved_statuses disjoint from implemented_statuses), every listing, changelog, required approval, and remote link read completed in full (or Jira Issue Linking is disabled on the site), at least one implemented ticket was sampled in the audit period, and every sampled ticket received independent pre-implementation approval under its project type's rule (every JSM approval gate independently approved for service_desk projects, or latest pre-implementation workflow transition into approved_statuses for other project types).",
            fails_when: "At least one sampled ticket was self-approved by its requester, implemented without a completed independent approval (no approval recorded, pending, or unsuperseded declined gate on service_desk projects; no qualifying transition into approved_statuses on other projects), or approved only after reaching an implemented status.",
            insufficient_when: "Required test settings are unset, invalid, or overlapping (including approved_statuses unset when sampling non-service_desk projects), the token is unreadable or refused (HTTP 401), a required read scope is missing (HTTP 403), Jira rate-limits requests (HTTP 429) or is unavailable (including HTTP 404 on remote links or missing projectTypeKey), pagination is incomplete or inconsistent, a service_desk ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero implemented tickets were sampled in the audit period.",
        },
    ],
};

pub const ACCESS_CATALOG: CatalogRule = CatalogRule {
    rule: ACCESS_RULE,
    resource_scope: "Granted access request tickets in the operator-configured Jira Cloud projects within the audit period.",
    how_to_fix: "For Jira Service Management (service_desk) projects, require every JSM approval gate to be independently approved before access-request tickets transition to an access-granted status. For other Jira project types (such as Jira Software or Business), configure approved_statuses and require an independent workflow transition into an approved status before access is granted. When evidence is insufficient, grant the read-only Jira scopes needed for your project types (read:jira-work and read:jira-user, plus read:servicedesk-request for service_desk projects), confirm Browse projects and issue security level access, configure this test's settings with approved_statuses disjoint from granted_statuses, and run the check again.",
    versions: &[RuleVersion {
        version: ACCESS_RULE_VERSION,
        checks: "Verifies that each sampled Jira access request received independent approval by someone other than the requester before reaching an access-granted status. Lists issues in configured Jira Cloud projects (GET /rest/api/3/search/jql), reads native status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval), and evaluates workflow status transitions against approved_statuses for other project types.",
        passes_when: "All required settings are configured with approved_statuses disjoint from granted_statuses, every listing, changelog, and required approval read completed in full, at least one granted access-request ticket was sampled in the audit period, and every sampled ticket received independent approval before reaching an access-granted status under its project type's rule (every JSM approval gate independently approved for service_desk projects, or latest pre-grant workflow transition into approved_statuses for other project types).",
        fails_when: "At least one sampled access request was self-approved by its requester, granted without a completed independent approval (no approval recorded, pending, or unsuperseded declined gate on service_desk projects; no qualifying transition into approved_statuses on other projects), or approved only after reaching an access-granted status.",
        insufficient_when: "Required test settings are unset, invalid, or overlapping (including approved_statuses unset when sampling non-service_desk projects), the token is unreadable or refused (HTTP 401), a required read scope is missing (HTTP 403), Jira rate-limits requests (HTTP 429) or is unavailable (including missing projectTypeKey), pagination is incomplete or inconsistent, a service_desk ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero granted access-request tickets were sampled in the audit period.",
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

/// Workflow statuses representing approval prior to implementation for non-Service Management
/// projects. Starts unset and must be disjoint from `implemented_statuses`.
pub const APPROVED_STATUSES: Parameter = Parameter {
    key: "approved_statuses",
    label: "Approved statuses",
    description: "Jira workflow status names representing approval prior to implementation for non-Service Management projects; must not overlap with implemented_statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Approved)",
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

/// Jira issue label marking an emergency change eligible for retrospective approval.
/// Organization-specific, so it starts unset (no invented default).
pub const EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "Jira issue label marking an emergency change eligible for retrospective approval within retrospective_approval_days.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "emergency",
    ignore_case: true,
};

/// Whole days after implementation in which a labeled emergency ticket must receive independent
/// retrospective approval. No published source states a universal value, so it starts unset.
pub const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after implementation in which a labeled emergency ticket must receive independent retrospective approval.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Historical `@1` parameter list retained for offline replay of exported `@1` bundles.
pub const PARAMETERS_V1: RuleParameters = RuleParameters {
    rule_id: RULE_V1.id,
    parameters: &[
        PROJECT_KEYS,
        ISSUE_TYPES,
        APPROVED_STATUSES,
        IMPLEMENTED_STATUSES,
        LOOKBACK_DAYS,
    ],
};

/// All operator parameters of the Jira Cloud change and access approval rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        PROJECT_KEYS,
        ISSUE_TYPES,
        APPROVED_STATUSES,
        IMPLEMENTED_STATUSES,
        LOOKBACK_DAYS,
        EMERGENCY_LABEL,
        RETROSPECTIVE_APPROVAL_DAYS,
    ],
};

/// Jira project keys containing access requests. Starts unset.
pub const ACCESS_PROJECT_KEYS: Parameter = Parameter {
    key: "project_keys",
    label: "Jira access request project keys",
    description: "Jira Cloud project keys holding access request tickets to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_project_key,
    name_hint: "Jira project key (for example IT or SEC)",
    ignore_case: true,
};

/// Issue types treated as access requests. Starts unset; confirming empty includes all issue types
/// in the configured projects.
pub const ACCESS_ISSUE_TYPES: Parameter = Parameter {
    key: "issue_types",
    label: "Access request issue types",
    description: "Jira issue type names to sample as access requests; confirm none to include every issue type in the configured projects.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira issue type name (for example Access Request or Service Request)",
    ignore_case: true,
};

/// Workflow statuses representing approval prior to granting access for non-Service Management
/// projects. Starts unset and must be disjoint from `granted_statuses`.
pub const ACCESS_APPROVED_STATUSES: Parameter = Parameter {
    key: "approved_statuses",
    label: "Approved statuses",
    description: "Jira workflow status names representing approval prior to granting access for non-Service Management projects; must not overlap with granted_statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Approved)",
    ignore_case: true,
};

/// Workflow statuses representing that access was granted or provisioned. Starts unset and must be
/// disjoint from `approved_statuses`.
pub const GRANTED_STATUSES: Parameter = Parameter {
    key: "granted_statuses",
    label: "Access granted statuses",
    description: "Jira workflow status names that mark an access request as granted or provisioned; must not overlap with approved_statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Access Granted or Done)",
    ignore_case: true,
};

/// Audit period in whole positive days (`1..=MAX_DAYS`) for access requests. Starts unset.
pub const ACCESS_LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Audit period in days",
    description: "Whole number of days back from the run time to sample granted access requests.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// All operator parameters of the Jira Cloud access-request approval rule.
pub const ACCESS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCESS_RULE.id,
    parameters: &[
        ACCESS_PROJECT_KEYS,
        ACCESS_ISSUE_TYPES,
        ACCESS_APPROVED_STATUSES,
        GRANTED_STATUSES,
        ACCESS_LOOKBACK_DAYS,
    ],
};

/// Explicit numeric bounds for `lookback_days` (`1..=MAX_DAYS`) on both Jira rules.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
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
    },
    RuleParameterInput {
        rule_id: ACCESS_RULE.id,
        key: ACCESS_LOOKBACK_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
];

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_tickets,
};

/// Historical offline replay judge for [`RULE_V1`].
pub const JUDGE_V1: Judge = Judge {
    rule_id: RULE_V1.id,
    rule_version: RULE_V1.version,
    judge: judge_tickets_v1,
};

/// Offline replay judge for [`ACCESS_RULE`].
pub const ACCESS_JUDGE: Judge = Judge {
    rule_id: ACCESS_RULE.id,
    rule_version: ACCESS_RULE.version,
    judge: judge_access_tickets,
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

fn normalize_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) fn normalize_token(value: &str) -> String {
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
            emergency_label: self.emergency_label.as_deref().map(normalize_token),
            retrospective_approval_days: self.retrospective_approval_days,
        }
    }

    /// Normalized status names present in both `approved_statuses` and `implemented_statuses`.
    pub fn overlapping_statuses(&self) -> Vec<String> {
        let approved: BTreeSet<String> = self
            .approved_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|status| normalize_token(status))
            .filter(|status| !status.is_empty())
            .collect();
        let implemented: BTreeSet<String> = self
            .implemented_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|status| normalize_token(status))
            .filter(|status| !status.is_empty())
            .collect();
        approved.intersection(&implemented).cloned().collect()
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
    /// added project, issue type, implemented status, or wider audit window).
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
        let approved: BTreeSet<String> = self
            .approved_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|status| normalize_token(status))
            .filter(|status| !status.is_empty())
            .collect();
        let granted: BTreeSet<String> = self
            .granted_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|status| normalize_token(status))
            .filter(|status| !status.is_empty())
            .collect();
        approved.intersection(&granted).cloned().collect()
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
            .granted_statuses
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        if !req
            .granted_statuses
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

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any ticket volume while replaying deterministically offline.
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
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.sampled_tickets == 0
                && self.approved == 0
                && self.retrospectively_approved == 0
                && self.self_approved == 0
                && self.unapproved == 0
                && self.approved_after_implementation == 0
                && self.emergency_pending == 0
                && self.undecided == 0
                && self.jsm_approval_tickets == 0
                && self.workflow_transition_tickets == 0;
        }
        let Some(sum) = self
            .approved
            .checked_add(self.retrospectively_approved)
            .and_then(|n| n.checked_add(self.self_approved))
            .and_then(|n| n.checked_add(self.unapproved))
            .and_then(|n| n.checked_add(self.approved_after_implementation))
            .and_then(|n| n.checked_add(self.emergency_pending))
            .and_then(|n| n.checked_add(self.undecided))
        else {
            return false;
        };
        let Some(rule_sum) = self
            .jsm_approval_tickets
            .checked_add(self.workflow_transition_tickets)
        else {
            return false;
        };
        let Some(unclassified) = self.sampled_tickets.checked_sub(rule_sum) else {
            return false;
        };
        sum == self.sampled_tickets && unclassified <= self.undecided
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized settings.
    pub fn outcome(&self, parameters: &Parameters) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        let normalized = parameters.normalized();
        if !normalized.blocking_keys().is_empty() || !normalized.overlapping_statuses().is_empty() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let emergency_active = normalized.emergency_label.is_some()
            && normalized.retrospective_approval_days.is_some();
        if !emergency_active && (self.retrospectively_approved > 0 || self.emergency_pending > 0) {
            return None;
        }
        if normalized.emergency_label.is_none()
            && normalized.retrospective_approval_days.is_some()
            && (self.self_approved > 0
                || self.unapproved > 0
                || self.approved_after_implementation > 0)
        {
            return None;
        }
        if !normalized.has_approved_statuses() {
            let rule_sum = self
                .jsm_approval_tickets
                .checked_add(self.workflow_transition_tickets)?;
            let unclassified = self.sampled_tickets.checked_sub(rule_sum)?;
            let forced_undecided = unclassified.checked_add(self.workflow_transition_tickets)?;
            if forced_undecided > self.undecided {
                return None;
            }
        }
        if self.self_approved > 0 || self.unapproved > 0 || self.approved_after_implementation > 0 {
            return Some(ContractOutcome::Failed);
        }
        if (self.workflow_transition_tickets > 0 && !normalized.has_approved_statuses())
            || self.emergency_pending > 0
            || self.undecided > 0
            || self.sampled_tickets == 0
        {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] for `jira.access-request-approvals`
/// so portable exports stay within `portable::MAX_BYTES` (64 KiB) while replaying offline.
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
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.sampled_tickets == 0
                && self.approved == 0
                && self.self_approved == 0
                && self.unapproved == 0
                && self.approved_after_grant == 0
                && self.undecided == 0
                && self.jsm_approval_tickets == 0
                && self.workflow_transition_tickets == 0;
        }
        let Some(sum) = self
            .approved
            .checked_add(self.self_approved)
            .and_then(|n| n.checked_add(self.unapproved))
            .and_then(|n| n.checked_add(self.approved_after_grant))
            .and_then(|n| n.checked_add(self.undecided))
        else {
            return false;
        };
        let Some(rule_sum) = self
            .jsm_approval_tickets
            .checked_add(self.workflow_transition_tickets)
        else {
            return false;
        };
        let Some(unclassified) = self.sampled_tickets.checked_sub(rule_sum) else {
            return false;
        };
        sum == self.sampled_tickets && unclassified <= self.undecided
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized access
    /// settings.
    pub fn outcome(&self, parameters: &AccessParameters) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        let normalized = parameters.normalized();
        if !normalized.blocking_keys().is_empty() || !normalized.overlapping_statuses().is_empty() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !normalized.has_approved_statuses() {
            let rule_sum = self
                .jsm_approval_tickets
                .checked_add(self.workflow_transition_tickets)?;
            let unclassified = self.sampled_tickets.checked_sub(rule_sum)?;
            let forced_undecided = unclassified.checked_add(self.workflow_transition_tickets)?;
            if forced_undecided > self.undecided {
                return None;
            }
        }
        if self.self_approved > 0 || self.unapproved > 0 || self.approved_after_grant > 0 {
            return Some(ContractOutcome::Failed);
        }
        if (self.workflow_transition_tickets > 0 && !normalized.has_approved_statuses())
            || self.undecided > 0
            || self.sampled_tickets == 0
        {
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
    run_health_all(inputs, None, failure)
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
    let mut has_not_service_desk = false;
    let mut has_missing_project_type = false;
    let mut any_queried = false;

    for inputs in std::iter::once(change).chain(access) {
        any_queried |= inputs.queried;
        if !inputs.missing_scopes.is_empty() {
            missing_scopes = true;
        }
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
    if errors.contains(&SourceError::ScopeDenied) || missing_scopes {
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

/// Returns all sorted, deduplicated timestamps at which a ticket entered one of
/// `implemented_statuses` (including `created_at` when created directly in an implemented status
/// or currently in an implemented status with no entering transitions). Returns `None` when the
/// ticket was created or sits in an implemented status without a readable `created_at` timestamp.
pub(crate) fn implementation_entries(
    transitions: &[StatusTransition],
    current_status: &str,
    created_at: Option<DateTime<Utc>>,
    implemented_statuses: &BTreeSet<String>,
) -> Option<Vec<DateTime<Utc>>> {
    let mut entries = Vec::new();
    if created_in_implemented_status(transitions, implemented_statuses) {
        entries.push(created_at?);
    }
    for transition in transitions {
        if let Some(to_status) = transition.to_status.as_deref()
            && implemented_statuses.contains(&normalize_token(to_status))
            && transition
                .from_status
                .as_deref()
                .is_none_or(|from| !implemented_statuses.contains(&normalize_token(from)))
        {
            entries.push(transition.created_at);
        }
    }
    if entries.is_empty() && implemented_statuses.contains(&normalize_token(current_status)) {
        entries.push(created_at?);
    }
    entries.sort();
    entries.dedup();
    Some(entries)
}

fn first_reopen_exit_between(
    transitions: &[StatusTransition],
    implemented_statuses: &BTreeSet<String>,
    after_impl: DateTime<Utc>,
    up_to_next_impl: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    transitions
        .iter()
        .filter(|transition| {
            transition.created_at > after_impl
                && transition.created_at <= up_to_next_impl
                && transition
                    .from_status
                    .as_deref()
                    .is_some_and(|from| implemented_statuses.contains(&normalize_token(from)))
                && transition
                    .to_status
                    .as_deref()
                    .is_none_or(|to| !implemented_statuses.contains(&normalize_token(to)))
        })
        .map(|transition| transition.created_at)
        .min()
}

/// Returns true when the ticket has at least one implementation entry at or after
/// `fetch_window_start` (or any entry if `fetch_window_start` is `None`). Used by `observe()` to
/// decide whether to fetch JSM approvals and remote links.
pub(crate) fn has_implementation_entry_since(
    transitions: &[StatusTransition],
    current_status: &str,
    created_at: Option<DateTime<Utc>>,
    implemented_statuses: &BTreeSet<String>,
    fetch_window_start: Option<DateTime<Utc>>,
) -> bool {
    let Some(entries) = implementation_entries(
        transitions,
        current_status,
        created_at,
        implemented_statuses,
    ) else {
        return false;
    };
    entries
        .into_iter()
        .any(|ts| fetch_window_start.is_none_or(|start| ts >= start))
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

enum JsmRecordEval<'a> {
    Pending,
    Declined {
        completed_at: Option<DateTime<Utc>>,
        missing_created_at: bool,
    },
    IndependentPreImpl {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    SelfApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    IndependentPostImpl {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    MissingIdentity,
    MissingCreatedAt,
}

enum JsmGateVerdict<'a> {
    SelfApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
        reason: String,
    },
    Unapproved {
        reason: String,
    },
    ApprovedAfterImplementation {
        at: DateTime<Utc>,
        actor: &'a Actor,
        reason: String,
    },
    ApproverIdentityMissing {
        reason: String,
    },
    Approved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
}

fn classify_jsm_record<'a>(
    record: &'a ApprovalRecord,
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
) -> JsmRecordEval<'a> {
    match record.final_decision {
        ApprovalDecision::Pending => JsmRecordEval::Pending,
        ApprovalDecision::Declined => JsmRecordEval::Declined {
            completed_at: record.completed_at,
            missing_created_at: require_created_at && record.created_at.is_none(),
        },
        ApprovalDecision::Approved => {
            let Some(completed_at) = record.completed_at else {
                return JsmRecordEval::MissingIdentity;
            };
            let actors = approved_actors(record);
            if actors.is_empty() {
                return JsmRecordEval::MissingIdentity;
            }
            let mut independent: Vec<&Actor> = actors
                .iter()
                .copied()
                .filter(|actor| actor.account_id.trim() != requester_id)
                .collect();
            independent.sort_by(|a, b| a.account_id.cmp(&b.account_id));
            let mut self_actors: Vec<&Actor> = actors
                .iter()
                .copied()
                .filter(|actor| actor.account_id.trim() == requester_id)
                .collect();
            self_actors.sort_by(|a, b| a.account_id.cmp(&b.account_id));

            if completed_at <= implemented_at {
                if let Some(&actor) = independent.first() {
                    if require_created_at && record.created_at.is_none() {
                        JsmRecordEval::MissingCreatedAt
                    } else {
                        JsmRecordEval::IndependentPreImpl {
                            at: completed_at,
                            actor,
                        }
                    }
                } else {
                    JsmRecordEval::SelfApproved {
                        at: completed_at,
                        actor: self_actors[0],
                    }
                }
            } else if independent.is_empty() {
                JsmRecordEval::SelfApproved {
                    at: completed_at,
                    actor: self_actors[0],
                }
            } else {
                JsmRecordEval::IndependentPostImpl {
                    at: completed_at,
                    actor: independent[0],
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalDomain {
    Change,
    AccessRequest,
}

impl ApprovalDomain {
    fn post_action_standing(self) -> TicketStanding {
        match self {
            Self::Change => TicketStanding::ApprovedAfterImplementation,
            Self::AccessRequest => TicketStanding::ApprovedAfterGrant,
        }
    }

    fn action_noun(self) -> &'static str {
        match self {
            Self::Change => "implementation",
            Self::AccessRequest => "access was granted",
        }
    }

    fn pre_action_adj(self) -> &'static str {
        match self {
            Self::Change => "pre-implementation",
            Self::AccessRequest => "pre-grant",
        }
    }

    fn status_noun(self) -> &'static str {
        match self {
            Self::Change => "an implemented status",
            Self::AccessRequest => "an access-granted status",
        }
    }

    fn statuses_noun(self) -> &'static str {
        match self {
            Self::Change => "implemented statuses",
            Self::AccessRequest => "access-granted statuses",
        }
    }

    fn prior_cycle_phrase(self) -> &'static str {
        match self {
            Self::Change => "after the previous implementation before re-implementation",
            Self::AccessRequest => "after the previous grant before re-grant",
        }
    }
}

fn evaluate_jsm_gate<'a>(
    records: &[&'a ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    domain: ApprovalDomain,
) -> JsmGateVerdict<'a> {
    let evals: Vec<JsmRecordEval<'a>> = records
        .iter()
        .map(|rec| classify_jsm_record(rec, requester_id, implemented_at, require_created_at))
        .collect();

    let latest_valid: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmRecordEval::IndependentPreImpl { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    if let Some((at, actor)) = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmRecordEval::SelfApproved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .min_by_key(|(at, actor)| (*at, actor.account_id.as_str()))
    {
        let reason = if at <= implemented_at {
            format!(
                "Self-approved by the ticket requester via a Jira Service Management approval record before {}; an independent approver is required.",
                domain.action_noun(),
            )
        } else {
            format!(
                "Self-approved by the ticket requester via a Jira Service Management approval record after {}; independent {} approval is required.",
                domain.action_noun(),
                domain.pre_action_adj(),
            )
        };
        return JsmGateVerdict::SelfApproved { at, actor, reason };
    }

    if evals
        .iter()
        .any(|eval| matches!(eval, JsmRecordEval::Pending))
    {
        return JsmGateVerdict::Unapproved {
            reason: format!(
                "A Jira Service Management approval gate is still pending after {}.",
                domain.action_noun(),
            ),
        };
    }

    let has_unsuperseded_declined = evals.iter().any(|eval| match *eval {
        JsmRecordEval::Declined { completed_at, .. } => {
            !matches!((completed_at, latest_valid), (Some(d_at), Some((v_at, _))) if v_at > d_at)
        }
        _ => false,
    });
    if has_unsuperseded_declined {
        return JsmGateVerdict::Unapproved {
            reason: "A Jira Service Management approval gate was declined and not superseded by a later independent approval."
                .to_owned(),
        };
    }

    if let Some((at, actor)) = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmRecordEval::IndependentPostImpl { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())))
    {
        return JsmGateVerdict::ApprovedAfterImplementation {
            at,
            actor,
            reason: format!(
                "Approved via Jira Service Management approval record only after the ticket reached {}.",
                domain.status_noun(),
            ),
        };
    }

    if evals
        .iter()
        .any(|eval| matches!(eval, JsmRecordEval::MissingIdentity))
    {
        return JsmGateVerdict::ApproverIdentityMissing {
            reason: "A Jira Service Management approval record has finalDecision=approved but lacks a completion timestamp or approving accountId."
                .to_owned(),
        };
    }

    if evals.iter().any(|eval| {
        matches!(
            eval,
            JsmRecordEval::MissingCreatedAt
                | JsmRecordEval::Declined {
                    missing_created_at: true,
                    ..
                }
        )
    }) {
        return JsmGateVerdict::ApproverIdentityMissing {
            reason: match domain {
                ApprovalDomain::Change => "A Jira Service Management approval record on a reopened cycle lacks a createdDate timestamp, so creation after the prior implementation cannot be verified.".to_owned(),
                ApprovalDomain::AccessRequest => "A Jira Service Management approval record on a reopened cycle lacks a createdDate timestamp, so creation after the prior grant cannot be verified.".to_owned(),
            },
        };
    }

    let (at, actor) = latest_valid.expect("non-empty JSM gate without failures must be approved");
    JsmGateVerdict::Approved { at, actor }
}

#[derive(Clone, Copy)]
enum EmergencyPolicy<'a> {
    /// Both `emergency_label` and `retrospective_approval_days` are unset, or `emergency_label`
    /// is set and this ticket does not carry it.
    Inactive,
    /// `retrospective_approval_days` is set while `emergency_label` is unset: any ticket lacking
    /// valid pre-implementation approval is undecided (`SettingNotSet`, missing `emergency_label`).
    MissingLabel,
    /// `emergency_label` is set and matched on this ticket while `retrospective_approval_days` is
    /// unset: if lacking valid pre-implementation approval, undecided (`SettingNotSet`, missing
    /// `retrospective_approval_days`).
    MissingDays { matched_label: &'a str },
    /// Both emergency settings are set and this ticket carries `matched_label`.
    Active {
        matched_label: &'a str,
        window: Duration,
        observed_at: DateTime<Utc>,
    },
}

#[derive(Clone, Copy)]
struct EmergencyContext<'a> {
    matched_label: &'a str,
    deadline: DateTime<Utc>,
    approval_upper: DateTime<Utc>,
    observed_at: DateTime<Utc>,
}

fn matched_emergency_label<'a>(labels: &[String], parameters: &'a Parameters) -> Option<&'a str> {
    let configured = parameters.emergency_label.as_deref()?;
    labels
        .iter()
        .any(|label| normalize_token(label) == configured)
        .then_some(configured)
}

fn ticket_emergency_policy<'a>(
    matched_label: Option<&'a str>,
    parameters: &'a Parameters,
    observed_at: DateTime<Utc>,
) -> Result<EmergencyPolicy<'a>, ReplayError> {
    match (
        parameters.emergency_label.as_deref(),
        parameters.retrospective_approval_days,
    ) {
        (None, None) => Ok(EmergencyPolicy::Inactive),
        (None, Some(_)) => Ok(EmergencyPolicy::MissingLabel),
        (Some(_), None) => Ok(match matched_label {
            Some(label) => EmergencyPolicy::MissingDays {
                matched_label: label,
            },
            None => EmergencyPolicy::Inactive,
        }),
        (Some(_), Some(days)) => match matched_label {
            Some(label) => {
                let window =
                    Duration::try_days(i64::from(days)).ok_or(ReplayError::CountOverflow)?;
                Ok(EmergencyPolicy::Active {
                    matched_label: label,
                    window,
                    observed_at,
                })
            }
            None => Ok(EmergencyPolicy::Inactive),
        },
    }
}

enum JsmEmergencyRecordEval<'a> {
    Pending,
    Declined {
        completed_at: Option<DateTime<Utc>>,
        missing_created_at: bool,
    },
    IndependentPreImpl {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    IndependentRetroTimely {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    IndependentRetroLate {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    SelfApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    MissingIdentity,
    MissingCreatedAt,
}

enum JsmEmergencyGateVerdict<'a> {
    SelfApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
        reason: String,
    },
    Unapproved {
        reason: String,
    },
    ApprovedAfterImplementation {
        at: DateTime<Utc>,
        actor: &'a Actor,
        reason: String,
    },
    ApproverIdentityMissing {
        reason: String,
    },
    EmergencyApprovalPending {
        at: Option<DateTime<Utc>>,
        actor: Option<&'a Actor>,
        reason: String,
    },
    RetrospectivelyApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    ApprovedPreImpl {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
}

fn classify_jsm_record_emergency<'a>(
    record: &'a ApprovalRecord,
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    approval_upper: DateTime<Utc>,
    require_created_at: bool,
) -> JsmEmergencyRecordEval<'a> {
    match record.final_decision {
        ApprovalDecision::Pending => JsmEmergencyRecordEval::Pending,
        ApprovalDecision::Declined => JsmEmergencyRecordEval::Declined {
            completed_at: record.completed_at,
            missing_created_at: require_created_at && record.created_at.is_none(),
        },
        ApprovalDecision::Approved => {
            let Some(completed_at) = record.completed_at else {
                return JsmEmergencyRecordEval::MissingIdentity;
            };
            let actors = approved_actors(record);
            if actors.is_empty() {
                return JsmEmergencyRecordEval::MissingIdentity;
            }
            let mut independent: Vec<&Actor> = actors
                .iter()
                .copied()
                .filter(|actor| actor.account_id.trim() != requester_id)
                .collect();
            independent.sort_by(|a, b| a.account_id.cmp(&b.account_id));
            let mut self_actors: Vec<&Actor> = actors
                .iter()
                .copied()
                .filter(|actor| actor.account_id.trim() == requester_id)
                .collect();
            self_actors.sort_by(|a, b| a.account_id.cmp(&b.account_id));

            if let Some(&actor) = independent.first() {
                if require_created_at && record.created_at.is_none() {
                    JsmEmergencyRecordEval::MissingCreatedAt
                } else if completed_at <= implemented_at {
                    JsmEmergencyRecordEval::IndependentPreImpl {
                        at: completed_at,
                        actor,
                    }
                } else if completed_at <= approval_upper {
                    JsmEmergencyRecordEval::IndependentRetroTimely {
                        at: completed_at,
                        actor,
                    }
                } else {
                    JsmEmergencyRecordEval::IndependentRetroLate {
                        at: completed_at,
                        actor,
                    }
                }
            } else {
                JsmEmergencyRecordEval::SelfApproved {
                    at: completed_at,
                    actor: self_actors[0],
                }
            }
        }
    }
}

fn evaluate_jsm_gate_emergency<'a>(
    records: &[&'a ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    ctx: EmergencyContext<'_>,
) -> JsmEmergencyGateVerdict<'a> {
    let evals: Vec<JsmEmergencyRecordEval<'a>> = records
        .iter()
        .map(|rec| {
            classify_jsm_record_emergency(
                rec,
                requester_id,
                implemented_at,
                ctx.approval_upper,
                require_created_at,
            )
        })
        .collect();
    let deadline_text = when(Some(ctx.deadline));
    let within_window = ctx.observed_at <= ctx.deadline;

    let latest_valid_pre: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmEmergencyRecordEval::IndependentPreImpl { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    let latest_valid_retro: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmEmergencyRecordEval::IndependentRetroTimely { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    let latest_valid_any: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmEmergencyRecordEval::IndependentPreImpl { at, actor }
            | JsmEmergencyRecordEval::IndependentRetroTimely { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    let latest_late: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmEmergencyRecordEval::IndependentRetroLate { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    let earliest_self: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmEmergencyRecordEval::SelfApproved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .min_by_key(|(at, actor)| (*at, actor.account_id.as_str()));

    if evals
        .iter()
        .any(|eval| matches!(eval, JsmEmergencyRecordEval::Pending))
    {
        return if within_window {
            JsmEmergencyGateVerdict::EmergencyApprovalPending {
                at: None,
                actor: None,
                reason: format!(
                    "Emergency ticket (label '{}') has a pending Jira Service Management approval gate; awaits independent retrospective approval until {deadline_text}.",
                    ctx.matched_label,
                ),
            }
        } else {
            JsmEmergencyGateVerdict::Unapproved {
                reason: format!(
                    "Emergency ticket (label '{}') passed its retrospective approval deadline ({deadline_text}) with a Jira Service Management approval gate still pending.",
                    ctx.matched_label,
                ),
            }
        };
    }

    let has_unsuperseded_declined = evals.iter().any(|eval| match *eval {
        JsmEmergencyRecordEval::Declined { completed_at, .. } => {
            !matches!((completed_at, latest_valid_any), (Some(d_at), Some((v_at, _))) if v_at > d_at)
        }
        _ => false,
    });
    if has_unsuperseded_declined {
        let late_supersedes_all_declines = latest_late.is_some()
            && evals.iter().all(|eval| match *eval {
                JsmEmergencyRecordEval::Declined { completed_at, .. } => {
                    matches!((completed_at, latest_late), (Some(d_at), Some((l_at, _))) if l_at > d_at)
                }
                _ => true,
            });
        if late_supersedes_all_declines && let Some((at, actor)) = latest_late {
            return JsmEmergencyGateVerdict::ApprovedAfterImplementation {
                at,
                actor,
                reason: format!(
                    "Emergency ticket (label '{}') received independent Jira Service Management approval only after the retrospective approval deadline ({deadline_text}).",
                    ctx.matched_label,
                ),
            };
        }
        return if within_window {
            JsmEmergencyGateVerdict::EmergencyApprovalPending {
                at: None,
                actor: None,
                reason: format!(
                    "Emergency ticket (label '{}') has a declined Jira Service Management approval gate not yet superseded by an independent approval; awaits retrospective approval until {deadline_text}.",
                    ctx.matched_label,
                ),
            }
        } else {
            JsmEmergencyGateVerdict::Unapproved {
                reason: format!(
                    "Emergency ticket (label '{}') passed its retrospective approval deadline ({deadline_text}) with a declined Jira Service Management approval gate not superseded by a timely independent approval.",
                    ctx.matched_label,
                ),
            }
        };
    }

    if evals.iter().any(|eval| {
        matches!(
            eval,
            JsmEmergencyRecordEval::MissingIdentity
                | JsmEmergencyRecordEval::MissingCreatedAt
                | JsmEmergencyRecordEval::Declined {
                    missing_created_at: true,
                    ..
                }
        )
    }) {
        return if within_window {
            JsmEmergencyGateVerdict::ApproverIdentityMissing {
                reason: format!(
                    "Emergency ticket (label '{}') has a Jira Service Management approval record missing completion, creation, or approver identity metadata; awaits verifiable independent retrospective approval until {deadline_text}.",
                    ctx.matched_label,
                ),
            }
        } else {
            JsmEmergencyGateVerdict::Unapproved {
                reason: format!(
                    "Emergency ticket (label '{}') passed its retrospective approval deadline ({deadline_text}) without a verifiable independent Jira Service Management approval.",
                    ctx.matched_label,
                ),
            }
        };
    }

    if let Some((at, actor)) = latest_valid_retro {
        return JsmEmergencyGateVerdict::RetrospectivelyApproved { at, actor };
    }

    if let Some((at, actor)) = latest_valid_pre
        && earliest_self.is_none()
    {
        return JsmEmergencyGateVerdict::ApprovedPreImpl { at, actor };
    }

    if let Some((at, actor)) = latest_late {
        return JsmEmergencyGateVerdict::ApprovedAfterImplementation {
            at,
            actor,
            reason: format!(
                "Emergency ticket (label '{}') received independent Jira Service Management approval only after the retrospective approval deadline ({deadline_text}).",
                ctx.matched_label,
            ),
        };
    }

    if let Some((at, actor)) = earliest_self {
        return if within_window {
            JsmEmergencyGateVerdict::EmergencyApprovalPending {
                at: Some(at),
                actor: Some(actor),
                reason: format!(
                    "Emergency ticket (label '{}') only has self-approval by the requester; awaits independent Jira Service Management retrospective approval until {deadline_text}.",
                    ctx.matched_label,
                ),
            }
        } else {
            JsmEmergencyGateVerdict::SelfApproved {
                at,
                actor,
                reason: format!(
                    "Emergency ticket (label '{}') passed its retrospective approval deadline ({deadline_text}) with only self-approval by the requester.",
                    ctx.matched_label,
                ),
            }
        };
    }

    if within_window {
        JsmEmergencyGateVerdict::EmergencyApprovalPending {
            at: None,
            actor: None,
            reason: format!(
                "Emergency ticket (label '{}') awaits independent Jira Service Management retrospective approval until {deadline_text}.",
                ctx.matched_label,
            ),
        }
    } else {
        JsmEmergencyGateVerdict::Unapproved {
            reason: format!(
                "Emergency ticket (label '{}') passed its retrospective approval deadline ({deadline_text}) without an independent Jira Service Management approval.",
                ctx.matched_label,
            ),
        }
    }
}

fn evaluate_jsm_active_records_emergency(
    active_records: &[&ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    ctx: EmergencyContext<'_>,
) -> (TicketStanding, Option<Actor>, Option<DateTime<Utc>>, String) {
    let mut gates: BTreeMap<JsmGateKey, Vec<&ApprovalRecord>> = BTreeMap::new();
    for (index, &record) in active_records.iter().enumerate() {
        let gate_key = match record
            .name
            .as_deref()
            .map(normalize_token)
            .filter(|name| !name.is_empty())
        {
            Some(name) => JsmGateKey::Named(name),
            None => JsmGateKey::Unnamed(index),
        };
        gates.entry(gate_key).or_default().push(record);
    }

    let verdicts: Vec<JsmEmergencyGateVerdict<'_>> = gates
        .values()
        .map(|gate| {
            evaluate_jsm_gate_emergency(gate, requester_id, implemented_at, require_created_at, ctx)
        })
        .collect();

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmEmergencyGateVerdict::SelfApproved { at, actor, reason } => {
                Some((*at, *actor, reason))
            }
            _ => None,
        })
        .min_by_key(|&(at, actor, reason)| (at, actor.account_id.as_str(), reason.as_str()))
    {
        return (
            TicketStanding::SelfApproved,
            Some(actor.clone()),
            Some(at),
            reason.clone(),
        );
    }

    if let Some(reason) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmEmergencyGateVerdict::Unapproved { reason } => Some(reason),
            _ => None,
        })
        .min()
    {
        return (TicketStanding::Unapproved, None, None, reason.clone());
    }

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmEmergencyGateVerdict::ApprovedAfterImplementation { at, actor, reason } => {
                Some((*at, *actor, reason))
            }
            _ => None,
        })
        .max_by_key(|(at, actor, _)| (*at, Reverse(actor.account_id.as_str())))
    {
        return (
            TicketStanding::ApprovedAfterImplementation,
            Some(actor.clone()),
            Some(at),
            reason.clone(),
        );
    }

    if let Some(reason) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmEmergencyGateVerdict::ApproverIdentityMissing { reason } => Some(reason),
            _ => None,
        })
        .min()
    {
        return (
            TicketStanding::ApproverIdentityMissing,
            None,
            None,
            reason.clone(),
        );
    }

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmEmergencyGateVerdict::EmergencyApprovalPending { at, actor, reason } => {
                Some((*at, *actor, reason))
            }
            _ => None,
        })
        .min_by_key(|(_, _, reason)| reason.as_str())
    {
        return (
            TicketStanding::EmergencyApprovalPending,
            actor.cloned(),
            at,
            reason.clone(),
        );
    }

    if let Some((at, actor)) = verdicts
        .iter()
        .filter_map(|verdict| match *verdict {
            JsmEmergencyGateVerdict::RetrospectivelyApproved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())))
    {
        return (
            TicketStanding::RetrospectivelyApproved,
            Some(actor.clone()),
            Some(at),
            format!(
                "Emergency ticket (label '{}') retrospectively approved via Jira Service Management approval record by someone other than the requester before the retrospective deadline ({}).",
                ctx.matched_label,
                when(Some(ctx.deadline)),
            ),
        );
    }

    let (at, actor) = verdicts
        .iter()
        .filter_map(|verdict| match *verdict {
            JsmEmergencyGateVerdict::ApprovedPreImpl { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())))
        .expect("non-empty JSM emergency gates without failures must have an approval");

    (
        TicketStanding::Approved,
        Some(actor.clone()),
        Some(at),
        "Approved via Jira Service Management approval record by someone other than the requester before implementation."
            .to_owned(),
    )
}

struct CycleOutcome {
    standing: TicketStanding,
    approver: Option<Actor>,
    approval_at: Option<DateTime<Utc>>,
    implemented_at: DateTime<Utc>,
    retrospective_deadline: Option<DateTime<Utc>>,
    missing_parameter: Option<&'static str>,
    reason: String,
}

fn aggregate_cycle_outcomes(mut outcomes: Vec<CycleOutcome>) -> CycleOutcome {
    for target in [
        TicketStanding::SelfApproved,
        TicketStanding::Unapproved,
        TicketStanding::ApprovedAfterImplementation,
        TicketStanding::ApprovedAfterGrant,
        TicketStanding::UnreadableHistory,
        TicketStanding::ApproverIdentityMissing,
        TicketStanding::SettingNotSet,
        TicketStanding::EmergencyApprovalPending,
        TicketStanding::RetrospectivelyApproved,
    ] {
        if let Some(pos) = outcomes.iter().position(|cycle| cycle.standing == target) {
            return outcomes.swap_remove(pos);
        }
    }
    outcomes
        .pop()
        .expect("at least one in-window implementation cycle must be evaluated")
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum JsmGateKey {
    Named(String),
    Unnamed(usize),
}

fn evaluate_jsm_active_records(
    active_records: &[&ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    domain: ApprovalDomain,
) -> (TicketStanding, Option<Actor>, Option<DateTime<Utc>>, String) {
    let mut gates: BTreeMap<JsmGateKey, Vec<&ApprovalRecord>> = BTreeMap::new();
    for (index, &record) in active_records.iter().enumerate() {
        let gate_key = match record
            .name
            .as_deref()
            .map(normalize_token)
            .filter(|name| !name.is_empty())
        {
            Some(name) => JsmGateKey::Named(name),
            None => JsmGateKey::Unnamed(index),
        };
        gates.entry(gate_key).or_default().push(record);
    }

    let verdicts: Vec<JsmGateVerdict<'_>> = gates
        .values()
        .map(|gate| {
            evaluate_jsm_gate(
                gate,
                requester_id,
                implemented_at,
                require_created_at,
                domain,
            )
        })
        .collect();

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::SelfApproved { at, actor, reason } => Some((*at, *actor, reason)),
            _ => None,
        })
        .min_by_key(|&(at, actor, reason)| (at, actor.account_id.as_str(), reason.as_str()))
    {
        return (
            TicketStanding::SelfApproved,
            Some(actor.clone()),
            Some(at),
            reason.clone(),
        );
    }

    if let Some(reason) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::Unapproved { reason } => Some(reason),
            _ => None,
        })
        .min()
    {
        return (TicketStanding::Unapproved, None, None, reason.clone());
    }

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::ApprovedAfterImplementation { at, actor, reason } => {
                Some((*at, *actor, reason))
            }
            _ => None,
        })
        .max_by_key(|(at, actor, _)| (*at, Reverse(actor.account_id.as_str())))
    {
        return (
            domain.post_action_standing(),
            Some(actor.clone()),
            Some(at),
            reason.clone(),
        );
    }

    if let Some(reason) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::ApproverIdentityMissing { reason } => Some(reason),
            _ => None,
        })
        .min()
    {
        return (
            TicketStanding::ApproverIdentityMissing,
            None,
            None,
            reason.clone(),
        );
    }

    let (at, actor) = verdicts
        .iter()
        .filter_map(|verdict| match *verdict {
            JsmGateVerdict::Approved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())))
        .expect("non-empty JSM gates without failures must have an approval");

    (
        TicketStanding::Approved,
        Some(actor.clone()),
        Some(at),
        format!(
            "Approved via Jira Service Management approval record by someone other than the requester before {}.",
            domain.action_noun(),
        ),
    )
}

struct JsmCycleBounds {
    cycle_impl: DateTime<Utc>,
    cycle_prior: Option<DateTime<Utc>>,
    cycle_reopen: Option<DateTime<Utc>>,
    next_impl: Option<DateTime<Utc>>,
    next_reopen: Option<DateTime<Utc>>,
}

fn evaluate_jsm_cycle(
    records: &[ApprovalRecord],
    requester_id: &str,
    bounds: JsmCycleBounds,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome, ReplayError> {
    let JsmCycleBounds {
        cycle_impl,
        cycle_prior,
        cycle_reopen,
        next_impl,
        next_reopen,
    } = bounds;
    if cycle_prior.is_some() && cycle_reopen.is_none() {
        return Ok(CycleOutcome {
            standing: TicketStanding::UnreadableHistory,
            approver: None,
            approval_at: None,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason: format!(
                "Ticket re-entered {} without a recorded transition out of {}, so post-reopen approval cannot be verified.",
                domain.status_noun(),
                domain.statuses_noun(),
            ),
        });
    }

    let require_created_at = cycle_prior.is_some();
    let from_earlier_cycle = |record: &ApprovalRecord| -> bool {
        cycle_prior.is_some_and(|prior| record.created_at.is_some_and(|cr| cr <= prior))
            || cycle_reopen.is_some_and(|at| record.completed_at.is_some_and(|co| co <= at))
    };

    let unapproved_reason = || {
        if cycle_prior.is_some() && !records.is_empty() {
            format!(
                "No Jira Service Management approval was recorded {}.",
                domain.prior_cycle_phrase(),
            )
        } else {
            format!(
                "No Jira Service Management approval was recorded before {}.",
                domain.action_noun(),
            )
        }
    };

    let (standing, approver, approval_at, reason) = match next_impl {
        Some(next_at) => {
            let completed_upper = next_reopen.unwrap_or(cycle_impl);
            let cycle_records: Vec<&ApprovalRecord> = records
                .iter()
                .filter(|record| {
                    !from_earlier_cycle(record)
                        && (record.created_at.is_some_and(|cr| cr <= cycle_impl)
                            || record.completed_at.is_some_and(|co| co <= completed_upper))
                })
                .collect();
            if !cycle_records.is_empty() {
                evaluate_jsm_active_records(
                    &cycle_records,
                    requester_id,
                    cycle_impl,
                    require_created_at,
                    domain,
                )
            } else {
                let post_impl_approved: Vec<&ApprovalRecord> = records
                    .iter()
                    .filter(|record| {
                        !from_earlier_cycle(record)
                            && record.final_decision == ApprovalDecision::Approved
                            && record
                                .completed_at
                                .is_some_and(|c| c > cycle_impl && c <= next_at)
                            && !approved_actors(record).is_empty()
                    })
                    .collect();
                if !post_impl_approved.is_empty() {
                    evaluate_jsm_active_records(
                        &post_impl_approved,
                        requester_id,
                        cycle_impl,
                        require_created_at,
                        domain,
                    )
                } else {
                    (TicketStanding::Unapproved, None, None, unapproved_reason())
                }
            }
        }
        None => {
            let active_records: Vec<&ApprovalRecord> = records
                .iter()
                .filter(|record| !from_earlier_cycle(record))
                .collect();
            if active_records.is_empty() {
                (TicketStanding::Unapproved, None, None, unapproved_reason())
            } else {
                evaluate_jsm_active_records(
                    &active_records,
                    requester_id,
                    cycle_impl,
                    require_created_at,
                    domain,
                )
            }
        }
    };

    if standing == TicketStanding::Approved {
        return Ok(CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason,
        });
    }

    match emergency {
        EmergencyPolicy::Inactive => Ok(CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason,
        }),
        EmergencyPolicy::MissingLabel => Ok(CycleOutcome {
            standing: TicketStanding::SettingNotSet,
            approver: None,
            approval_at: None,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: Some(EMERGENCY_LABEL.key),
            reason: "Ticket lacks independent pre-implementation approval and emergency_label is not set, so emergency retrospective approval eligibility cannot be determined."
                .to_owned(),
        }),
        EmergencyPolicy::MissingDays { matched_label } => Ok(CycleOutcome {
            standing: TicketStanding::SettingNotSet,
            approver: None,
            approval_at: None,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: Some(RETROSPECTIVE_APPROVAL_DAYS.key),
            reason: format!(
                "Ticket carries emergency label '{matched_label}' and lacks independent pre-implementation approval, but retrospective_approval_days is not set."
            ),
        }),
        EmergencyPolicy::Active {
            matched_label,
            window,
            observed_at,
        } => {
            let deadline = cycle_impl
                .checked_add_signed(window)
                .ok_or(ReplayError::CountOverflow)?;
            let approval_upper = next_impl.map_or(deadline, |next| deadline.min(next));
            let ctx = EmergencyContext {
                matched_label,
                deadline,
                approval_upper,
                observed_at,
            };
            let emergency_records: Vec<&ApprovalRecord> = match next_impl {
                Some(next_at) => records
                    .iter()
                    .filter(|record| {
                        !from_earlier_cycle(record)
                            && (record.created_at.is_some_and(|cr| cr <= cycle_impl)
                                || record.completed_at.is_some_and(|co| co <= next_at))
                    })
                    .collect(),
                None => records
                    .iter()
                    .filter(|record| !from_earlier_cycle(record))
                    .collect(),
            };
            let (e_standing, e_approver, e_approval_at, e_reason) = if emergency_records.is_empty()
            {
                let deadline_text = when(Some(deadline));
                if observed_at <= deadline {
                    (
                        TicketStanding::EmergencyApprovalPending,
                        None,
                        None,
                        format!(
                            "Emergency ticket (label '{matched_label}') awaits independent Jira Service Management retrospective approval until {deadline_text}."
                        ),
                    )
                } else {
                    (
                        TicketStanding::Unapproved,
                        None,
                        None,
                        format!(
                            "Emergency ticket (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) without an independent Jira Service Management approval."
                        ),
                    )
                }
            } else {
                evaluate_jsm_active_records_emergency(
                    &emergency_records,
                    requester_id,
                    cycle_impl,
                    require_created_at,
                    ctx,
                )
            };
            Ok(CycleOutcome {
                standing: e_standing,
                approver: e_approver,
                approval_at: e_approval_at,
                implemented_at: cycle_impl,
                retrospective_deadline: Some(deadline),
                missing_parameter: None,
                reason: e_reason,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_jsm_cycles(
    records: &[ApprovalRecord],
    transitions: &[StatusTransition],
    implemented_statuses: &BTreeSet<String>,
    requester_id: &str,
    entries: &[DateTime<Utc>],
    first_in_window_idx: usize,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome, ReplayError> {
    let mut outcomes = Vec::with_capacity(entries.len().saturating_sub(first_in_window_idx));
    for idx in first_in_window_idx..entries.len() {
        let cycle_impl = entries[idx];
        let cycle_prior = idx.checked_sub(1).map(|prev| entries[prev]);
        let cycle_reopen = cycle_prior.and_then(|prior| {
            first_reopen_exit_between(transitions, implemented_statuses, prior, cycle_impl)
        });
        let next_impl = entries.get(idx + 1).copied();
        let next_reopen = next_impl.and_then(|next| {
            first_reopen_exit_between(transitions, implemented_statuses, cycle_impl, next)
        });
        outcomes.push(evaluate_jsm_cycle(
            records,
            requester_id,
            JsmCycleBounds {
                cycle_impl,
                cycle_prior,
                cycle_reopen,
                next_impl,
                next_reopen,
            },
            emergency,
            domain,
        )?);
    }
    Ok(aggregate_cycle_outcomes(outcomes))
}

fn actor_id(actor: Option<&Actor>) -> Option<&str> {
    actor
        .map(|a| a.account_id.trim())
        .filter(|id| !id.is_empty())
}

fn is_workflow_approval_transition(
    transition: &StatusTransition,
    approved_statuses: &BTreeSet<String>,
) -> bool {
    let Some(to_status) = transition.to_status.as_deref().map(normalize_token) else {
        return false;
    };
    if !approved_statuses.contains(&to_status) {
        return false;
    }
    let from_status = transition.from_status.as_deref().map(normalize_token);
    from_status.as_deref() != Some(to_status.as_str())
}

fn evaluate_workflow_cycle(
    all_approval_transitions: &[&StatusTransition],
    requester_id: &str,
    cycle_impl: DateTime<Utc>,
    cycle_prior: Option<DateTime<Utc>>,
    next_impl: Option<DateTime<Utc>>,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome, ReplayError> {
    let pre_impl: Vec<&StatusTransition> = all_approval_transitions
        .iter()
        .copied()
        .filter(|transition| {
            cycle_prior.is_none_or(|prior_at| transition.created_at > prior_at)
                && transition.created_at <= cycle_impl
        })
        .collect();

    let mut pre_impl_failure: Option<CycleOutcome> = None;
    let mut pre_impl_self: Option<(DateTime<Utc>, Actor)> = None;

    if !pre_impl.is_empty() {
        let latest_at = pre_impl.iter().map(|t| t.created_at).max().unwrap();
        let latest: Vec<&StatusTransition> = pre_impl
            .into_iter()
            .filter(|transition| transition.created_at == latest_at)
            .collect();

        let mut self_actors: Vec<&Actor> = latest
            .iter()
            .filter_map(|transition| transition.author.as_ref())
            .filter(|actor| actor_id(Some(actor)) == Some(requester_id))
            .collect();
        self_actors.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        if let Some(&actor) = self_actors.first() {
            pre_impl_self = Some((latest_at, actor.clone()));
            pre_impl_failure = Some(CycleOutcome {
                standing: TicketStanding::SelfApproved,
                approver: Some(actor.clone()),
                approval_at: Some(latest_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "Self-approved by the ticket requester via Jira workflow status transition before {}; an independent approver is required.",
                    domain.action_noun(),
                ),
            });
        } else if latest
            .iter()
            .any(|transition| actor_id(transition.author.as_ref()).is_none())
        {
            pre_impl_failure = Some(CycleOutcome {
                standing: TicketStanding::ApproverIdentityMissing,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "The latest {} Jira workflow status transition into an approved status lacked an author accountId.",
                    domain.pre_action_adj(),
                ),
            });
        } else {
            let mut independent: Vec<&Actor> = latest
                .iter()
                .filter_map(|transition| transition.author.as_ref())
                .filter(|actor| actor_id(Some(actor)).is_some_and(|id| id != requester_id))
                .collect();
            independent.sort_by(|a, b| a.account_id.cmp(&b.account_id));
            let actor = independent[0];
            return Ok(CycleOutcome {
                standing: TicketStanding::Approved,
                approver: Some(actor.clone()),
                approval_at: Some(latest_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "Approved via Jira workflow status transition by someone other than the requester before {}.",
                    domain.action_noun(),
                ),
            });
        }
    }

    match emergency {
        EmergencyPolicy::MissingLabel => {
            return Ok(CycleOutcome {
                standing: TicketStanding::SettingNotSet,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: Some(EMERGENCY_LABEL.key),
                reason: "Ticket lacks independent pre-implementation approval and emergency_label is not set, so emergency retrospective approval eligibility cannot be determined."
                    .to_owned(),
            });
        }
        EmergencyPolicy::MissingDays { matched_label } => {
            return Ok(CycleOutcome {
                standing: TicketStanding::SettingNotSet,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: Some(RETROSPECTIVE_APPROVAL_DAYS.key),
                reason: format!(
                    "Ticket carries emergency label '{matched_label}' and lacks independent pre-implementation approval, but retrospective_approval_days is not set."
                ),
            });
        }
        EmergencyPolicy::Active {
            matched_label,
            window,
            observed_at,
        } => {
            let deadline = cycle_impl
                .checked_add_signed(window)
                .ok_or(ReplayError::CountOverflow)?;
            let deadline_text = when(Some(deadline));
            let approval_upper = next_impl.map_or(deadline, |next| deadline.min(next));
            let in_window_retro: Vec<&StatusTransition> = all_approval_transitions
                .iter()
                .copied()
                .filter(|transition| {
                    transition.created_at > cycle_impl && transition.created_at <= approval_upper
                })
                .collect();

            let mut self_fallback = pre_impl_self;
            if !in_window_retro.is_empty() {
                let latest_at = in_window_retro.iter().map(|t| t.created_at).max().unwrap();
                let latest: Vec<&StatusTransition> = in_window_retro
                    .into_iter()
                    .filter(|transition| transition.created_at == latest_at)
                    .collect();

                let mut self_actors: Vec<&Actor> = latest
                    .iter()
                    .filter_map(|transition| transition.author.as_ref())
                    .filter(|actor| actor_id(Some(actor)) == Some(requester_id))
                    .collect();
                self_actors.sort_by(|a, b| a.account_id.cmp(&b.account_id));
                if let Some(&actor) = self_actors.first() {
                    self_fallback = Some((latest_at, actor.clone()));
                } else if latest
                    .iter()
                    .any(|transition| actor_id(transition.author.as_ref()).is_none())
                {
                    return Ok(if observed_at <= deadline {
                        CycleOutcome {
                            standing: TicketStanding::ApproverIdentityMissing,
                            approver: None,
                            approval_at: None,
                            implemented_at: cycle_impl,
                            retrospective_deadline: Some(deadline),
                            missing_parameter: None,
                            reason: format!(
                                "Emergency ticket (label '{matched_label}') has a post-implementation Jira workflow transition into an approved status without an author accountId; awaits verifiable independent retrospective approval until {deadline_text}."
                            ),
                        }
                    } else {
                        CycleOutcome {
                            standing: TicketStanding::Unapproved,
                            approver: None,
                            approval_at: None,
                            implemented_at: cycle_impl,
                            retrospective_deadline: Some(deadline),
                            missing_parameter: None,
                            reason: format!(
                                "Emergency ticket (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) without a verifiable independent Jira workflow status approval."
                            ),
                        }
                    });
                } else {
                    let mut independent: Vec<&Actor> = latest
                        .iter()
                        .filter_map(|transition| transition.author.as_ref())
                        .filter(|actor| actor_id(Some(actor)).is_some_and(|id| id != requester_id))
                        .collect();
                    independent.sort_by(|a, b| a.account_id.cmp(&b.account_id));
                    let actor = independent[0];
                    return Ok(CycleOutcome {
                        standing: TicketStanding::RetrospectivelyApproved,
                        approver: Some(actor.clone()),
                        approval_at: Some(latest_at),
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') retrospectively approved via Jira workflow status transition by someone other than the requester before the retrospective deadline ({deadline_text})."
                        ),
                    });
                }
            }

            let mut late_independent: Vec<(DateTime<Utc>, &Actor)> = all_approval_transitions
                .iter()
                .copied()
                .filter(|transition| {
                    transition.created_at > approval_upper
                        && next_impl.is_none_or(|next_at| transition.created_at <= next_at)
                })
                .filter_map(|transition| {
                    transition
                        .author
                        .as_ref()
                        .filter(|actor| actor_id(Some(actor)).is_some_and(|id| id != requester_id))
                        .map(|actor| (transition.created_at, actor))
                })
                .collect();
            late_independent.sort_by(|a, b| (a.0, &a.1.account_id).cmp(&(b.0, &b.1.account_id)));
            if let Some((at, actor)) = late_independent.first().copied() {
                return Ok(CycleOutcome {
                    standing: TicketStanding::ApprovedAfterImplementation,
                    approver: Some(actor.clone()),
                    approval_at: Some(at),
                    implemented_at: cycle_impl,
                    retrospective_deadline: Some(deadline),
                    missing_parameter: None,
                    reason: format!(
                        "Emergency ticket (label '{matched_label}') received independent Jira workflow status approval only after the retrospective approval deadline ({deadline_text})."
                    ),
                });
            }

            if self_fallback.is_none() {
                let mut late_self: Vec<(DateTime<Utc>, &Actor)> = all_approval_transitions
                    .iter()
                    .copied()
                    .filter(|transition| {
                        transition.created_at > approval_upper
                            && next_impl.is_none_or(|next_at| transition.created_at <= next_at)
                    })
                    .filter_map(|transition| {
                        transition
                            .author
                            .as_ref()
                            .filter(|actor| actor_id(Some(actor)) == Some(requester_id))
                            .map(|actor| (transition.created_at, actor))
                    })
                    .collect();
                late_self.sort_by(|a, b| (a.0, &a.1.account_id).cmp(&(b.0, &b.1.account_id)));
                if let Some((at, actor)) = late_self.first().copied() {
                    self_fallback = Some((at, actor.clone()));
                }
            }

            if observed_at <= deadline {
                return Ok(match self_fallback {
                    Some((at, actor)) => CycleOutcome {
                        standing: TicketStanding::EmergencyApprovalPending,
                        approver: Some(actor),
                        approval_at: Some(at),
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') only has self-approval by the requester; awaits independent Jira workflow status retrospective approval until {deadline_text}."
                        ),
                    },
                    None => CycleOutcome {
                        standing: TicketStanding::EmergencyApprovalPending,
                        approver: None,
                        approval_at: None,
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') awaits independent Jira workflow status retrospective approval until {deadline_text}."
                        ),
                    },
                });
            }

            return Ok(match self_fallback {
                Some((at, actor)) => CycleOutcome {
                    standing: TicketStanding::SelfApproved,
                    approver: Some(actor),
                    approval_at: Some(at),
                    implemented_at: cycle_impl,
                    retrospective_deadline: Some(deadline),
                    missing_parameter: None,
                    reason: format!(
                        "Emergency ticket (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) with only self-approval by the requester."
                    ),
                },
                None => CycleOutcome {
                    standing: TicketStanding::Unapproved,
                    approver: None,
                    approval_at: None,
                    implemented_at: cycle_impl,
                    retrospective_deadline: Some(deadline),
                    missing_parameter: None,
                    reason: format!(
                        "Emergency ticket (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) without an independent Jira workflow status approval."
                    ),
                },
            });
        }
        EmergencyPolicy::Inactive => {
            if let Some(failure) = pre_impl_failure {
                return Ok(failure);
            }
        }
    }

    let mut post_impl: Vec<&StatusTransition> = all_approval_transitions
        .iter()
        .copied()
        .filter(|transition| {
            transition.created_at > cycle_impl
                && next_impl.is_none_or(|next_at| {
                    transition.created_at <= next_at
                        && actor_id(transition.author.as_ref()).is_some()
                })
        })
        .collect();

    if !post_impl.is_empty() {
        post_impl.sort_by_key(|transition| transition.created_at);
        let mut known_actors: Vec<(DateTime<Utc>, &Actor)> = post_impl
            .iter()
            .filter_map(|transition| {
                transition
                    .author
                    .as_ref()
                    .filter(|actor| actor_id(Some(actor)).is_some())
                    .map(|actor| (transition.created_at, actor))
            })
            .collect();
        known_actors.sort_by(|a, b| (a.0, &a.1.account_id).cmp(&(b.0, &b.1.account_id)));
        let all_self = !known_actors.is_empty()
            && known_actors
                .iter()
                .all(|(_, actor)| actor.account_id.trim() == requester_id);
        if all_self {
            let (created_at, actor) = known_actors[0];
            return Ok(CycleOutcome {
                standing: TicketStanding::SelfApproved,
                approver: Some(actor.clone()),
                approval_at: Some(created_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "Self-approved by the ticket requester via Jira workflow status transition after {}; independent {} approval is required.",
                    domain.action_noun(),
                    domain.pre_action_adj(),
                ),
            });
        }
        let independent_after = known_actors
            .into_iter()
            .find(|(_, actor)| actor.account_id.trim() != requester_id);
        let (created_at, actor) = match independent_after {
            Some((at, actor)) => (at, Some(actor.clone())),
            None => (post_impl[0].created_at, None),
        };
        return Ok(CycleOutcome {
            standing: domain.post_action_standing(),
            approver: actor,
            approval_at: Some(created_at),
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason: format!(
                "Approved via Jira workflow status transition only after the ticket reached {}.",
                domain.status_noun(),
            ),
        });
    }

    let reason = if cycle_prior.is_some() && !all_approval_transitions.is_empty() {
        format!(
            "No Jira workflow status transition into an approved status was recorded {}.",
            domain.prior_cycle_phrase(),
        )
    } else {
        format!(
            "No Jira workflow status transition into an approved status was recorded before {}.",
            domain.action_noun(),
        )
    };
    Ok(CycleOutcome {
        standing: TicketStanding::Unapproved,
        approver: None,
        approval_at: None,
        implemented_at: cycle_impl,
        retrospective_deadline: None,
        missing_parameter: None,
        reason,
    })
}

fn evaluate_workflow_cycles(
    transitions: &[StatusTransition],
    approved_statuses: &BTreeSet<String>,
    requester_id: &str,
    entries: &[DateTime<Utc>],
    first_in_window_idx: usize,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome, ReplayError> {
    let all_approval_transitions: Vec<&StatusTransition> = transitions
        .iter()
        .filter(|transition| is_workflow_approval_transition(transition, approved_statuses))
        .collect();
    let mut outcomes = Vec::with_capacity(entries.len().saturating_sub(first_in_window_idx));
    for idx in first_in_window_idx..entries.len() {
        let cycle_prior = idx.checked_sub(1).map(|prev| entries[prev]);
        let next_impl = entries.get(idx + 1).copied();
        outcomes.push(evaluate_workflow_cycle(
            &all_approval_transitions,
            requester_id,
            entries[idx],
            cycle_prior,
            next_impl,
            emergency,
            domain,
        )?);
    }
    Ok(aggregate_cycle_outcomes(outcomes))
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
            "Jira Service Management could not be reached or could not access approval records for this ticket."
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
            "Jira Cloud could not be reached or could not access status history for this issue."
                .to_owned()
        }
    }
}

fn apply_remote_links(
    remote_links: &RemoteLinksFetch,
    coverage: Coverage,
    require_fetched: bool,
) -> (Vec<LinkedPullRequest>, Coverage, bool) {
    match remote_links {
        RemoteLinksFetch::Ok { links } => (links.clone(), coverage, false),
        RemoteLinksFetch::NotRequested if require_fetched => (
            Vec::new(),
            coverage.and(true, CoverageReason::SourceUnavailable),
            false,
        ),
        RemoteLinksFetch::NotRequested => (Vec::new(), coverage, false),
        RemoteLinksFetch::IssueLinkingDisabled => (Vec::new(), coverage, true),
        RemoteLinksFetch::Error { error } => (
            Vec::new(),
            coverage.and(true, coverage_reason(*error)),
            false,
        ),
    }
}

fn checked_inc(counter: &mut u32) -> Result<(), ReplayError> {
    *counter = counter.checked_add(1).ok_or(ReplayError::CountOverflow)?;
    Ok(())
}

fn record_approval_rule(
    judged: &mut JudgedInputs,
    rule: Option<ApprovalRule>,
) -> Result<(), ReplayError> {
    match rule {
        Some(ApprovalRule::JsmApprovalRecord) => checked_inc(&mut judged.jsm_approval_tickets),
        Some(ApprovalRule::WorkflowStatusTransition) => {
            checked_inc(&mut judged.workflow_transition_tickets)
        }
        None => Ok(()),
    }
}

fn record_access_approval_rule(
    judged: &mut AccessJudgedInputs,
    rule: Option<ApprovalRule>,
) -> Result<(), ReplayError> {
    match rule {
        Some(ApprovalRule::JsmApprovalRecord) => checked_inc(&mut judged.jsm_approval_tickets),
        Some(ApprovalRule::WorkflowStatusTransition) => {
            checked_inc(&mut judged.workflow_transition_tickets)
        }
        None => Ok(()),
    }
}

fn push_unique(list: &mut Vec<String>, key: &str) {
    if !list.iter().any(|existing| existing == key) {
        list.push(key.to_owned());
    }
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
    let has_overlap = !normalized.overlapping_statuses().is_empty();

    if !missing_parameters.is_empty() || has_overlap {
        let observed_any = !inputs.tickets.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(error) = inputs.listing_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if !missing_parameters.is_empty() {
            coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        }
        if has_overlap {
            coverage = coverage.and(observed_any, CoverageReason::OverlappingSettings);
        }
        return Ok((
            Assessment {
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
    let approved_set: BTreeSet<String> = normalized
        .approved_statuses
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
    let mut tickets_retrospectively_approved: Vec<String> = Vec::new();
    let mut runtime_missing_parameters: Vec<String> = Vec::new();
    let mut issue_linking_disabled = false;

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !project_set.contains(&normalize_token(&ticket.project_key)) {
            continue;
        }
        if !type_set.is_empty() && !type_set.contains(&normalize_token(&ticket.issue_type)) {
            continue;
        }

        let approval_rule = ticket.approval_rule();
        let matched_label = matched_emergency_label(&ticket.labels, &normalized);
        let emergency_policy =
            ticket_emergency_policy(matched_label, &normalized, inputs.observed_at)?;
        let emergency_label_matched = matched_label.map(str::to_owned);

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
                let (linked_pull_requests, next, disabled) =
                    apply_remote_links(&ticket.remote_links, coverage, false);
                issue_linking_disabled |= disabled;
                coverage = next.and(true, coverage_reason(*error));
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
                record_approval_rule(&mut judged, approval_rule)?;
                ticket_results.push(TicketResult {
                    key: ticket.key.clone(),
                    issue_id: ticket.issue_id.clone(),
                    project_key: ticket.project_key.clone(),
                    issue_type: ticket.issue_type.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_status: ticket.current_status.clone(),
                    approval_rule,
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    emergency_label_matched,
                    retrospective_deadline: None,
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

        let Some(entries) = implementation_entries(
            &transitions,
            &ticket.current_status,
            ticket.created_at,
            &implemented_set,
        ) else {
            let (linked_pull_requests, next, disabled) =
                apply_remote_links(&ticket.remote_links, coverage, false);
            issue_linking_disabled |= disabled;
            coverage = next.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            record_approval_rule(&mut judged, approval_rule)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                approval_rule,
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: None,
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: "Ticket is in an implemented status but lacks both a status transition and a readable created timestamp."
                    .to_owned(),
            });
            continue;
        };

        if let Some(&future_ts) = entries.iter().find(|&&ts| ts > inputs.observed_at) {
            let (linked_pull_requests, next, disabled) =
                apply_remote_links(&ticket.remote_links, coverage, false);
            issue_linking_disabled |= disabled;
            coverage = next.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            record_approval_rule(&mut judged, approval_rule)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                approval_rule,
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(future_ts),
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: "Ticket implementation timestamp is after the run observation time (clock anomaly)."
                    .to_owned(),
            });
            continue;
        }

        let Some(first_in_window_idx) = entries.iter().position(|&ts| ts >= window_start) else {
            continue;
        };
        let default_implemented_at = entries[first_in_window_idx];
        let (linked_pull_requests, next, disabled) =
            apply_remote_links(&ticket.remote_links, coverage, true);
        issue_linking_disabled |= disabled;
        coverage = next;

        checked_inc(&mut judged.sampled_tickets)?;
        record_approval_rule(&mut judged, approval_rule)?;

        let Some(requester_id) = actor_id(ticket.requester.as_ref()) else {
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                approval_rule,
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(default_implemented_at),
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::MissingRequester,
                reason: "Ticket lacks a requester accountId (reporter or creator), so separation of duties cannot be verified."
                    .to_owned(),
            });
            continue;
        };

        let evaluated = match approval_rule {
            Some(ApprovalRule::JsmApprovalRecord) => match &ticket.approvals {
                ApprovalFetch::Ok { records } => {
                    let evaluated = evaluate_jsm_cycles(
                        records,
                        &transitions,
                        &implemented_set,
                        requester_id,
                        &entries,
                        first_in_window_idx,
                        emergency_policy,
                        ApprovalDomain::Change,
                    )?;
                    if evaluated.standing == TicketStanding::UnreadableHistory {
                        coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                    }
                    if let Some(missing_key) = evaluated.missing_parameter {
                        coverage = coverage.and(true, CoverageReason::SettingNotSet);
                        push_unique(&mut runtime_missing_parameters, missing_key);
                    }
                    evaluated
                }
                ApprovalFetch::NotServiceDeskRequest => {
                    coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                    CycleOutcome {
                        standing: TicketStanding::ApprovalRecordUnavailable,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_implemented_at,
                        retrospective_deadline: None,
                        missing_parameter: None,
                        reason: "Jira Service Management returned HTTP 404 for this ticket's approval record (not a JSM customer request or the site's JSM plan does not expose /approval)."
                            .to_owned(),
                    }
                }
                ApprovalFetch::Error { error } => {
                    coverage = coverage.and(true, coverage_reason(*error));
                    CycleOutcome {
                        standing: TicketStanding::UnreadableApproval,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_implemented_at,
                        retrospective_deadline: None,
                        missing_parameter: None,
                        reason: approval_error_reason(*error),
                    }
                }
                ApprovalFetch::NotRequested => {
                    coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                    CycleOutcome {
                        standing: TicketStanding::UnreadableApproval,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_implemented_at,
                        retrospective_deadline: None,
                        missing_parameter: None,
                        reason: "Jira Service Management approval records were not collected for this ticket."
                            .to_owned(),
                    }
                }
            },
            Some(ApprovalRule::WorkflowStatusTransition) => {
                if !normalized.has_approved_statuses() {
                    coverage = coverage.and(true, CoverageReason::SettingNotSet);
                    push_unique(&mut runtime_missing_parameters, APPROVED_STATUSES.key);
                    CycleOutcome {
                        standing: TicketStanding::SettingNotSet,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_implemented_at,
                        retrospective_deadline: None,
                        missing_parameter: Some(APPROVED_STATUSES.key),
                        reason: "Approved statuses (approved_statuses) is not set; non-Service Management projects require approved_statuses to verify workflow-transition approvals."
                            .to_owned(),
                    }
                } else {
                    let evaluated = evaluate_workflow_cycles(
                        &transitions,
                        &approved_set,
                        requester_id,
                        &entries,
                        first_in_window_idx,
                        emergency_policy,
                        ApprovalDomain::Change,
                    )?;
                    if let Some(missing_key) = evaluated.missing_parameter {
                        coverage = coverage.and(true, CoverageReason::SettingNotSet);
                        push_unique(&mut runtime_missing_parameters, missing_key);
                    }
                    evaluated
                }
            }
            None => {
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                CycleOutcome {
                    standing: TicketStanding::UnreadableApproval,
                    approver: None,
                    approval_at: None,
                    implemented_at: default_implemented_at,
                    retrospective_deadline: None,
                    missing_parameter: None,
                    reason: "Jira Cloud did not return projectTypeKey for this ticket, so the approval rule cannot be determined."
                        .to_owned(),
                }
            }
        };

        let CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at,
            retrospective_deadline,
            missing_parameter: _,
            reason,
        } = evaluated;

        match standing {
            TicketStanding::Approved => checked_inc(&mut judged.approved)?,
            TicketStanding::RetrospectivelyApproved => {
                checked_inc(&mut judged.retrospectively_approved)?;
                tickets_retrospectively_approved.push(ticket.key.clone());
            }
            TicketStanding::SelfApproved => {
                checked_inc(&mut judged.self_approved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::Unapproved => {
                checked_inc(&mut judged.unapproved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::ApprovedAfterImplementation | TicketStanding::ApprovedAfterGrant => {
                checked_inc(&mut judged.approved_after_implementation)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::EmergencyApprovalPending => {
                checked_inc(&mut judged.emergency_pending)?;
            }
            TicketStanding::ApprovalRecordUnavailable
            | TicketStanding::UnreadableHistory
            | TicketStanding::UnreadableApproval
            | TicketStanding::MissingRequester
            | TicketStanding::ApproverIdentityMissing
            | TicketStanding::SettingNotSet => {
                checked_inc(&mut judged.undecided)?;
            }
        }

        ticket_results.push(TicketResult {
            key: ticket.key.clone(),
            issue_id: ticket.issue_id.clone(),
            project_key: ticket.project_key.clone(),
            issue_type: ticket.issue_type.clone(),
            labels: ticket.labels.clone(),
            title: ticket.title.clone(),
            current_status: ticket.current_status.clone(),
            approval_rule,
            requester: ticket.requester.clone(),
            approver,
            approval_at,
            implemented_at: Some(implemented_at),
            emergency_label_matched,
            retrospective_deadline,
            transitions,
            linked_pull_requests,
            standing,
            reason,
        });
    }

    tickets_without_approval.sort();
    tickets_without_approval.dedup();
    tickets_retrospectively_approved.sort();
    tickets_retrospectively_approved.dedup();

    let evaluated = judged
        .outcome(&normalized)
        .ok_or(ReplayError::CountOverflow)?;
    let settled = settle(&coverage, evaluated);

    Ok((
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters: runtime_missing_parameters,
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: judged.retrospectively_approved,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: judged.approved_after_implementation,
            approved_after_grant: 0,
            emergency_pending: judged.emergency_pending,
            undecided: judged.undecided,
            issue_linking_disabled,
            tickets: ticket_results,
            tickets_without_approval,
            tickets_retrospectively_approved,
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

fn judge_tickets_v1(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS_V1.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|counts| {
            counts.retrospectively_approved == 0
                && counts.emergency_pending == 0
                && counts.consistent()
        })?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

fn evaluate_access_checked(
    inputs: &Inputs,
    parameters: &AccessParameters,
) -> Result<(Assessment, AccessJudgedInputs), ReplayError> {
    let normalized = parameters.normalized();
    let missing_parameters: Vec<String> = normalized
        .blocking_keys()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let has_overlap = !normalized.overlapping_statuses().is_empty();

    if !missing_parameters.is_empty() || has_overlap {
        let observed_any = !inputs.tickets.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(error) = inputs.listing_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if !missing_parameters.is_empty() {
            coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        }
        if has_overlap {
            coverage = coverage.and(observed_any, CoverageReason::OverlappingSettings);
        }
        return Ok((
            Assessment {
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
            },
            AccessJudgedInputs::default(),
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
            },
            AccessJudgedInputs::default(),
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
    let approved_set: BTreeSet<String> = normalized
        .approved_statuses
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let granted_set: BTreeSet<String> = normalized
        .granted_statuses
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();

    let mut coverage = match inputs.listing_error {
        Some(error) => Coverage::interrupted(true, coverage_reason(error)),
        None => Coverage::complete(),
    };

    let mut judged = AccessJudgedInputs {
        judged: true,
        ..AccessJudgedInputs::default()
    };
    let mut ticket_results: Vec<TicketResult> = Vec::new();
    let mut tickets_without_approval: Vec<String> = Vec::new();
    let mut runtime_missing_parameters: Vec<String> = Vec::new();

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !project_set.contains(&normalize_token(&ticket.project_key)) {
            continue;
        }
        if !type_set.is_empty() && !type_set.contains(&normalize_token(&ticket.issue_type)) {
            continue;
        }

        let approval_rule = ticket.approval_rule();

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
                coverage = coverage.and(true, coverage_reason(*error));
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
                record_access_approval_rule(&mut judged, approval_rule)?;
                ticket_results.push(TicketResult {
                    key: ticket.key.clone(),
                    issue_id: ticket.issue_id.clone(),
                    project_key: ticket.project_key.clone(),
                    issue_type: ticket.issue_type.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_status: ticket.current_status.clone(),
                    approval_rule,
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    emergency_label_matched: None,
                    retrospective_deadline: None,
                    transitions: Vec::new(),
                    linked_pull_requests: Vec::new(),
                    standing: TicketStanding::UnreadableHistory,
                    reason: changelog_error_reason(*error),
                });
                continue;
            }
        };

        if !has_implemented_status_or_transition(&transitions, &ticket.current_status, &granted_set)
        {
            continue;
        }

        let Some(entries) = implementation_entries(
            &transitions,
            &ticket.current_status,
            ticket.created_at,
            &granted_set,
        ) else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            record_access_approval_rule(&mut judged, approval_rule)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                approval_rule,
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: None,
                emergency_label_matched: None,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests: Vec::new(),
                standing: TicketStanding::UnreadableHistory,
                reason: "Ticket is in an access-granted status but lacks both a status transition and a readable created timestamp."
                    .to_owned(),
            });
            continue;
        };

        if let Some(&future_ts) = entries.iter().find(|&&ts| ts > inputs.observed_at) {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            record_access_approval_rule(&mut judged, approval_rule)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                approval_rule,
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(future_ts),
                emergency_label_matched: None,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests: Vec::new(),
                standing: TicketStanding::UnreadableHistory,
                reason: "Ticket access-granted timestamp is after the run observation time (clock anomaly)."
                    .to_owned(),
            });
            continue;
        }

        let Some(first_in_window_idx) = entries.iter().position(|&ts| ts >= window_start) else {
            continue;
        };
        let default_granted_at = entries[first_in_window_idx];

        checked_inc(&mut judged.sampled_tickets)?;
        record_access_approval_rule(&mut judged, approval_rule)?;

        let Some(requester_id) = actor_id(ticket.requester.as_ref()) else {
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                key: ticket.key.clone(),
                issue_id: ticket.issue_id.clone(),
                project_key: ticket.project_key.clone(),
                issue_type: ticket.issue_type.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_status: ticket.current_status.clone(),
                approval_rule,
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(default_granted_at),
                emergency_label_matched: None,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests: Vec::new(),
                standing: TicketStanding::MissingRequester,
                reason: "Ticket lacks a requester accountId (reporter or creator), so separation of duties cannot be verified."
                    .to_owned(),
            });
            continue;
        };

        let evaluated = match approval_rule {
            Some(ApprovalRule::JsmApprovalRecord) => match &ticket.approvals {
                ApprovalFetch::Ok { records } => {
                    let evaluated = evaluate_jsm_cycles(
                        records,
                        &transitions,
                        &granted_set,
                        requester_id,
                        &entries,
                        first_in_window_idx,
                        EmergencyPolicy::Inactive,
                        ApprovalDomain::AccessRequest,
                    )?;
                    if evaluated.standing == TicketStanding::UnreadableHistory {
                        coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                    }
                    evaluated
                }
                ApprovalFetch::NotServiceDeskRequest => {
                    coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                    CycleOutcome {
                        standing: TicketStanding::ApprovalRecordUnavailable,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_granted_at,
                        retrospective_deadline: None,
                        missing_parameter: None,
                        reason: "Jira Service Management returned HTTP 404 for this ticket's approval record (not a JSM customer request or the site's JSM plan does not expose /approval)."
                            .to_owned(),
                    }
                }
                ApprovalFetch::Error { error } => {
                    coverage = coverage.and(true, coverage_reason(*error));
                    CycleOutcome {
                        standing: TicketStanding::UnreadableApproval,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_granted_at,
                        retrospective_deadline: None,
                        missing_parameter: None,
                        reason: approval_error_reason(*error),
                    }
                }
                ApprovalFetch::NotRequested => {
                    coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                    CycleOutcome {
                        standing: TicketStanding::UnreadableApproval,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_granted_at,
                        retrospective_deadline: None,
                        missing_parameter: None,
                        reason: "Jira Service Management approval records were not collected for this ticket."
                            .to_owned(),
                    }
                }
            },
            Some(ApprovalRule::WorkflowStatusTransition) => {
                if !normalized.has_approved_statuses() {
                    coverage = coverage.and(true, CoverageReason::SettingNotSet);
                    push_unique(
                        &mut runtime_missing_parameters,
                        ACCESS_APPROVED_STATUSES.key,
                    );
                    CycleOutcome {
                        standing: TicketStanding::SettingNotSet,
                        approver: None,
                        approval_at: None,
                        implemented_at: default_granted_at,
                        retrospective_deadline: None,
                        missing_parameter: Some(ACCESS_APPROVED_STATUSES.key),
                        reason: "Approved statuses (approved_statuses) is not set; non-Service Management projects require approved_statuses to verify workflow-transition approvals."
                            .to_owned(),
                    }
                } else {
                    evaluate_workflow_cycles(
                        &transitions,
                        &approved_set,
                        requester_id,
                        &entries,
                        first_in_window_idx,
                        EmergencyPolicy::Inactive,
                        ApprovalDomain::AccessRequest,
                    )?
                }
            }
            None => {
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                CycleOutcome {
                    standing: TicketStanding::UnreadableApproval,
                    approver: None,
                    approval_at: None,
                    implemented_at: default_granted_at,
                    retrospective_deadline: None,
                    missing_parameter: None,
                    reason: "Jira Cloud did not return projectTypeKey for this ticket, so the approval rule cannot be determined."
                        .to_owned(),
                }
            }
        };

        let CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at,
            retrospective_deadline: _,
            missing_parameter: _,
            reason,
        } = evaluated;

        match standing {
            TicketStanding::Approved | TicketStanding::RetrospectivelyApproved => {
                checked_inc(&mut judged.approved)?
            }
            TicketStanding::SelfApproved => {
                checked_inc(&mut judged.self_approved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::Unapproved => {
                checked_inc(&mut judged.unapproved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::ApprovedAfterGrant | TicketStanding::ApprovedAfterImplementation => {
                checked_inc(&mut judged.approved_after_grant)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::EmergencyApprovalPending
            | TicketStanding::ApprovalRecordUnavailable
            | TicketStanding::UnreadableHistory
            | TicketStanding::UnreadableApproval
            | TicketStanding::MissingRequester
            | TicketStanding::ApproverIdentityMissing
            | TicketStanding::SettingNotSet => {
                checked_inc(&mut judged.undecided)?;
            }
        }

        ticket_results.push(TicketResult {
            key: ticket.key.clone(),
            issue_id: ticket.issue_id.clone(),
            project_key: ticket.project_key.clone(),
            issue_type: ticket.issue_type.clone(),
            labels: ticket.labels.clone(),
            title: ticket.title.clone(),
            current_status: ticket.current_status.clone(),
            approval_rule,
            requester: ticket.requester.clone(),
            approver,
            approval_at,
            implemented_at: Some(implemented_at),
            emergency_label_matched: None,
            retrospective_deadline: None,
            transitions,
            linked_pull_requests: Vec::new(),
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
            missing_parameters: runtime_missing_parameters,
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: 0,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: 0,
            approved_after_grant: judged.approved_after_grant,
            emergency_pending: 0,
            undecided: judged.undecided,
            issue_linking_disabled: false,
            tickets: ticket_results,
            tickets_without_approval,
            tickets_retrospectively_approved: Vec::new(),
        },
        judged,
    ))
}

/// Evaluates access-request `inputs` under `settings`.
pub fn assess_access(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = AccessParameters::from_settings(settings);
    assess_access_parameters(inputs, &parameters)
}

pub(crate) fn assess_access_parameters(
    inputs: &Inputs,
    parameters: &AccessParameters,
) -> Assessment {
    evaluate_access_checked(inputs, parameters)
        .map(|(assessment, _)| assessment)
        .unwrap_or_else(|_| Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: CoverageState::Unknown,
            coverage_reasons: vec![CoverageReason::SourceUnavailable],
            missing_parameters: Vec::new(),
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
        })
}

fn judge_access_tickets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(ACCESS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AccessJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(AccessJudgedInputs::consistent)?;
    let parameters = AccessParameters::from_settings(&judged.settings);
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

fn ticket_observation(
    ticket: &TicketResult,
    observed_at: DateTime<Utc>,
    remote_links_disabled: bool,
) -> Observation {
    let rule_text = match ticket.approval_rule {
        Some(ApprovalRule::JsmApprovalRecord) => "Rule: JSM approval record",
        Some(ApprovalRule::WorkflowStatusTransition) => "Rule: workflow status transition",
        None => "Rule: undetermined (missing projectTypeKey)",
    };
    let pr_text = if !ticket.linked_pull_requests.is_empty() {
        ticket
            .linked_pull_requests
            .iter()
            .map(|pr| pr.url.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    } else if remote_links_disabled {
        "unavailable (Jira Issue Linking is disabled)".to_owned()
    } else {
        "none".to_owned()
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
    let emergency_text = match (
        ticket.emergency_label_matched.as_deref(),
        ticket.retrospective_deadline,
    ) {
        (Some(matched), Some(deadline)) => format!(
            "; emergency label '{matched}', retrospective deadline {}",
            when(Some(deadline))
        ),
        (Some(matched), None) if ticket.standing == TicketStanding::SettingNotSet => {
            format!("; emergency label '{matched}' (retrospective window unset)")
        }
        _ => String::new(),
    };
    Observation {
        key: obs_key,
        label,
        detail: format!(
            "{rule_text}; requester {}; approver {}; approved {}; implemented {}{emergency_text}; {} status transitions; linked PRs: {pr_text}. {}",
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
/// `.with_settings(...)`, `.with_blocking_settings(...)`, and `.with_overlapping_settings(...)`,
/// and binary-searching per-ticket observations (failing first, then undecided, then approved) so
/// `portable::fits` stays within `portable::MAX_BYTES` (64 KiB).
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
    let overlapping = parameters.overlapping_statuses();
    let (_, judged_inputs) = evaluate_checked(inputs, &parameters)
        .unwrap_or_else(|_| (assessment.clone(), JudgedInputs::default()));
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let window_from = parameters
        .lookback_days
        .and_then(|days| Duration::try_days(i64::from(days)))
        .and_then(|window| finished_at.checked_sub_signed(window));

    let summary_detail = if !assessment.missing_parameters.is_empty()
        && !overlapping.is_empty()
        && assessment.sampled_tickets == 0
    {
        format!(
            "Required Jira approval test settings are unset or invalid, and approved statuses overlap implemented statuses ({}), so tickets could not be judged.",
            overlapping.join(", ")
        )
    } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
        "Required Jira approval test settings are unset or invalid, so tickets could not be judged."
            .to_owned()
    } else if !overlapping.is_empty() {
        format!(
            "Approved statuses and implemented statuses overlap ({}), so pre-implementation approval cannot be established.",
            overlapping.join(", ")
        )
    } else if let Some(error) = inputs.listing_error
        && assessment.sampled_tickets == 0
    {
        listing_error_detail(error).to_owned()
    } else if assessment.sampled_tickets == 0 {
        "No implemented change or access tickets were sampled in the configured projects and audit period; empty listings stay insufficient evidence because Browse projects or issue security levels can hide issues."
            .to_owned()
    } else if assessment.retrospectively_approved > 0 || assessment.emergency_pending > 0 {
        format!(
            "{} of {} sampled Jira tickets passed ({} pre-implementation, {} retrospective emergency approval; {} JSM approval record, {} workflow status transition); {} self-approved, {} unapproved, {} approved after implementation, {} awaiting retrospective approval, {} undecided.",
            assessment
                .approved
                .saturating_add(assessment.retrospectively_approved),
            assessment.sampled_tickets,
            assessment.approved,
            assessment.retrospectively_approved,
            judged_inputs.jsm_approval_tickets,
            judged_inputs.workflow_transition_tickets,
            assessment.self_approved,
            assessment.unapproved,
            assessment.approved_after_implementation,
            assessment.emergency_pending,
            assessment.undecided,
        )
    } else {
        format!(
            "{} of {} sampled Jira tickets have independent pre-implementation approval ({} JSM approval record, {} workflow status transition); {} self-approved, {} unapproved, {} approved after implementation, {} undecided.",
            assessment.approved,
            assessment.sampled_tickets,
            judged_inputs.jsm_approval_tickets,
            judged_inputs.workflow_transition_tickets,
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

    if assessment.issue_linking_disabled {
        facts.push(Observation {
            key: "issue-linking-disabled".to_owned(),
            label: "Issue linking disabled".to_owned(),
            detail: "Jira Cloud returned HTTP 403 on GET /rest/api/3/issue/{key}/remotelink because Issue Linking is disabled on this site, so linked pull requests could not be read."
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !overlapping.is_empty() {
        facts.push(Observation {
            key: "parameter-status-overlap".to_owned(),
            label: "Overlapping workflow statuses".to_owned(),
            detail: format!(
                "approved_statuses and implemented_statuses must be disjoint; remove overlapping status(es) on this test's Settings page: {}.",
                overlapping.join(", ")
            ),
            source: "Open Compliance test settings".to_owned(),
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

    let blocking_settings: Vec<String> = assessment.missing_parameters.clone();
    let overlapping_settings: Vec<String> = if !overlapping.is_empty() {
        vec![
            APPROVED_STATUSES.key.to_owned(),
            IMPLEMENTED_STATUSES.key.to_owned(),
        ]
    } else {
        Vec::new()
    };

    let disabled_tickets: BTreeSet<(&str, &str)> = deduplicated_tickets(&inputs.tickets)
        .into_iter()
        .filter(|ticket| matches!(ticket.remote_links, RemoteLinksFetch::IssueLinkingDisabled))
        .map(|ticket| (ticket.key.as_str(), ticket.issue_id.as_str()))
        .collect();

    let requested_jsm = inputs
        .tickets
        .iter()
        .any(|ticket| !matches!(ticket.approvals, ApprovalFetch::NotRequested));
    let mut requested_scope = vec!["issues".to_owned(), "changelog".to_owned()];
    if requested_jsm {
        requested_scope.push("jsm_approvals".to_owned());
    }
    requested_scope.push("remotelink".to_owned());

    let mut listed: Vec<&TicketResult> = assessment.tickets.iter().collect();
    listed.sort_by_key(|ticket| {
        let priority = if ticket.standing.is_failure() {
            0u8
        } else if ticket.standing.is_undecided() {
            1u8
        } else if ticket.standing == TicketStanding::RetrospectivelyApproved {
            2u8
        } else {
            3u8
        };
        (priority, ticket.key.as_str(), ticket.issue_id.as_str())
    });

    let description = if (!assessment.missing_parameters.is_empty()
        || !overlapping.is_empty()
        || inputs.listing_error.is_some())
        && assessment.sampled_tickets == 0
    {
        "Jira Cloud change and access approvals could not be judged because required settings were unset or overlapping, or the ticket listing was unreadable."
            .to_owned()
    } else {
        format!(
            "Jira Cloud and JSM change and access approvals across {} sampled implemented tickets ({} JSM approval record, {} workflow status transition).",
            assessment.sampled_tickets,
            judged_inputs.jsm_approval_tickets,
            judged_inputs.workflow_transition_tickets,
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        if !assessment.tickets_retrospectively_approved.is_empty() {
            let shown_retro: Vec<&str> = listed[..kept]
                .iter()
                .filter(|ticket| ticket.standing == TicketStanding::RetrospectivelyApproved)
                .map(|ticket| ticket.key.as_str())
                .collect();
            let total_retro = assessment.tickets_retrospectively_approved.len();
            let detail = if shown_retro.len() == total_retro {
                format!(
                    "{total_retro} sampled ticket(s) passed only through retrospective emergency approval: {}.",
                    shown_retro.join(", "),
                )
            } else if shown_retro.is_empty() {
                format!(
                    "{total_retro} sampled ticket(s) passed only through retrospective emergency approval; the run's receipt holds each of them."
                )
            } else {
                format!(
                    "{total_retro} sampled ticket(s) passed only through retrospective emergency approval ({} listed below: {}; the run's receipt holds all of them).",
                    shown_retro.len(),
                    shown_retro.join(", "),
                )
            };
            observations.push(Observation {
                key: "retrospective-approvals".to_owned(),
                label: "Passed via retrospective emergency approval".to_owned(),
                detail,
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        observations.extend(listed[..kept].iter().map(|ticket| {
            let remote_links_disabled =
                disabled_tickets.contains(&(ticket.key.as_str(), ticket.issue_id.as_str()));
            ticket_observation(ticket, finished_at, remote_links_disabled)
        }));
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
                    requested_scope: requested_scope.clone(),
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
        .with_blocking_settings(blocking_settings.iter().cloned())
        .with_overlapping_settings(overlapping_settings.iter().cloned())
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

fn access_ticket_observation(ticket: &TicketResult, observed_at: DateTime<Utc>) -> Observation {
    let rule_text = match ticket.approval_rule {
        Some(ApprovalRule::JsmApprovalRecord) => "Rule: JSM approval record",
        Some(ApprovalRule::WorkflowStatusTransition) => "Rule: workflow status transition",
        None => "Rule: undetermined (missing projectTypeKey)",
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
            "{rule_text}; requester {}; approver {}; approved {}; granted {}; {} status transitions. {}",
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

fn access_listing_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "Jira Cloud refused the configured API token (HTTP 401), so access request tickets could not be read."
        }
        SourceError::ScopeDenied => {
            "Jira Cloud returned HTTP 403 on GET /rest/api/3/search/jql: grant the read:jira-work scope."
        }
        SourceError::RateLimited => {
            "Jira Cloud returned HTTP 429 beyond the retry budget, so access request tickets could not be read in full."
        }
        SourceError::PaginationGap => {
            "The Jira Cloud access-request ticket listing stopped before its final page or returned an inconsistent pagination token, so coverage is incomplete."
        }
        SourceError::Unavailable => {
            "Jira Cloud could not be reached, so access request tickets could not be read."
        }
        SourceError::InvalidResponse => "Jira Cloud returned an unreadable issue search response.",
    }
}

/// Builds the portable [`CheckResult`] for `jira.access-request-approvals@1`, attaching
/// `.with_judged(...)`, `.with_settings(...)`, `.with_blocking_settings(...)`, and
/// `.with_overlapping_settings(...)`, and binary-searching per-ticket observations so
/// `portable::fits` stays within `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn access_result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = AccessParameters::from_settings(settings);
    let overlapping = parameters.overlapping_statuses();
    let (_, judged_inputs) = evaluate_access_checked(inputs, &parameters)
        .unwrap_or_else(|_| (assessment.clone(), AccessJudgedInputs::default()));
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let window_from = parameters
        .lookback_days
        .and_then(|days| Duration::try_days(i64::from(days)))
        .and_then(|window| finished_at.checked_sub_signed(window));

    let summary_detail = if !assessment.missing_parameters.is_empty()
        && !overlapping.is_empty()
        && assessment.sampled_tickets == 0
    {
        format!(
            "Required Jira access-request test settings are unset or invalid, and approved statuses overlap access-granted statuses ({}), so access requests could not be judged.",
            overlapping.join(", ")
        )
    } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
        "Required Jira access-request test settings are unset or invalid, so access requests could not be judged."
            .to_owned()
    } else if !overlapping.is_empty() {
        format!(
            "Approved statuses and access-granted statuses overlap ({}), so approval before access is granted cannot be established.",
            overlapping.join(", ")
        )
    } else if let Some(error) = inputs.listing_error
        && assessment.sampled_tickets == 0
    {
        access_listing_error_detail(error).to_owned()
    } else if assessment.sampled_tickets == 0 {
        "No granted access request tickets were sampled in the configured projects and audit period; empty listings stay insufficient evidence because Browse projects or issue security levels can hide issues."
            .to_owned()
    } else {
        format!(
            "{} of {} sampled Jira access requests have independent approval before access was granted ({} JSM approval record, {} workflow status transition); {} self-approved, {} unapproved, {} approved after grant, {} undecided.",
            assessment.approved,
            assessment.sampled_tickets,
            judged_inputs.jsm_approval_tickets,
            judged_inputs.workflow_transition_tickets,
            assessment.self_approved,
            assessment.unapproved,
            assessment.approved_after_grant,
            assessment.undecided,
        )
    };

    let mut facts = vec![Observation {
        key: "tickets".to_owned(),
        label: "Sampled access request tickets".to_owned(),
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

    if !overlapping.is_empty() {
        facts.push(Observation {
            key: "parameter-status-overlap".to_owned(),
            label: "Overlapping workflow statuses".to_owned(),
            detail: format!(
                "approved_statuses and granted_statuses must be disjoint; remove overlapping status(es) on this test's Settings page: {}.",
                overlapping.join(", ")
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        let detail = ACCESS_PARAMETERS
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

    let blocking_settings: Vec<String> = assessment.missing_parameters.clone();
    let overlapping_settings: Vec<String> = if !overlapping.is_empty() {
        vec![
            ACCESS_APPROVED_STATUSES.key.to_owned(),
            GRANTED_STATUSES.key.to_owned(),
        ]
    } else {
        Vec::new()
    };

    let requested_jsm = inputs
        .tickets
        .iter()
        .any(|ticket| !matches!(ticket.approvals, ApprovalFetch::NotRequested));
    let mut requested_scope = vec!["issues".to_owned(), "changelog".to_owned()];
    if requested_jsm {
        requested_scope.push("jsm_approvals".to_owned());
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

    let description = if (!assessment.missing_parameters.is_empty()
        || !overlapping.is_empty()
        || inputs.listing_error.is_some())
        && assessment.sampled_tickets == 0
    {
        "Jira Cloud access request approvals could not be judged because required settings were unset or overlapping, or the ticket listing was unreadable."
            .to_owned()
    } else {
        format!(
            "Jira Cloud and JSM access request approvals across {} sampled granted tickets ({} JSM approval record, {} workflow status transition).",
            assessment.sampled_tickets,
            judged_inputs.jsm_approval_tickets,
            judged_inputs.workflow_transition_tickets,
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|ticket| access_ticket_observation(ticket, finished_at)),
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
                rule: ACCESS_RULE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: requested_scope.clone(),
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
        .with_blocking_settings(blocking_settings.iter().cloned())
        .with_overlapping_settings(overlapping_settings.iter().cloned())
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

/// Stored sub-receipt for the separate Jira Cloud access-request approval check
/// (`jira.access-request-approvals@1`). Never holds tokens, descriptions, or comments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessRequestReceipt {
    pub schema_version: u32,
    pub rule_id: String,
    pub rule_version: String,
    pub collector_version: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: AccessParameters,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl AccessRequestReceipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let parameters = AccessParameters::from_settings(settings).normalized();
        let observed_at = inputs.observed_at;
        let assessment = assess_access_parameters(&inputs, &parameters);
        Self {
            schema_version: SCHEMA_VERSION,
            rule_id: ACCESS_RULE_ID.to_owned(),
            rule_version: ACCESS_RULE_VERSION.to_owned(),
            collector_version: COLLECTOR_VERSION.to_owned(),
            observed_at,
            parameters,
            inputs,
            assessment,
        }
    }

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline using checked
    /// arithmetic.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != ACCESS_RULE_ID
            || self.rule_version != ACCESS_RULE_VERSION
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.observed_at != self.inputs.observed_at
            || self.parameters != self.parameters.normalized()
        {
            return Err(ReplayError::Diverged);
        }
        let (replayed, _) = evaluate_access_checked(&self.inputs, &self.parameters)?;
        if replayed != self.assessment || replayed.outcome != self.assessment.outcome {
            return Err(ReplayError::Diverged);
        }
        Ok(replayed)
    }

    /// Re-evaluates the stored access-request inputs offline under a caller-supplied [`Settings`]
    /// snapshot.
    pub fn replay_with_settings(&self, settings: &Settings) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != ACCESS_RULE_ID
            || self.rule_version != ACCESS_RULE_VERSION
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = AccessParameters::from_settings(settings).normalized();
        evaluate_access_checked(&self.inputs, &parameters).map(|(assessment, _)| assessment)
    }

    /// Whether this receipt's stored collection scope covers `settings` and replaying the receipt
    /// under `settings` reaches a decided outcome (`passed` or `failed`).
    pub fn decided_under(&self, settings: &Settings) -> bool {
        let requested = AccessParameters::from_settings(settings);
        if !self.parameters.covers(&requested) {
            return false;
        }
        self.replay_with_settings(settings)
            .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
    }
}

/// Stored record of one Jira run: schema version, rule identity, collector version, observation
/// timestamp, normalized parameters, normalized ticket inputs, full assessment, and optional
/// separate access-request sub-receipt. Never holds tokens, authorization headers, issue
/// descriptions, or comments.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_requests: Option<AccessRequestReceipt>,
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
            access_requests: None,
        }
    }

    pub fn new_with_access(
        inputs: Inputs,
        settings: &Settings,
        access_inputs: Inputs,
        access_settings: &Settings,
    ) -> Self {
        let mut receipt = Self::new(inputs, settings);
        receipt.access_requests = Some(AccessRequestReceipt::new(access_inputs, access_settings));
        receipt
    }

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline (plus
    /// `self.access_requests` when present) using checked arithmetic, returning `Err` if
    /// schema/rule/collector metadata is unrecognized, stored parameters are unnormalized, counts
    /// overflow, or the replayed assessment diverges from the stored assessment.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        let supported_version =
            self.rule_version == RULE_VERSION || self.rule_version == RULE_VERSION_V1;
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || !supported_version
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.rule_version == RULE_VERSION_V1
            && (self.parameters.emergency_label.is_some()
                || self.parameters.retrospective_approval_days.is_some())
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
        if let Some(access) = &self.access_requests {
            access.replay()?;
        }
        Ok(replayed)
    }

    /// Re-evaluates the stored inputs offline under a caller-supplied [`Settings`] snapshot
    /// (for example to check whether the latest run still decides under updated settings).
    pub fn replay_with_settings(&self, settings: &Settings) -> Result<Assessment, ReplayError> {
        let supported_version =
            self.rule_version == RULE_VERSION || self.rule_version == RULE_VERSION_V1;
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || !supported_version
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = Parameters::from_settings(settings);
        if self.rule_version == RULE_VERSION_V1
            && (parameters.emergency_label.is_some()
                || parameters.retrospective_approval_days.is_some())
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        evaluate_checked(&self.inputs, &parameters).map(|(assessment, _)| assessment)
    }

    /// Whether this receipt's stored collection scope covers `settings` and replaying the receipt
    /// under `settings` reaches a decided outcome (`passed` or `failed`).
    pub fn decided_under(&self, settings: &Settings) -> bool {
        let requested = Parameters::from_settings(settings);
        if self.rule_version == RULE_VERSION_V1
            && (requested.emergency_label.is_some()
                || requested.retrospective_approval_days.is_some())
        {
            return false;
        }
        if !self.parameters.covers(&requested) {
            return false;
        }
        self.replay_with_settings(settings)
            .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
    }
}
