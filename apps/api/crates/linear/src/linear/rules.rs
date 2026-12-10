//! Linear change and access approval rule as pure functions of what one run read.
//!
//! Linear has no native approval object, so approvals are verified from complete `IssueHistory`
//! workflow state transitions into operator-configured approved states by an actor other than the
//! issue creator before implementation. A stored receipt carries every normalized issue input
//! (metadata, state transitions, and sanitized linked pull request attachments — never
//! descriptions, comments, emails, or tokens) and the operator parameters used. Each recorded check
//! also carries its operator settings and compact judged counts (`JudgedInputs`), so both
//! [`Receipt::replay`] and `connector_contract::portable::verify_judged` reproduce the verdict
//! offline.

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

/// Read-only Linear OAuth 2.0 scope required to read organization identity, teams, issues, state
/// history, and pull request attachments.
pub const READ_SCOPE: &str = "read";
/// Every Linear OAuth scope the connector uses; strictly read-only.
pub const SCOPES: [&str; 1] = [READ_SCOPE];

pub const RULE_ID: &str = "linear.change-and-access-approvals";
pub const RULE_VERSION_V1: &str = "linear.change-and-access-approvals@1";
pub const RULE_VERSION: &str = "linear.change-and-access-approvals@2";
pub const ACCESS_RULE_ID: &str = "linear.access-request-approvals";
pub const ACCESS_RULE_VERSION: &str = "linear.access-request-approvals@1";
pub const SOURCE: &str = "Linear GraphQL API";
pub const COLLECTOR_VERSION: &str = "linear-collector@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Linear,
    permissions: &SCOPES,
    check_prefix: "linear-change-and-access-approvals",
    record_addressed: true,
    title: "Linear change and access request approvals",
    statement: "Each sampled change or access request in Linear has an independent approval state transition before implementation, or is an emergency change approved retrospectively within the operator's window.",
};

/// Historical `@1` rule identity retained for offline replay of previously exported bundles.
pub const RULE_V1: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION_V1,
    provider: Provider::Linear,
    permissions: &SCOPES,
    check_prefix: "linear-change-and-access-approvals",
    record_addressed: true,
    title: "Linear change and access request approvals",
    statement: "Each sampled change or access request in Linear has an approval state transition by someone other than the requester before its implemented state.",
};

/// Separate access-request approval rule reading only operator-filtered access-request issues.
pub const ACCESS_RULE: RuleIdentity = RuleIdentity {
    id: ACCESS_RULE_ID,
    version: ACCESS_RULE_VERSION,
    provider: Provider::Linear,
    permissions: &SCOPES,
    check_prefix: "linear-access-request-approvals",
    record_addressed: true,
    title: "Linear access request approvals",
    statement: "Each sampled access request in Linear has an approval state transition by someone other than the requester before access is granted.",
};

/// Current Linear rules evaluated by this connector.
pub const RULES: [RuleIdentity; 2] = [RULE, ACCESS_RULE];

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Implemented change and access request issues in the operator-configured Linear teams within the audit period.",
    how_to_fix: "Require a workflow state transition into an operator-configured approved state by a Linear user other than the issue creator before the issue enters an implemented state. For emergency changes approved afterwards, configure both emergency_label and retrospective_approval_days and ensure each labeled emergency issue receives an independent transition into an approved state within that window. When evidence is insufficient, configure a read-only Linear OAuth 2.0 client_credentials app (recommended for unattended schedules) or bearer token with the read scope (Personal API Keys starting with lin_api_ are not accepted), verify the credentials belong to the configured organization and have access to every configured private team, ensure approved_states and implemented_states do not overlap, configure this test's settings, and run the check again.",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Verifies that each sampled Linear issue has an independent pre-implementation approval transition, or timely retrospective emergency approval within the configured window. Verifies the Linear organization urlKey and accessible teams (teams), lists active and archived issues in configured teams (issues), paginates labels where needed, applies emergency_label and retrospective_approval_days to post-implementation approvals on emergency issues, and reads per-issue workflow state transitions (IssueHistory) and sanitized pull request attachments (attachments) via read-only GraphQL queries.",
            passes_when: "All required settings are configured with disjoint approved and implemented states, the organization and all configured teams are accessible, every GraphQL listing and per-issue history/attachment read completed in full, at least one implemented issue was sampled in the audit period, and every sampled issue has an independent pre-implementation transition into an approved state or (when both emergency_label and retrospective_approval_days are configured) carries emergency_label and received an independent retrospective transition into an approved state within retrospective_approval_days of implementation.",
            fails_when: "At least one sampled issue was self-approved by its creator, implemented without any transition into an approved workflow state, approved only after reaching an implemented workflow state without qualifying under emergency retrospective approval, or is a labeled emergency issue whose retrospective approval window expired without an independent approval transition.",
            insufficient_when: "Required test settings are unset or invalid, approved_states and implemented_states overlap, only one of emergency_label and retrospective_approval_days is set when evaluating an issue without pre-implementation approval, a labeled emergency issue is still inside its retrospective approval window awaiting independent approval, the OAuth token or client secret file is unreadable, credentials are refused (HTTP 401 / AUTHENTICATION_ERROR / refused client_credentials grant), a Personal API Key (lin_api_) is supplied, the organization urlKey does not match, a configured team is missing or private without token or app access, Linear returns HTTP 403 / FORBIDDEN, rate-limits requests (HTTP 429 / RATELIMITED), returns GraphQL errors or pagination gaps, requester or approver identity is missing, or zero implemented issues were sampled in the audit period.",
        },
        RuleVersion {
            version: RULE_VERSION_V1,
            checks: "Verifies that each sampled Linear issue implemented within the audit period entered an approved workflow state by someone other than its creator before implementation. Verifies the Linear organization urlKey and accessible teams (teams), lists active and archived issues in configured teams (issues), paginates labels where needed, and reads per-issue workflow state transitions (IssueHistory) and sanitized pull request attachments (attachments) via read-only GraphQL queries.",
            passes_when: "All required settings are configured with disjoint approved and implemented states, the organization and all configured teams are accessible, every GraphQL listing and per-issue history/attachment read completed in full, at least one implemented issue was sampled in the audit period, and every sampled issue has an independent pre-implementation transition into an approved state.",
            fails_when: "At least one sampled issue was self-approved by its creator, implemented without any transition into an approved workflow state, or approved only after reaching an implemented workflow state.",
            insufficient_when: "Required test settings are unset or invalid, approved_states and implemented_states overlap, the OAuth token or client secret file is unreadable, credentials are refused (HTTP 401 / AUTHENTICATION_ERROR / refused client_credentials grant), a Personal API Key (lin_api_) is supplied, the organization urlKey does not match, a configured team is missing or private without token or app access, Linear returns HTTP 403 / FORBIDDEN, rate-limits requests (HTTP 429 / RATELIMITED), returns GraphQL errors or pagination gaps, requester or approver identity is missing, or zero implemented issues were sampled in the audit period.",
        },
    ],
};

pub const ACCESS_CATALOG: CatalogRule = CatalogRule {
    rule: ACCESS_RULE,
    resource_scope: "Granted access request issues in the operator-configured Linear teams within the audit period.",
    how_to_fix: "Require a workflow state transition into an operator-configured approved state by a Linear user other than the issue creator before the issue enters an access-granted state. When evidence is insufficient, configure a read-only Linear OAuth 2.0 client_credentials app (recommended for unattended schedules) or bearer token with the read scope (Personal API Keys starting with lin_api_ are not accepted), verify the credentials belong to the configured organization and have access to every configured private team, ensure approved_states and granted_states do not overlap, configure this test's settings, and run the check again.",
    versions: &[RuleVersion {
        version: ACCESS_RULE_VERSION,
        checks: "Verifies that each sampled Linear access request entered an approved workflow state by someone other than its creator before reaching an access-granted state. Verifies the Linear organization urlKey and accessible teams (teams), lists active and archived issues in configured teams (issues), paginates labels where needed, and reads per-issue workflow state transitions (IssueHistory) via read-only GraphQL queries.",
        passes_when: "All required settings are configured with disjoint approved and access-granted workflow states, the organization and all configured teams are accessible, every GraphQL listing and per-issue history read completed in full, at least one granted access-request issue was sampled in the audit period, and every sampled issue has an independent pre-grant transition into an approved state.",
        fails_when: "At least one sampled access request was self-approved by its creator, reached an access-granted state without any transition into an approved workflow state, or entered an approved workflow state only after reaching an access-granted workflow state.",
        insufficient_when: "Required test settings are unset or invalid, approved_states and granted_states overlap, the OAuth token or client secret file is unreadable, credentials are refused (HTTP 401 / AUTHENTICATION_ERROR / refused client_credentials grant), a Personal API Key (lin_api_) is supplied, the organization urlKey does not match, a configured team is missing or private without token or app access, Linear returns HTTP 403 / FORBIDDEN, rate-limits requests (HTTP 429 / RATELIMITED), returns GraphQL errors or pagination gaps, requester or approver identity is missing, or zero granted access-request issues were sampled in the audit period.",
    }],
};

/// Validates a Linear team key: ASCII letters, digits, underscores, or hyphens, bounded by
/// `limits::EXTERNAL_CODE_MAX` (64).
pub fn valid_team_key(value: &str) -> bool {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= limits::EXTERNAL_CODE_MAX
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'-'))
}

/// Linear team keys holding change and access requests. Starts unset.
pub const TEAM_KEYS: Parameter = Parameter {
    key: "team_keys",
    label: "Linear team keys",
    description: "Linear team keys holding change and access request issues to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_team_key,
    name_hint: "Linear team key (for example ENG or SEC)",
    ignore_case: true,
};

/// Issue labels treated as change or access requests. Starts unset; confirming empty includes all
/// issues in the configured teams.
pub const TICKET_LABELS: Parameter = Parameter {
    key: "ticket_labels",
    label: "Change and access issue labels",
    description: "Linear issue label names to sample; confirm none to include every issue in the configured teams.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear label name (for example change or access-request)",
    ignore_case: true,
};

/// Workflow states that record approval of a change or access request. Starts unset.
pub const APPROVED_STATES: Parameter = Parameter {
    key: "approved_states",
    label: "Approved workflow states",
    description: "Linear workflow state names representing approval prior to implementation; must not overlap with implemented_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Approved)",
    ignore_case: true,
};

/// Workflow states representing implementation of a change or access request. Starts unset.
pub const IMPLEMENTED_STATES: Parameter = Parameter {
    key: "implemented_states",
    label: "Implemented workflow states",
    description: "Linear workflow state names that mark a change or access request as implemented; must not overlap with approved_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Done or Deployed)",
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

/// Linear issue label marking an emergency change eligible for retrospective approval.
/// Organization-specific, so it starts unset (no invented default).
pub const EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "Linear issue label marking an emergency change eligible for retrospective approval within retrospective_approval_days.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "emergency",
    ignore_case: true,
};

/// Whole days after implementation in which a labeled emergency issue must receive independent
/// retrospective approval. No published source states a universal value, so it starts unset.
pub const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after implementation in which a labeled emergency issue must receive independent retrospective approval.",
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
        TEAM_KEYS,
        TICKET_LABELS,
        APPROVED_STATES,
        IMPLEMENTED_STATES,
        LOOKBACK_DAYS,
    ],
};

/// All operator parameters of the Linear change and access approval rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        TEAM_KEYS,
        TICKET_LABELS,
        APPROVED_STATES,
        IMPLEMENTED_STATES,
        LOOKBACK_DAYS,
        EMERGENCY_LABEL,
        RETROSPECTIVE_APPROVAL_DAYS,
    ],
};

/// Linear team keys holding access requests. Starts unset.
pub const ACCESS_TEAM_KEYS: Parameter = Parameter {
    key: "team_keys",
    label: "Linear access request team keys",
    description: "Linear team keys holding access request issues to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_team_key,
    name_hint: "Linear team key (for example IT or SEC)",
    ignore_case: true,
};

/// Issue labels treated as access requests. Starts unset; confirming empty includes all issues
/// in the configured teams.
pub const ACCESS_TICKET_LABELS: Parameter = Parameter {
    key: "ticket_labels",
    label: "Access request issue labels",
    description: "Linear issue label names to sample as access requests; confirm none to include every issue in the configured teams.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear label name (for example access-request)",
    ignore_case: true,
};

/// Workflow states that record approval of an access request before access is granted. Starts
/// unset and must be disjoint from `granted_states`.
pub const ACCESS_APPROVED_STATES: Parameter = Parameter {
    key: "approved_states",
    label: "Approved workflow states",
    description: "Linear workflow state names representing approval prior to granting access; must not overlap with granted_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Approved)",
    ignore_case: true,
};

/// Workflow states representing that access was granted or provisioned. Starts unset and must be
/// disjoint from `approved_states`.
pub const GRANTED_STATES: Parameter = Parameter {
    key: "granted_states",
    label: "Access granted workflow states",
    description: "Linear workflow state names that mark an access request as granted or provisioned; must not overlap with approved_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Access Granted or Done)",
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

/// All operator parameters of the Linear access-request approval rule.
pub const ACCESS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCESS_RULE.id,
    parameters: &[
        ACCESS_TEAM_KEYS,
        ACCESS_TICKET_LABELS,
        ACCESS_APPROVED_STATES,
        GRANTED_STATES,
        ACCESS_LOOKBACK_DAYS,
    ],
};

/// Explicit numeric bounds for `lookback_days` (`1..=MAX_DAYS`) on both Linear rules.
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

/// Why a Linear GraphQL API call did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = LinearSourceError)]
pub enum SourceError {
    /// HTTP 401, GraphQL `AUTHENTICATION_ERROR`, unreadable/rejected token, or organization
    /// `urlKey` mismatch. Never classified as `MissingPermission`.
    Authentication,
    /// HTTP 403, GraphQL `FORBIDDEN`, or a configured team key missing/hidden (private team).
    ScopeDenied,
    /// HTTP 429 or GraphQL `RATELIMITED` persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A paginated GraphQL edge had `hasNextPage == true` with missing/empty/repeated `endCursor`,
    /// deadline expiry, or a later-page error.
    PaginationGap,
    /// Network error, timeout, or 5xx from Linear.
    Unavailable,
    /// Malformed JSON, oversized body, missing required GraphQL fields, or unexpected GraphQL
    /// `errors` array.
    InvalidResponse,
}

/// Maps a Linear API error to a contract [`CoverageReason`]. HTTP 401 / `AUTHENTICATION_ERROR`
/// maps to `SourceUnavailable` and is never classified as `MissingPermission`.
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
#[schema(as = LinearParameters)]
pub struct Parameters {
    /// Normalized lowercase Linear team keys (`None` while unset).
    #[schema(required = true)]
    pub team_keys: Option<Vec<String>>,
    /// Normalized lowercase issue label names (`None` while unset; `Some([])` includes all issues).
    #[schema(required = true)]
    pub ticket_labels: Option<Vec<String>>,
    /// Normalized lowercase approved workflow states (`None` while unset).
    #[schema(required = true)]
    pub approved_states: Option<Vec<String>>,
    /// Normalized lowercase implemented workflow states (`None` while unset).
    #[schema(required = true)]
    pub implemented_states: Option<Vec<String>>,
    /// Audit period in positive whole days (`1..=65535`); null while unset.
    #[schema(required = true)]
    pub lookback_days: Option<u32>,
    /// Normalized lowercase Linear issue label marking an emergency change eligible for
    /// retrospective approval (`None` while unset).
    #[serde(default)]
    #[schema(required = true)]
    pub emergency_label: Option<String>,
    /// Whole days after implementation in which a labeled emergency issue must receive independent
    /// retrospective approval (`0..=65535`); null while unset.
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

fn normalize_token(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let team_keys = settings
            .names(TEAM_KEYS.key)
            .map(|names| normalize_names(&names));
        let ticket_labels = settings
            .names(TICKET_LABELS.key)
            .map(|names| normalize_names(&names));
        let approved_states = settings
            .names(APPROVED_STATES.key)
            .map(|names| normalize_names(&names));
        let implemented_states = settings
            .names(IMPLEMENTED_STATES.key)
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
            team_keys,
            ticket_labels,
            approved_states,
            implemented_states,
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
            team_keys: self.team_keys.as_deref().map(normalize_names),
            ticket_labels: self.ticket_labels.as_deref().map(normalize_names),
            approved_states: self.approved_states.as_deref().map(normalize_names),
            implemented_states: self.implemented_states.as_deref().map(normalize_names),
            lookback_days: self
                .lookback_days
                .filter(|&days| days >= 1 && days <= u32::from(MAX_DAYS)),
            emergency_label: self.emergency_label.as_deref().map(normalize_token),
            retrospective_approval_days: self.retrospective_approval_days,
        }
    }

    /// Normalized workflow state names appearing in both `approved_states` and
    /// `implemented_states`. Overlapping states make pre-implementation approval ambiguous and
    /// block deciding.
    pub fn overlapping_states(&self) -> Vec<String> {
        let (Some(approved), Some(implemented)) = (
            self.approved_states.as_deref(),
            self.implemented_states.as_deref(),
        ) else {
            return Vec::new();
        };
        let approved_set: BTreeSet<String> = normalize_names(approved).into_iter().collect();
        let implemented_set: BTreeSet<String> = normalize_names(implemented).into_iter().collect();
        approved_set
            .intersection(&implemented_set)
            .cloned()
            .collect()
    }

    /// Parameter keys that are unset or invalid and block deciding.
    pub fn blocking_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        let team_keys_ok = self
            .team_keys
            .as_deref()
            .is_some_and(|keys| !keys.is_empty() && keys.iter().all(|k| valid_team_key(k)));
        if !team_keys_ok {
            missing.push(TEAM_KEYS.key);
        }
        let valid_name = |name: &String| !name.trim().is_empty() && test_settings::any_name(name);
        let labels_ok = self
            .ticket_labels
            .as_deref()
            .is_some_and(|labels| labels.iter().all(valid_name));
        if !labels_ok {
            missing.push(TICKET_LABELS.key);
        }
        let approved_ok = self
            .approved_states
            .as_deref()
            .is_some_and(|states| !states.is_empty() && states.iter().all(valid_name));
        if !approved_ok {
            missing.push(APPROVED_STATES.key);
        }
        let implemented_ok = self
            .implemented_states
            .as_deref()
            .is_some_and(|states| !states.is_empty() && states.iter().all(valid_name));
        if !implemented_ok {
            missing.push(IMPLEMENTED_STATES.key);
        }
        if self
            .lookback_days
            .is_none_or(|days| days == 0 || days > u32::from(MAX_DAYS))
        {
            missing.push(LOOKBACK_DAYS.key);
        }
        if let Some(label) = self.emergency_label.as_deref()
            && (label.trim().is_empty() || !test_settings::any_name(label))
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

    /// Whether data collected under `self` (stored run parameters) covers every upstream scope
    /// required to evaluate `requested` (current settings) without missing unqueried teams,
    /// labels, implemented states, or lookback window days.
    pub fn covers(&self, requested: &Self) -> bool {
        let old = self.normalized();
        let new = requested.normalized();
        if !old.blocking_keys().is_empty()
            || !old.overlapping_states().is_empty()
            || !new.blocking_keys().is_empty()
            || !new.overlapping_states().is_empty()
        {
            return false;
        }
        let (
            Some(old_teams),
            Some(new_teams),
            Some(old_labels),
            Some(new_labels),
            Some(old_impl),
            Some(new_impl),
            Some(old_days),
            Some(new_days),
        ) = (
            old.team_keys.as_deref(),
            new.team_keys.as_deref(),
            old.ticket_labels.as_deref(),
            new.ticket_labels.as_deref(),
            old.implemented_states.as_deref(),
            new.implemented_states.as_deref(),
            old.lookback_days,
            new.lookback_days,
        )
        else {
            return false;
        };

        let teams_covered = new_teams.iter().all(|key| old_teams.contains(key));
        let labels_covered = old_labels.is_empty()
            || (!new_labels.is_empty()
                && new_labels.iter().all(|label| old_labels.contains(label)));
        let implemented_covered = new_impl.iter().all(|state| old_impl.contains(state));
        let window_covered = new_days <= old_days;

        teams_covered && labels_covered && implemented_covered && window_covered
    }
}

/// Normalized operator parameters for the separate Linear access-request approval rule
/// (`linear.access-request-approvals`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearAccessParameters)]
pub struct AccessParameters {
    #[schema(required = true)]
    pub team_keys: Option<Vec<String>>,
    #[schema(required = true)]
    pub ticket_labels: Option<Vec<String>>,
    #[schema(required = true)]
    pub approved_states: Option<Vec<String>>,
    #[schema(required = true)]
    pub granted_states: Option<Vec<String>>,
    #[schema(required = true)]
    pub lookback_days: Option<u32>,
}

impl AccessParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let team_keys = settings
            .names(ACCESS_TEAM_KEYS.key)
            .map(|names| normalize_names(&names));
        let ticket_labels = settings
            .names(ACCESS_TICKET_LABELS.key)
            .map(|names| normalize_names(&names));
        let approved_states = settings
            .names(ACCESS_APPROVED_STATES.key)
            .map(|names| normalize_names(&names));
        let granted_states = settings
            .names(GRANTED_STATES.key)
            .map(|names| normalize_names(&names));
        let lookback_days = settings
            .days(ACCESS_LOOKBACK_DAYS.key)
            .filter(|&days| days >= 1)
            .map(u32::from);
        Self {
            team_keys,
            ticket_labels,
            approved_states,
            granted_states,
            lookback_days,
        }
    }

    pub fn normalized(&self) -> Self {
        Self {
            team_keys: self.team_keys.as_deref().map(normalize_names),
            ticket_labels: self.ticket_labels.as_deref().map(normalize_names),
            approved_states: self.approved_states.as_deref().map(normalize_names),
            granted_states: self.granted_states.as_deref().map(normalize_names),
            lookback_days: self
                .lookback_days
                .filter(|&days| days >= 1 && days <= u32::from(MAX_DAYS)),
        }
    }

    /// Normalized workflow state names appearing in both `approved_states` and `granted_states`.
    pub fn overlapping_states(&self) -> Vec<String> {
        let (Some(approved), Some(granted)) = (
            self.approved_states.as_deref(),
            self.granted_states.as_deref(),
        ) else {
            return Vec::new();
        };
        let approved_set: BTreeSet<String> = normalize_names(approved).into_iter().collect();
        let granted_set: BTreeSet<String> = normalize_names(granted).into_iter().collect();
        approved_set.intersection(&granted_set).cloned().collect()
    }

    /// Parameter keys that are unset or invalid and block deciding.
    pub fn blocking_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        let team_keys_ok = self
            .team_keys
            .as_deref()
            .is_some_and(|keys| !keys.is_empty() && keys.iter().all(|k| valid_team_key(k)));
        if !team_keys_ok {
            missing.push(ACCESS_TEAM_KEYS.key);
        }
        let valid_name = |name: &String| !name.trim().is_empty() && test_settings::any_name(name);
        let labels_ok = self
            .ticket_labels
            .as_deref()
            .is_some_and(|labels| labels.iter().all(valid_name));
        if !labels_ok {
            missing.push(ACCESS_TICKET_LABELS.key);
        }
        let approved_ok = self
            .approved_states
            .as_deref()
            .is_some_and(|states| !states.is_empty() && states.iter().all(valid_name));
        if !approved_ok {
            missing.push(ACCESS_APPROVED_STATES.key);
        }
        let granted_ok = self
            .granted_states
            .as_deref()
            .is_some_and(|states| !states.is_empty() && states.iter().all(valid_name));
        if !granted_ok {
            missing.push(GRANTED_STATES.key);
        }
        if self
            .lookback_days
            .is_none_or(|days| days == 0 || days > u32::from(MAX_DAYS))
        {
            missing.push(ACCESS_LOOKBACK_DAYS.key);
        }
        missing
    }

    /// Whether data collected under `self` covers every upstream scope required by `requested`.
    pub fn covers(&self, requested: &Self) -> bool {
        let old = self.normalized();
        let new = requested.normalized();
        if !old.blocking_keys().is_empty()
            || !old.overlapping_states().is_empty()
            || !new.blocking_keys().is_empty()
            || !new.overlapping_states().is_empty()
        {
            return false;
        }
        let (
            Some(old_teams),
            Some(new_teams),
            Some(old_labels),
            Some(new_labels),
            Some(old_granted),
            Some(new_granted),
            Some(old_days),
            Some(new_days),
        ) = (
            old.team_keys.as_deref(),
            new.team_keys.as_deref(),
            old.ticket_labels.as_deref(),
            new.ticket_labels.as_deref(),
            old.granted_states.as_deref(),
            new.granted_states.as_deref(),
            old.lookback_days,
            new.lookback_days,
        )
        else {
            return false;
        };

        let teams_covered = new_teams.iter().all(|key| old_teams.contains(key));
        let labels_covered = old_labels.is_empty()
            || (!new_labels.is_empty()
                && new_labels.iter().all(|label| old_labels.contains(label)));
        let granted_covered = new_granted.iter().all(|state| old_granted.contains(state));
        let window_covered = new_days <= old_days;

        teams_covered && labels_covered && granted_covered && window_covered
    }
}

/// Resolved settings for both Linear rules evaluated in one run.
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

/// A Linear user account identity (immutable `id` plus display `name`; email is never stored).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearActor)]
pub struct Actor {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
}

/// One workflow state transition read from Linear `IssueHistory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearStateTransition)]
pub struct StateTransition {
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub from_state: Option<String>,
    #[schema(required = true)]
    pub to_state: Option<String>,
    #[schema(required = true)]
    pub actor: Option<Actor>,
}

/// Sanitized HTTPS link to a pull or merge request read from Linear `attachments`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearLinkedPullRequest)]
pub struct LinkedPullRequest {
    pub url: String,
    #[schema(required = true)]
    pub title: Option<String>,
}

/// Result of reading one issue's workflow state history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HistoryFetch {
    Ok { transitions: Vec<StateTransition> },
    Error { error: SourceError },
}

/// Result of reading one issue's pull request attachments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttachmentsFetch {
    NotRequested,
    Ok { links: Vec<LinkedPullRequest> },
    Error { error: SourceError },
}

/// Everything read for one Linear issue (metadata only; never descriptions, comments, emails, or
/// tokens).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedTicket {
    pub issue_id: String,
    pub identifier: String,
    pub team_key: String,
    pub labels: Vec<String>,
    pub title: String,
    pub current_state: String,
    pub created_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub requester: Option<Actor>,
    pub history: HistoryFetch,
    pub attachments: AttachmentsFetch,
}

/// Everything one run read from Linear. Stored in `linear_runs.receipt` for offline replay. Never
/// contains tokens, headers, descriptions, comments, or user emails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    /// True once at least one GraphQL request was issued to Linear; false when skipped before
    /// calling Linear (for example when required settings were unset/overlapping or the token file
    /// was unreadable or rejected).
    pub queried: bool,
    pub listing_error: Option<SourceError>,
    /// Linear OAuth scopes explicitly refused with HTTP 403 / GraphQL `FORBIDDEN` during this run.
    pub missing_scopes: Vec<String>,
    /// Configured team keys absent from accessible Linear teams (typo or private team without
    /// token user membership).
    pub missing_teams: Vec<String>,
    /// True when Linear's `organization.urlKey` did not match the configured organization slug.
    pub organization_mismatch: bool,
    pub tickets: Vec<ObservedTicket>,
}

/// Outcome of a Linear approval check run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = LinearOutcome)]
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

/// What the rule established for one sampled Linear issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = LinearTicketStanding)]
pub enum TicketStanding {
    /// Transitioned into an approved state by an actor other than the creator at or before
    /// implementation.
    Approved,
    /// Labeled emergency issue transitioned into an approved state by an actor other than the
    /// creator after implementation within `retrospective_approval_days`.
    RetrospectivelyApproved,
    /// Transitioned into an approved state by the issue creator (before or after implementation).
    SelfApproved,
    /// Complete state history shows no transition into any configured approved state.
    Unapproved,
    /// Transitioned into an approved state by an independent actor only after implementation (or
    /// after the retrospective approval deadline for an emergency issue).
    ApprovedAfterImplementation,
    /// Access request transitioned into an approved state by an independent actor only after
    /// reaching an access-granted state.
    ApprovedAfterGrant,
    /// Labeled emergency issue without independent approval yet while still inside
    /// `retrospective_approval_days`.
    EmergencyApprovalPending,
    /// State history or attachment pagination failed, or implementation timestamp was unreadable.
    UnreadableHistory,
    /// Creator `id` is missing or empty, so separation of duties cannot be verified.
    MissingRequester,
    /// Transition into an approved state lacked an actor `id`.
    ApproverIdentityMissing,
    /// Required emergency setting (`emergency_label` or `retrospective_approval_days`) is unset
    /// for this issue.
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
                | Self::UnreadableHistory
                | Self::MissingRequester
                | Self::ApproverIdentityMissing
                | Self::SettingNotSet
        )
    }
}

/// Per-issue evaluation result stored in the receipt and returned by `GET /api/connectors/linear`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearTicketResult)]
pub struct TicketResult {
    pub identifier: String,
    pub issue_id: String,
    pub team_key: String,
    pub labels: Vec<String>,
    pub title: String,
    pub current_state: String,
    #[schema(required = true)]
    pub requester: Option<Actor>,
    #[schema(required = true)]
    pub approver: Option<Actor>,
    #[schema(required = true)]
    pub approval_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub implemented_at: Option<DateTime<Utc>>,
    /// Configured emergency label matched on this issue, if any.
    #[serde(default)]
    #[schema(required = true)]
    pub emergency_label_matched: Option<String>,
    /// Retrospective approval deadline applied to this emergency issue, if any.
    #[serde(default)]
    #[schema(required = true)]
    pub retrospective_deadline: Option<DateTime<Utc>>,
    pub transitions: Vec<StateTransition>,
    pub linked_pull_requests: Vec<LinkedPullRequest>,
    pub standing: TicketStanding,
    pub reason: String,
}

/// Full assessment stored in the receipt and returned on the Linear connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Parameter keys of unset or invalid settings blocking deciding.
    pub missing_parameters: Vec<String>,
    pub sampled_tickets: u32,
    pub approved: u32,
    /// Sampled emergency issues that passed only through retrospective approval.
    #[serde(default)]
    pub retrospectively_approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_implementation: u32,
    /// Sampled access requests approved by an independent actor only after access was granted.
    #[serde(default)]
    pub approved_after_grant: u32,
    /// Sampled emergency issues still inside their retrospective approval window.
    #[serde(default)]
    pub emergency_pending: u32,
    pub undecided: u32,
    pub tickets: Vec<TicketResult>,
    /// Sorted identifiers of sampled issues that failed approval checks.
    pub tickets_without_approval: Vec<String>,
    /// Sorted identifiers of sampled emergency issues that passed only through retrospective
    /// approval.
    #[serde(default)]
    pub tickets_retrospectively_approved: Vec<String>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any issue volume while replaying deterministically offline.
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
                && self.undecided == 0;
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
        sum == self.sampled_tickets
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized settings.
    pub fn outcome(&self, parameters: &Parameters) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        let normalized = parameters.normalized();
        if !normalized.blocking_keys().is_empty() || !normalized.overlapping_states().is_empty() {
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
        if self.self_approved > 0 || self.unapproved > 0 || self.approved_after_implementation > 0 {
            return Some(ContractOutcome::Failed);
        }
        if self.emergency_pending > 0 || self.undecided > 0 || self.sampled_tickets == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] for `linear.access-request-approvals`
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
                && self.undecided == 0;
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
        sum == self.sampled_tickets
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized access
    /// settings.
    pub fn outcome(&self, parameters: &AccessParameters) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        let normalized = parameters.normalized();
        if !normalized.blocking_keys().is_empty() || !normalized.overlapping_states().is_empty() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.self_approved > 0 || self.unapproved > 0 || self.approved_after_grant > 0 {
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

/// Derives connection health from one Linear run. HTTP 401 / `AUTHENTICATION_ERROR`, organization
/// mismatch, and unreadable or rejected tokens always record `HealthState::Revoked` with
/// `reason: None` — never `MissingPermission`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    run_health_all(inputs, None, failure)
}

/// Derives connection health across both the change-approval and access-request-approval inputs
/// collected during one Linear run. Configuring only one check while leaving the other unset still
/// reaches `HealthState::Verified` when the configured check queried cleanly.
pub fn run_health_all(
    change: &Inputs,
    access: Option<&Inputs>,
    failure: Option<Failure>,
) -> HealthChange {
    let any_org_mismatch = std::iter::once(change)
        .chain(access)
        .any(|inputs| inputs.organization_mismatch);
    if matches!(
        failure,
        Some(Failure::TokenUnreadable | Failure::TokenRefused)
    ) || any_org_mismatch
    {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }

    let mut errors = Vec::new();
    let mut missing_scopes = false;
    let mut missing_teams = false;
    let mut any_queried = false;

    for inputs in std::iter::once(change).chain(access) {
        any_queried |= inputs.queried;
        if !inputs.missing_scopes.is_empty() {
            missing_scopes = true;
        }
        if !inputs.missing_teams.is_empty() {
            missing_teams = true;
        }
        if let Some(error) = inputs.listing_error {
            errors.push(error);
        }
        for ticket in &inputs.tickets {
            if let HistoryFetch::Error { error } = ticket.history {
                errors.push(error);
            }
            if let AttachmentsFetch::Error { error } = ticket.attachments {
                errors.push(error);
            }
        }
    }

    if errors.contains(&SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&SourceError::ScopeDenied) || missing_scopes || missing_teams {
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
    if failure == Some(Failure::Unavailable) || !errors.is_empty() {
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

fn started_in_implemented_state(
    transitions: &[StateTransition],
    implemented_states: &BTreeSet<String>,
) -> bool {
    let Some(min_t) = transitions
        .iter()
        .map(|transition| transition.created_at)
        .min()
    else {
        return false;
    };
    let at_min = |transition: &&StateTransition| transition.created_at == min_t;
    let any_from_impl = transitions.iter().filter(at_min).any(|transition| {
        transition
            .from_state
            .as_deref()
            .is_some_and(|state| implemented_states.contains(&normalize_token(state)))
    });
    let entered_from_non_impl = transitions.iter().filter(at_min).any(|transition| {
        transition
            .to_state
            .as_deref()
            .is_some_and(|state| implemented_states.contains(&normalize_token(state)))
            && transition
                .from_state
                .as_deref()
                .is_none_or(|state| !implemented_states.contains(&normalize_token(state)))
    });
    any_from_impl && !entered_from_non_impl
}

/// Returns all sorted, deduplicated timestamps at which a Linear issue entered one of
/// `implemented_states` (including `created_at` when created directly in an implemented state, or
/// `completed_at.or(created_at)` when currently in an implemented state with no entering
/// transitions). Returns `None` when the issue was created or sits in an implemented state without
/// a readable timestamp.
pub(crate) fn implementation_entries(
    transitions: &[StateTransition],
    current_state: &str,
    completed_at: Option<DateTime<Utc>>,
    created_at: Option<DateTime<Utc>>,
    implemented_states: &BTreeSet<String>,
) -> Option<Vec<DateTime<Utc>>> {
    let mut entries = Vec::new();
    if started_in_implemented_state(transitions, implemented_states) {
        entries.push(created_at?);
    }
    for transition in transitions {
        if let Some(to_state) = transition.to_state.as_deref()
            && implemented_states.contains(&normalize_token(to_state))
            && transition
                .from_state
                .as_deref()
                .is_none_or(|from| !implemented_states.contains(&normalize_token(from)))
        {
            entries.push(transition.created_at);
        }
    }
    if entries.is_empty() && implemented_states.contains(&normalize_token(current_state)) {
        entries.push(completed_at.or(created_at)?);
    }
    entries.sort();
    entries.dedup();
    Some(entries)
}

fn has_implemented_state_or_transition(
    transitions: &[StateTransition],
    current_state: &str,
    implemented_states: &BTreeSet<String>,
) -> bool {
    started_in_implemented_state(transitions, implemented_states)
        || transitions.iter().any(|transition| {
            transition
                .to_state
                .as_deref()
                .is_some_and(|state| implemented_states.contains(&normalize_token(state)))
        })
        || implemented_states.contains(&normalize_token(current_state))
}

fn deduplicated_tickets(tickets: &[ObservedTicket]) -> Vec<&ObservedTicket> {
    let mut by_id: BTreeMap<&str, &ObservedTicket> = BTreeMap::new();
    for ticket in tickets {
        let id_key = if ticket.issue_id.trim().is_empty() {
            ticket.identifier.as_str()
        } else {
            ticket.issue_id.as_str()
        };
        by_id.insert(id_key, ticket);
    }
    let mut list: Vec<&ObservedTicket> = by_id.into_values().collect();
    list.sort_by(|a, b| (&a.identifier, &a.issue_id).cmp(&(&b.identifier, &b.issue_id)));
    list
}

fn actor_id(actor: Option<&Actor>) -> Option<&str> {
    actor
        .map(|entry| entry.id.trim())
        .filter(|id| !id.is_empty())
}

fn is_approval_transition(
    transition: &StateTransition,
    approved_states: &BTreeSet<String>,
) -> bool {
    let Some(to_state) = transition.to_state.as_deref().map(normalize_token) else {
        return false;
    };
    if to_state.is_empty() || !approved_states.contains(&to_state) {
        return false;
    }
    let from_state = transition.from_state.as_deref().map(normalize_token);
    from_state.as_deref() != Some(to_state.as_str())
}

#[derive(Clone, Copy)]
enum EmergencyPolicy<'a> {
    /// Both `emergency_label` and `retrospective_approval_days` are unset, or `emergency_label`
    /// is set and this issue does not carry it.
    Inactive,
    /// `retrospective_approval_days` is set while `emergency_label` is unset: any issue lacking
    /// valid pre-implementation approval is undecided (`SettingNotSet`, missing `emergency_label`).
    MissingLabel,
    /// `emergency_label` is set and matched on this issue while `retrospective_approval_days` is
    /// unset: if lacking valid pre-implementation approval, undecided (`SettingNotSet`, missing
    /// `retrospective_approval_days`).
    MissingDays { matched_label: &'a str },
    /// Both emergency settings are set and this issue carries `matched_label`.
    Active {
        matched_label: &'a str,
        window: Duration,
        observed_at: DateTime<Utc>,
    },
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

struct CycleOutcome {
    standing: TicketStanding,
    approver: Option<Actor>,
    approval_at: Option<DateTime<Utc>>,
    implemented_at: DateTime<Utc>,
    retrospective_deadline: Option<DateTime<Utc>>,
    missing_parameter: Option<&'static str>,
    reason: String,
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

    fn state_noun(self) -> &'static str {
        match self {
            Self::Change => "an implemented state",
            Self::AccessRequest => "an access-granted state",
        }
    }

    fn prior_cycle_phrase(self) -> &'static str {
        match self {
            Self::Change => "after the previous implementation before re-implementation",
            Self::AccessRequest => "after the previous grant before re-grant",
        }
    }
}

fn aggregate_cycle_outcomes(mut outcomes: Vec<CycleOutcome>) -> CycleOutcome {
    for target in [
        TicketStanding::SelfApproved,
        TicketStanding::Unapproved,
        TicketStanding::ApprovedAfterImplementation,
        TicketStanding::ApprovedAfterGrant,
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

fn evaluate_linear_cycle(
    all_approval_transitions: &[&StateTransition],
    requester_id: &str,
    cycle_impl: DateTime<Utc>,
    cycle_prior: Option<DateTime<Utc>>,
    next_impl: Option<DateTime<Utc>>,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome, ReplayError> {
    let pre_impl: Vec<&StateTransition> = all_approval_transitions
        .iter()
        .copied()
        .filter(|transition| {
            cycle_prior.is_none_or(|prior_at| transition.created_at > prior_at)
                && transition.created_at <= cycle_impl
        })
        .collect();

    let mut pre_impl_failure: Option<CycleOutcome> = None;
    let mut pre_impl_self: Option<(DateTime<Utc>, Actor)> = None;

    // 1. Judge the latest pre-action approval transition(s), failing closed on ties.
    if !pre_impl.is_empty() {
        let latest_at = pre_impl.iter().map(|t| t.created_at).max().unwrap();
        let latest: Vec<&StateTransition> = pre_impl
            .into_iter()
            .filter(|transition| transition.created_at == latest_at)
            .collect();

        let mut self_actors: Vec<&Actor> = latest
            .iter()
            .filter_map(|transition| transition.actor.as_ref())
            .filter(|actor| actor_id(Some(actor)) == Some(requester_id))
            .collect();
        self_actors.sort_by(|a, b| a.id.cmp(&b.id));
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
                    "Self-approved by the issue creator before {}; an independent approver is required.",
                    domain.action_noun(),
                ),
            });
        } else if latest
            .iter()
            .any(|transition| actor_id(transition.actor.as_ref()).is_none())
        {
            pre_impl_failure = Some(CycleOutcome {
                standing: TicketStanding::ApproverIdentityMissing,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "The latest {} transition into an approved Linear workflow state lacked an actor identity.",
                    domain.pre_action_adj(),
                ),
            });
        } else {
            let mut independent: Vec<&Actor> = latest
                .iter()
                .filter_map(|transition| transition.actor.as_ref())
                .filter(|actor| actor_id(Some(actor)).is_some_and(|id| id != requester_id))
                .collect();
            independent.sort_by(|a, b| a.id.cmp(&b.id));
            let actor = independent[0];
            return Ok(CycleOutcome {
                standing: TicketStanding::Approved,
                approver: Some(actor.clone()),
                approval_at: Some(latest_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "Transitioned into an approved Linear workflow state by someone other than the creator before {}.",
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
                reason: "Issue lacks independent pre-implementation approval and emergency_label is not set, so emergency retrospective approval eligibility cannot be determined."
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
                    "Issue carries emergency label '{matched_label}' and lacks independent pre-implementation approval, but retrospective_approval_days is not set."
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
            let in_window_retro: Vec<&StateTransition> = all_approval_transitions
                .iter()
                .copied()
                .filter(|transition| {
                    transition.created_at > cycle_impl && transition.created_at <= approval_upper
                })
                .collect();

            let mut self_fallback = pre_impl_self;
            if !in_window_retro.is_empty() {
                let latest_at = in_window_retro.iter().map(|t| t.created_at).max().unwrap();
                let latest: Vec<&StateTransition> = in_window_retro
                    .into_iter()
                    .filter(|transition| transition.created_at == latest_at)
                    .collect();

                let mut self_actors: Vec<&Actor> = latest
                    .iter()
                    .filter_map(|transition| transition.actor.as_ref())
                    .filter(|actor| actor_id(Some(actor)) == Some(requester_id))
                    .collect();
                self_actors.sort_by(|a, b| a.id.cmp(&b.id));
                if let Some(&actor) = self_actors.first() {
                    self_fallback = Some((latest_at, actor.clone()));
                } else if latest
                    .iter()
                    .any(|transition| actor_id(transition.actor.as_ref()).is_none())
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
                                "Emergency issue (label '{matched_label}') has a post-implementation transition into an approved Linear workflow state without an actor identity; awaits verifiable independent retrospective approval until {deadline_text}."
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
                                "Emergency issue (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) without a verifiable independent approval transition."
                            ),
                        }
                    });
                } else {
                    let mut independent: Vec<&Actor> = latest
                        .iter()
                        .filter_map(|transition| transition.actor.as_ref())
                        .filter(|actor| actor_id(Some(actor)).is_some_and(|id| id != requester_id))
                        .collect();
                    independent.sort_by(|a, b| a.id.cmp(&b.id));
                    let actor = independent[0];
                    return Ok(CycleOutcome {
                        standing: TicketStanding::RetrospectivelyApproved,
                        approver: Some(actor.clone()),
                        approval_at: Some(latest_at),
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency issue (label '{matched_label}') retrospectively transitioned into an approved Linear workflow state by someone other than the creator before the retrospective deadline ({deadline_text})."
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
                        .actor
                        .as_ref()
                        .filter(|actor| actor_id(Some(actor)).is_some_and(|id| id != requester_id))
                        .map(|actor| (transition.created_at, actor))
                })
                .collect();
            late_independent.sort_by(|a, b| (a.0, &a.1.id).cmp(&(b.0, &b.1.id)));
            if let Some((at, actor)) = late_independent.first().copied() {
                return Ok(CycleOutcome {
                    standing: TicketStanding::ApprovedAfterImplementation,
                    approver: Some(actor.clone()),
                    approval_at: Some(at),
                    implemented_at: cycle_impl,
                    retrospective_deadline: Some(deadline),
                    missing_parameter: None,
                    reason: format!(
                        "Emergency issue (label '{matched_label}') received an independent Linear workflow state approval only after the retrospective approval deadline ({deadline_text})."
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
                            .actor
                            .as_ref()
                            .filter(|actor| actor_id(Some(actor)) == Some(requester_id))
                            .map(|actor| (transition.created_at, actor))
                    })
                    .collect();
                late_self.sort_by(|a, b| (a.0, &a.1.id).cmp(&(b.0, &b.1.id)));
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
                            "Emergency issue (label '{matched_label}') only has self-approval by the creator; awaits independent Linear workflow retrospective approval until {deadline_text}."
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
                            "Emergency issue (label '{matched_label}') awaits independent Linear workflow retrospective approval until {deadline_text}."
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
                        "Emergency issue (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) with only self-approval by the creator."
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
                        "Emergency issue (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) without an independent approval transition."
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

    // 2. Approved only after implementation (self-approved vs independent). On non-final cycles,
    // require a known actor so a missing-identity transition for the next cycle leaves an
    // unapproved earlier cycle classified as Unapproved.
    let mut post_impl: Vec<&StateTransition> = all_approval_transitions
        .iter()
        .copied()
        .filter(|transition| {
            transition.created_at > cycle_impl
                && next_impl.is_none_or(|next_at| {
                    transition.created_at <= next_at
                        && actor_id(transition.actor.as_ref()).is_some()
                })
        })
        .collect();

    if !post_impl.is_empty() {
        post_impl.sort_by_key(|transition| transition.created_at);
        let mut known_actors: Vec<(DateTime<Utc>, &Actor)> = post_impl
            .iter()
            .filter_map(|transition| {
                transition
                    .actor
                    .as_ref()
                    .filter(|actor| actor_id(Some(actor)).is_some())
                    .map(|actor| (transition.created_at, actor))
            })
            .collect();
        known_actors.sort_by(|a, b| (a.0, &a.1.id).cmp(&(b.0, &b.1.id)));
        let all_self = !known_actors.is_empty()
            && known_actors
                .iter()
                .all(|(_, actor)| actor.id.trim() == requester_id);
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
                    "Self-approved by the issue creator after {}; independent {} approval is required.",
                    domain.action_noun(),
                    domain.pre_action_adj(),
                ),
            });
        }
        let independent_after = known_actors
            .into_iter()
            .find(|(_, actor)| actor.id.trim() != requester_id);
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
                "Transitioned into an approved Linear workflow state only after reaching {}.",
                domain.state_noun(),
            ),
        });
    }

    // 3. Unapproved: complete history with zero valid transitions into approved_states.
    let reason = if cycle_prior.is_some() && !all_approval_transitions.is_empty() {
        format!(
            "No transition into an approved Linear workflow state was recorded {}.",
            domain.prior_cycle_phrase(),
        )
    } else {
        format!(
            "No transition into an approved Linear workflow state was recorded before {}.",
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

fn evaluate_linear_cycles(
    transitions: &[StateTransition],
    approved_states: &BTreeSet<String>,
    requester_id: &str,
    entries: &[DateTime<Utc>],
    first_in_window_idx: usize,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome, ReplayError> {
    let all_approval_transitions: Vec<&StateTransition> = transitions
        .iter()
        .filter(|transition| is_approval_transition(transition, approved_states))
        .collect();
    let mut outcomes = Vec::with_capacity(entries.len().saturating_sub(first_in_window_idx));
    for idx in first_in_window_idx..entries.len() {
        let cycle_prior = idx.checked_sub(1).map(|prev| entries[prev]);
        let next_impl = entries.get(idx + 1).copied();
        outcomes.push(evaluate_linear_cycle(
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

fn history_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            "Linear refused the OAuth token (HTTP 401 / AUTHENTICATION_ERROR) while reading issue history."
                .to_owned()
        }
        SourceError::ScopeDenied => {
            "Linear returned HTTP 403 / FORBIDDEN while reading issue history; grant the read scope."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Linear rate-limited (HTTP 429 / RATELIMITED) the issue history query beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "Linear issue history or attachment pagination stopped early or returned an invalid cursor."
                .to_owned()
        }
        SourceError::InvalidResponse => {
            "Linear returned an unreadable issue history GraphQL response or GraphQL errors."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Linear could not be reached while reading issue state history.".to_owned()
        }
    }
}

fn checked_inc(counter: &mut u32) -> Result<(), ReplayError> {
    *counter = counter.checked_add(1).ok_or(ReplayError::CountOverflow)?;
    Ok(())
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
    let has_overlap = !normalized.overlapping_states().is_empty();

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

    let team_set: BTreeSet<String> = normalized
        .team_keys
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let label_set: BTreeSet<String> = normalized
        .ticket_labels
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let approved_set: BTreeSet<String> = normalized
        .approved_states
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let implemented_set: BTreeSet<String> = normalized
        .implemented_states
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

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !team_set.contains(&normalize_token(&ticket.team_key)) {
            continue;
        }
        if !label_set.is_empty()
            && !ticket
                .labels
                .iter()
                .any(|label| label_set.contains(&normalize_token(label)))
        {
            continue;
        }

        let matched_label = matched_emergency_label(&ticket.labels, &normalized);
        let emergency_policy =
            ticket_emergency_policy(matched_label, &normalized, inputs.observed_at)?;
        let emergency_label_matched = matched_label.map(str::to_owned);

        let (linked_pull_requests, attachments_error) = match &ticket.attachments {
            AttachmentsFetch::Ok { links } => (links.clone(), None),
            AttachmentsFetch::NotRequested => (Vec::new(), None),
            AttachmentsFetch::Error { error } => (Vec::new(), Some(*error)),
        };

        let transitions = match &ticket.history {
            HistoryFetch::Ok { transitions } => {
                let mut sorted = transitions.clone();
                sorted.sort_by(|a, b| {
                    (a.created_at, &a.from_state, &a.to_state).cmp(&(
                        b.created_at,
                        &b.from_state,
                        &b.to_state,
                    ))
                });
                sorted
            }
            HistoryFetch::Error { error } => {
                coverage = coverage.and(true, coverage_reason(*error));
                if let Some(att_error) = attachments_error {
                    coverage = coverage.and(true, coverage_reason(att_error));
                }
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
                ticket_results.push(TicketResult {
                    identifier: ticket.identifier.clone(),
                    issue_id: ticket.issue_id.clone(),
                    team_key: ticket.team_key.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_state: ticket.current_state.clone(),
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    emergency_label_matched,
                    retrospective_deadline: None,
                    transitions: Vec::new(),
                    linked_pull_requests,
                    standing: TicketStanding::UnreadableHistory,
                    reason: history_error_reason(*error),
                });
                continue;
            }
        };

        if !has_implemented_state_or_transition(
            &transitions,
            &ticket.current_state,
            &implemented_set,
        ) {
            continue;
        }

        let Some(entries) = implementation_entries(
            &transitions,
            &ticket.current_state,
            ticket.completed_at,
            ticket.created_at,
            &implemented_set,
        )
        .filter(|entries| !entries.is_empty()) else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            if let Some(att_error) = attachments_error {
                coverage = coverage.and(true, coverage_reason(att_error));
            }
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: None,
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: "Issue is in an implemented state but lacks a state transition, completedAt, and createdAt timestamp."
                    .to_owned(),
            });
            continue;
        };

        if let Some(&future_ts) = entries.iter().find(|&&ts| ts > inputs.observed_at) {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            if let Some(att_error) = attachments_error {
                coverage = coverage.and(true, coverage_reason(att_error));
            }
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(future_ts),
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: "Issue implementation timestamp is after the run observation time (clock anomaly)."
                    .to_owned(),
            });
            continue;
        }

        let Some(first_in_window_idx) = entries.iter().position(|&ts| ts >= window_start) else {
            continue;
        };
        let default_implemented_at = entries[first_in_window_idx];
        if let Some(att_error) = attachments_error {
            coverage = coverage.and(true, coverage_reason(att_error));
        }

        checked_inc(&mut judged.sampled_tickets)?;

        let Some(requester_id) = actor_id(ticket.requester.as_ref()) else {
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(default_implemented_at),
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::MissingRequester,
                reason: "Issue lacks a creator id, so separation of duties cannot be verified."
                    .to_owned(),
            });
            continue;
        };

        let CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at,
            retrospective_deadline,
            missing_parameter,
            reason,
        } = evaluate_linear_cycles(
            &transitions,
            &approved_set,
            requester_id,
            &entries,
            first_in_window_idx,
            emergency_policy,
            ApprovalDomain::Change,
        )?;
        if let Some(missing_key) = missing_parameter {
            coverage = coverage.and(true, CoverageReason::SettingNotSet);
            push_unique(&mut runtime_missing_parameters, missing_key);
        }

        match standing {
            TicketStanding::Approved => checked_inc(&mut judged.approved)?,
            TicketStanding::RetrospectivelyApproved => {
                checked_inc(&mut judged.retrospectively_approved)?;
                tickets_retrospectively_approved.push(ticket.identifier.clone());
            }
            TicketStanding::SelfApproved => {
                checked_inc(&mut judged.self_approved)?;
                tickets_without_approval.push(ticket.identifier.clone());
            }
            TicketStanding::Unapproved => {
                checked_inc(&mut judged.unapproved)?;
                tickets_without_approval.push(ticket.identifier.clone());
            }
            TicketStanding::ApprovedAfterImplementation | TicketStanding::ApprovedAfterGrant => {
                checked_inc(&mut judged.approved_after_implementation)?;
                tickets_without_approval.push(ticket.identifier.clone());
            }
            TicketStanding::EmergencyApprovalPending => {
                checked_inc(&mut judged.emergency_pending)?;
            }
            TicketStanding::UnreadableHistory
            | TicketStanding::MissingRequester
            | TicketStanding::ApproverIdentityMissing
            | TicketStanding::SettingNotSet => {
                checked_inc(&mut judged.undecided)?;
            }
        }

        ticket_results.push(TicketResult {
            identifier: ticket.identifier.clone(),
            issue_id: ticket.issue_id.clone(),
            team_key: ticket.team_key.clone(),
            labels: ticket.labels.clone(),
            title: ticket.title.clone(),
            current_state: ticket.current_state.clone(),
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
    let has_overlap = !normalized.overlapping_states().is_empty();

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

    let team_set: BTreeSet<String> = normalized
        .team_keys
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let label_set: BTreeSet<String> = normalized
        .ticket_labels
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let approved_set: BTreeSet<String> = normalized
        .approved_states
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let granted_set: BTreeSet<String> = normalized
        .granted_states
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

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !team_set.contains(&normalize_token(&ticket.team_key)) {
            continue;
        }
        if !label_set.is_empty()
            && !ticket
                .labels
                .iter()
                .any(|label| label_set.contains(&normalize_token(label)))
        {
            continue;
        }

        let transitions = match &ticket.history {
            HistoryFetch::Ok { transitions } => {
                let mut sorted = transitions.clone();
                sorted.sort_by(|a, b| {
                    (a.created_at, &a.from_state, &a.to_state).cmp(&(
                        b.created_at,
                        &b.from_state,
                        &b.to_state,
                    ))
                });
                sorted
            }
            HistoryFetch::Error { error } => {
                coverage = coverage.and(true, coverage_reason(*error));
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
                ticket_results.push(TicketResult {
                    identifier: ticket.identifier.clone(),
                    issue_id: ticket.issue_id.clone(),
                    team_key: ticket.team_key.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_state: ticket.current_state.clone(),
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    emergency_label_matched: None,
                    retrospective_deadline: None,
                    transitions: Vec::new(),
                    linked_pull_requests: Vec::new(),
                    standing: TicketStanding::UnreadableHistory,
                    reason: history_error_reason(*error),
                });
                continue;
            }
        };

        if !has_implemented_state_or_transition(&transitions, &ticket.current_state, &granted_set) {
            continue;
        }

        let Some(entries) = implementation_entries(
            &transitions,
            &ticket.current_state,
            ticket.completed_at,
            ticket.created_at,
            &granted_set,
        )
        .filter(|entries| !entries.is_empty()) else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: None,
                emergency_label_matched: None,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests: Vec::new(),
                standing: TicketStanding::UnreadableHistory,
                reason: "Issue is in an access-granted state but lacks a state transition, completedAt, and createdAt timestamp."
                    .to_owned(),
            });
            continue;
        };

        if let Some(&future_ts) = entries.iter().find(|&&ts| ts > inputs.observed_at) {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            checked_inc(&mut judged.sampled_tickets)?;
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(future_ts),
                emergency_label_matched: None,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests: Vec::new(),
                standing: TicketStanding::UnreadableHistory,
                reason: "Issue access-granted timestamp is after the run observation time (clock anomaly)."
                    .to_owned(),
            });
            continue;
        }

        let Some(first_in_window_idx) = entries.iter().position(|&ts| ts >= window_start) else {
            continue;
        };
        let default_granted_at = entries[first_in_window_idx];

        checked_inc(&mut judged.sampled_tickets)?;

        let Some(requester_id) = actor_id(ticket.requester.as_ref()) else {
            checked_inc(&mut judged.undecided)?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                approver: None,
                approval_at: None,
                implemented_at: Some(default_granted_at),
                emergency_label_matched: None,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests: Vec::new(),
                standing: TicketStanding::MissingRequester,
                reason: "Issue lacks a creator id, so separation of duties cannot be verified."
                    .to_owned(),
            });
            continue;
        };

        let CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at,
            retrospective_deadline: _,
            missing_parameter: _,
            reason,
        } = evaluate_linear_cycles(
            &transitions,
            &approved_set,
            requester_id,
            &entries,
            first_in_window_idx,
            EmergencyPolicy::Inactive,
            ApprovalDomain::AccessRequest,
        )?;

        match standing {
            TicketStanding::Approved | TicketStanding::RetrospectivelyApproved => {
                checked_inc(&mut judged.approved)?
            }
            TicketStanding::SelfApproved => {
                checked_inc(&mut judged.self_approved)?;
                tickets_without_approval.push(ticket.identifier.clone());
            }
            TicketStanding::Unapproved => {
                checked_inc(&mut judged.unapproved)?;
                tickets_without_approval.push(ticket.identifier.clone());
            }
            TicketStanding::ApprovedAfterGrant | TicketStanding::ApprovedAfterImplementation => {
                checked_inc(&mut judged.approved_after_grant)?;
                tickets_without_approval.push(ticket.identifier.clone());
            }
            TicketStanding::EmergencyApprovalPending
            | TicketStanding::UnreadableHistory
            | TicketStanding::MissingRequester
            | TicketStanding::ApproverIdentityMissing
            | TicketStanding::SettingNotSet => {
                checked_inc(&mut judged.undecided)?;
            }
        }

        ticket_results.push(TicketResult {
            identifier: ticket.identifier.clone(),
            issue_id: ticket.issue_id.clone(),
            team_key: ticket.team_key.clone(),
            labels: ticket.labels.clone(),
            title: ticket.title.clone(),
            current_state: ticket.current_state.clone(),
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
            missing_parameters: Vec::new(),
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: 0,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: 0,
            approved_after_grant: judged.approved_after_grant,
            emergency_pending: 0,
            undecided: judged.undecided,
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
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            Some(name) => format!("{name} ({})", actor.id),
            None => actor.id.clone(),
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
        ticket.identifier.clone()
    } else {
        format!("{} — {label_title}", ticket.identifier)
    };
    let obs_key = if ticket.issue_id.trim().is_empty() {
        format!("ticket-{}", ticket.identifier)
    } else {
        format!("ticket-{}-{}", ticket.identifier, ticket.issue_id)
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
            "Requester {}; approver {}; approved {}; implemented {}{emergency_text}; {} state transitions; linked PRs: {pr_text}. {}",
            actor_text(ticket.requester.as_ref()),
            actor_text(ticket.approver.as_ref()),
            when(ticket.approval_at),
            when(ticket.implemented_at),
            ticket.transitions.len(),
            ticket.reason,
        ),
        source: format!("{SOURCE}, issue {}", ticket.identifier),
        observed_at,
    }
}

fn listing_error_detail(inputs: &Inputs, error: SourceError) -> String {
    if inputs.organization_mismatch {
        return "Linear returned an organization urlKey that does not match OPEN_COMPLIANCE_LINEAR_ORGANIZATION, so issues were not read."
            .to_owned();
    }
    if !inputs.missing_teams.is_empty() {
        return format!(
            "Configured Linear team(s) could not be read (typo or private team without token access): {}.",
            inputs.missing_teams.join(", ")
        );
    }
    match error {
        SourceError::Authentication => {
            "Linear refused the configured OAuth token (HTTP 401 / AUTHENTICATION_ERROR), so change and access issues could not be read."
                .to_owned()
        }
        SourceError::ScopeDenied => {
            "Linear returned HTTP 403 / FORBIDDEN on GraphQL queries: grant the read OAuth scope."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Linear returned HTTP 429 / RATELIMITED beyond the retry budget, so issues could not be read in full."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "The Linear GraphQL listing stopped before its final page or returned an inconsistent pagination cursor, so coverage is incomplete."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Linear could not be reached, so change and access issues could not be read.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Linear returned an unreadable GraphQL response or GraphQL errors.".to_owned()
        }
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, `.with_blocking_settings(...)`, and `.with_overlapping_settings(...)`,
/// and binary-searching per-issue observations (failing first, then undecided, then approved) so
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
    let overlapping = parameters.overlapping_states();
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
            "Required Linear approval test settings are unset or invalid, and approved workflow states overlap implemented workflow states ({}), so issues could not be judged.",
            overlapping.join(", ")
        )
    } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
        "Required Linear approval test settings are unset or invalid, so issues could not be judged."
            .to_owned()
    } else if !overlapping.is_empty() {
        format!(
            "Approved workflow states and implemented workflow states overlap ({}), so pre-implementation approval cannot be established.",
            overlapping.join(", ")
        )
    } else if let Some(error) = inputs.listing_error
        && assessment.sampled_tickets == 0
    {
        listing_error_detail(inputs, error)
    } else if assessment.sampled_tickets == 0 {
        "No implemented change or access issues were sampled in the configured Linear teams and audit period; empty listings stay insufficient evidence because private teams or label filters can hide issues."
            .to_owned()
    } else if assessment.retrospectively_approved > 0 || assessment.emergency_pending > 0 {
        format!(
            "{} of {} sampled Linear issues passed ({} pre-implementation, {} retrospective emergency approval); {} self-approved, {} unapproved, {} approved after implementation, {} awaiting retrospective approval, {} undecided.",
            assessment
                .approved
                .saturating_add(assessment.retrospectively_approved),
            assessment.sampled_tickets,
            assessment.approved,
            assessment.retrospectively_approved,
            assessment.self_approved,
            assessment.unapproved,
            assessment.approved_after_implementation,
            assessment.emergency_pending,
            assessment.undecided,
        )
    } else {
        format!(
            "{} of {} sampled Linear issues have an independent pre-implementation transition into an approved workflow state; {} self-approved, {} unapproved, {} approved after implementation, {} undecided.",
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
        label: "Sampled change and access issues".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let seen_scopes: BTreeSet<&str> = inputs.missing_scopes.iter().map(String::as_str).collect();
    for scope in seen_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("Linear refused a read-only GraphQL query that requires {scope}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !inputs.missing_teams.is_empty() {
        facts.push(Observation {
            key: "teams-unreadable".to_owned(),
            label: "Teams not accessible".to_owned(),
            detail: format!(
                "Configured Linear team keys were absent from accessible teams (check for typos or grant the OAuth token or app access to private teams): {}.",
                inputs.missing_teams.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !overlapping.is_empty() {
        facts.push(Observation {
            key: "parameter-state-overlap".to_owned(),
            label: "Overlapping workflow states".to_owned(),
            detail: format!(
                "approved_states and implemented_states must be disjoint; remove overlapping state(s) on this test's Settings page: {}.",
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
            APPROVED_STATES.key.to_owned(),
            IMPLEMENTED_STATES.key.to_owned(),
        ]
    } else {
        Vec::new()
    };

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
        (
            priority,
            ticket.identifier.as_str(),
            ticket.issue_id.as_str(),
        )
    });

    let description = if (!assessment.missing_parameters.is_empty()
        || !overlapping.is_empty()
        || inputs.listing_error.is_some())
        && assessment.sampled_tickets == 0
    {
        "Linear change and access approvals could not be judged because required settings were unset or overlapping, or the issue listing was unreadable."
            .to_owned()
    } else {
        format!(
            "Linear change and access approvals across {} sampled implemented issues.",
            assessment.sampled_tickets
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        if !assessment.tickets_retrospectively_approved.is_empty() {
            let shown_retro: Vec<&str> = listed[..kept]
                .iter()
                .filter(|ticket| ticket.standing == TicketStanding::RetrospectivelyApproved)
                .map(|ticket| ticket.identifier.as_str())
                .collect();
            let total_retro = assessment.tickets_retrospectively_approved.len();
            let detail = if shown_retro.len() == total_retro {
                format!(
                    "{total_retro} sampled issue(s) passed only through retrospective emergency approval: {}.",
                    shown_retro.join(", "),
                )
            } else if shown_retro.is_empty() {
                format!(
                    "{total_retro} sampled issue(s) passed only through retrospective emergency approval; the run's receipt holds each of them."
                )
            } else {
                format!(
                    "{total_retro} sampled issue(s) passed only through retrospective emergency approval ({} listed below: {}; the run's receipt holds all of them).",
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
                    "{} more issues are counted above and not listed here; the run's receipt holds each of them.",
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
                        "organization".to_owned(),
                        "teams".to_owned(),
                        "issues".to_owned(),
                        "history".to_owned(),
                        "attachments".to_owned(),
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
    let label_title = truncate_chars(&ticket.title, limits::TITLE_MAX);
    let label = if label_title.is_empty() {
        ticket.identifier.clone()
    } else {
        format!("{} — {label_title}", ticket.identifier)
    };
    let obs_key = if ticket.issue_id.trim().is_empty() {
        format!("ticket-{}", ticket.identifier)
    } else {
        format!("ticket-{}-{}", ticket.identifier, ticket.issue_id)
    };
    Observation {
        key: obs_key,
        label,
        detail: format!(
            "Requester {}; approver {}; approved {}; granted {}; {} state transitions. {}",
            actor_text(ticket.requester.as_ref()),
            actor_text(ticket.approver.as_ref()),
            when(ticket.approval_at),
            when(ticket.implemented_at),
            ticket.transitions.len(),
            ticket.reason,
        ),
        source: format!("{SOURCE}, issue {}", ticket.identifier),
        observed_at,
    }
}

fn access_listing_error_detail(inputs: &Inputs, error: SourceError) -> String {
    if inputs.organization_mismatch {
        return "Linear returned an organization urlKey that does not match OPEN_COMPLIANCE_LINEAR_ORGANIZATION, so access request issues were not read."
            .to_owned();
    }
    if !inputs.missing_teams.is_empty() {
        return format!(
            "Configured Linear access-request team(s) could not be read (typo or private team without token access): {}.",
            inputs.missing_teams.join(", ")
        );
    }
    match error {
        SourceError::Authentication => {
            "Linear refused the configured OAuth token (HTTP 401 / AUTHENTICATION_ERROR), so access request issues could not be read."
                .to_owned()
        }
        SourceError::ScopeDenied => {
            "Linear returned HTTP 403 / FORBIDDEN on GraphQL queries: grant the read OAuth scope."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Linear returned HTTP 429 / RATELIMITED beyond the retry budget, so access request issues could not be read in full."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "The Linear GraphQL access-request listing stopped before its final page or returned an inconsistent pagination cursor, so coverage is incomplete."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Linear could not be reached, so access request issues could not be read.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Linear returned an unreadable GraphQL response or GraphQL errors.".to_owned()
        }
    }
}

/// Builds the portable [`CheckResult`] for `linear.access-request-approvals@1`, attaching
/// `.with_judged(...)`, `.with_settings(...)`, `.with_blocking_settings(...)`, and
/// `.with_overlapping_settings(...)`, and binary-searching per-issue observations so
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
    let overlapping = parameters.overlapping_states();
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
            "Required Linear access-request test settings are unset or invalid, and approved workflow states overlap access-granted workflow states ({}), so access requests could not be judged.",
            overlapping.join(", ")
        )
    } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
        "Required Linear access-request test settings are unset or invalid, so access requests could not be judged."
            .to_owned()
    } else if !overlapping.is_empty() {
        format!(
            "Approved workflow states and access-granted workflow states overlap ({}), so approval before access is granted cannot be established.",
            overlapping.join(", ")
        )
    } else if let Some(error) = inputs.listing_error
        && assessment.sampled_tickets == 0
    {
        access_listing_error_detail(inputs, error)
    } else if assessment.sampled_tickets == 0 {
        "No granted access request issues were sampled in the configured Linear teams and audit period; empty listings stay insufficient evidence because private teams or label filters can hide issues."
            .to_owned()
    } else {
        format!(
            "{} of {} sampled Linear access requests have an independent pre-grant transition into an approved workflow state; {} self-approved, {} unapproved, {} approved after grant, {} undecided.",
            assessment.approved,
            assessment.sampled_tickets,
            assessment.self_approved,
            assessment.unapproved,
            assessment.approved_after_grant,
            assessment.undecided,
        )
    };

    let mut facts = vec![Observation {
        key: "tickets".to_owned(),
        label: "Sampled access request issues".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let seen_scopes: BTreeSet<&str> = inputs.missing_scopes.iter().map(String::as_str).collect();
    for scope in seen_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("Linear refused a read-only GraphQL query that requires {scope}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !inputs.missing_teams.is_empty() {
        facts.push(Observation {
            key: "teams-unreadable".to_owned(),
            label: "Teams not accessible".to_owned(),
            detail: format!(
                "Configured Linear access-request team keys were absent from accessible teams (check for typos or grant the OAuth token or app access to private teams): {}.",
                inputs.missing_teams.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !overlapping.is_empty() {
        facts.push(Observation {
            key: "parameter-state-overlap".to_owned(),
            label: "Overlapping workflow states".to_owned(),
            detail: format!(
                "approved_states and granted_states must be disjoint; remove overlapping state(s) on this test's Settings page: {}.",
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
            ACCESS_APPROVED_STATES.key.to_owned(),
            GRANTED_STATES.key.to_owned(),
        ]
    } else {
        Vec::new()
    };

    let mut listed: Vec<&TicketResult> = assessment.tickets.iter().collect();
    listed.sort_by_key(|ticket| {
        let priority = if ticket.standing.is_failure() {
            0u8
        } else if ticket.standing.is_undecided() {
            1u8
        } else {
            2u8
        };
        (
            priority,
            ticket.identifier.as_str(),
            ticket.issue_id.as_str(),
        )
    });

    let description = if (!assessment.missing_parameters.is_empty()
        || !overlapping.is_empty()
        || inputs.listing_error.is_some())
        && assessment.sampled_tickets == 0
    {
        "Linear access request approvals could not be judged because required settings were unset or overlapping, or the issue listing was unreadable."
            .to_owned()
    } else {
        format!(
            "Linear access request approvals across {} sampled granted issues.",
            assessment.sampled_tickets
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
                    "{} more issues are counted above and not listed here; the run's receipt holds each of them.",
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
                    requested_scope: vec![
                        "organization".to_owned(),
                        "teams".to_owned(),
                        "issues".to_owned(),
                        "history".to_owned(),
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

/// Stored sub-receipt for the separate Linear access-request approval check
/// (`linear.access-request-approvals@1`). Never holds tokens, descriptions, comments, or emails.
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

/// Stored record of one Linear run: schema version, rule identity, collector version, observation
/// timestamp, normalized parameters, normalized issue inputs, full assessment, and optional
/// separate access-request sub-receipt. Never holds tokens, authorization headers, issue
/// descriptions, comments, or user emails.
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
        let parameters = Parameters::from_settings(settings).normalized();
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
    /// schema/rule/collector metadata is unrecognized, parameters are unnormalized, counts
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
        let parameters = Parameters::from_settings(settings).normalized();
        evaluate_checked(&self.inputs, &parameters).map(|(assessment, _)| assessment)
    }
}
