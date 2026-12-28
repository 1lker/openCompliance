//! Serializable domain types, operator parameters, compact judged counts, and connection health
//! derivation for Linear approval checks.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::catalog::{
    ACCESS_APPROVED_STATES, ACCESS_LOOKBACK_DAYS, ACCESS_PARAMETERS, ACCESS_TEAM_KEYS,
    ACCESS_TICKET_LABELS, APPROVED_STATES, EMERGENCY_LABEL, GRANTED_STATES, IMPLEMENTED_STATES,
    LOOKBACK_DAYS, PARAMETERS, RETROSPECTIVE_APPROVAL_DAYS, TEAM_KEYS, TICKET_LABELS,
    valid_team_key,
};
use crate::{
    connector_contract::{
        Coverage, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::{HealthChange, HealthState},
    },
    linear::Failure,
    test_settings::{self, MAX_DAYS, Settings},
    ticketing_approval::{
        AccessJudgedCounts, AccessOutcomeContext, ChangeJudgedCounts, ChangeOutcomeContext,
        SharedStanding, TicketingActor, TicketingOverflow, effective_collection_days,
        judged_access_consistent, judged_access_outcome, judged_change_consistent,
        judged_change_outcome, normalize_names, normalize_optional_label, overlapping_tokens,
        parameters_cover_window,
    },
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
    /// Malformed JSON, missing required GraphQL fields, or unexpected GraphQL `errors` array.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a Linear API error to a contract [`CoverageReason`]. HTTP 401 / `AUTHENTICATION_ERROR`
/// maps to `CredentialRefused` and is never classified as `MissingPermission`.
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
        let emergency_label =
            normalize_optional_label(settings.label(EMERGENCY_LABEL.key).as_deref());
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
            emergency_label: normalize_optional_label(self.emergency_label.as_deref()),
            retrospective_approval_days: self.retrospective_approval_days,
        }
    }

    /// Effective upstream issue collection lookback in days, widened by
    /// `retrospective_approval_days` when both emergency settings are configured.
    pub fn effective_collection_days(&self) -> Option<u32> {
        let normalized = self.normalized();
        effective_collection_days(
            normalized.lookback_days,
            normalized.emergency_label.as_deref(),
            normalized.retrospective_approval_days,
        )
    }

    /// Normalized workflow state names appearing in both `approved_states` and
    /// `implemented_states`. Overlapping states make pre-implementation approval ambiguous and
    /// block deciding.
    pub fn overlapping_states(&self) -> Vec<String> {
        overlapping_tokens(
            self.approved_states.as_deref(),
            self.implemented_states.as_deref(),
        )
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
    /// labels, implemented states, or lookback/emergency window days.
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
        let window_covered = parameters_cover_window(
            old_days,
            old.emergency_label.as_deref(),
            old.retrospective_approval_days,
            new_days,
            new.emergency_label.as_deref(),
            new.retrospective_approval_days,
        );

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
        overlapping_tokens(
            self.approved_states.as_deref(),
            self.granted_states.as_deref(),
        )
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

impl TicketingActor for Actor {
    fn actor_id(&self) -> &str {
        &self.id
    }

    fn display_name(&self) -> Option<&str> {
        self.name.as_deref()
    }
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

/// A change of ownership. An explicit null endpoint means unassigned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssignmentChange {
    pub created_at: DateTime<Utc>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub from: Option<Actor>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub to: Option<Actor>,
}

/// Result of reading one issue's workflow state history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HistoryFetch {
    Ok {
        transitions: Vec<StateTransition>,
        /// Older receipts did not collect assignment changes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assignments: Option<Vec<AssignmentChange>>,
    },
    Error {
        error: SourceError,
    },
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
    /// Who the issue is assigned to: the person doing the work, compared with the approver of a
    /// change. Receipts from before it was read carry none and compare the creator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<Actor>,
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
    /// Names in the test's settings that Linear does not have. Their issues are left out without an error,
    /// so the test must not pass and the list of failures is not complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_names: Vec<String>,
    /// Why Linear could not be asked whether every name in the test's settings exists. The test must not
    /// pass then. It says nothing about the connection, whose own reads worked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names_unread: Option<SourceError>,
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

impl From<SharedStanding> for TicketStanding {
    fn from(standing: SharedStanding) -> Self {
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

/// Assignment at a verified workflow transition. Null assignee means unassigned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = LinearApprovalAssignment)]
pub struct ApprovalAssignment {
    #[schema(required = true)]
    pub assignee: Option<Actor>,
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
    /// Who the issue is assigned to, when Linear named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_assignment: Option<ApprovalAssignment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation_assignment: Option<ApprovalAssignment>,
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

impl Assessment {
    pub(crate) fn empty(coverage: &Coverage, missing_parameters: Vec<String>) -> Self {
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
            tickets: Vec::new(),
            tickets_without_approval: Vec::new(),
            tickets_retrospectively_approved: Vec::new(),
        }
    }
}

/// Compact `O(1)` judged summary attached to [`crate::connector_contract::CheckResult`] so
/// portable exports always fit within `portable::MAX_BYTES` (64 KiB) for any issue volume while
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
}

impl JudgedInputs {
    fn shared_counts(&self) -> ChangeJudgedCounts {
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
            rule_counts: None,
        }
    }

    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        judged_change_consistent(&self.shared_counts())
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized settings.
    pub fn outcome(&self, parameters: &Parameters) -> Option<ContractOutcome> {
        let normalized = parameters.normalized();
        let has_blocking_or_overlap =
            !normalized.blocking_keys().is_empty() || !normalized.overlapping_states().is_empty();
        let has_approved_workflow_states = normalized
            .approved_states
            .as_deref()
            .is_some_and(|states| !states.is_empty());
        judged_change_outcome(
            &self.shared_counts(),
            ChangeOutcomeContext {
                has_blocking_or_overlap,
                emergency_label_set: normalized.emergency_label.is_some(),
                retrospective_days_set: normalized.retrospective_approval_days.is_some(),
                has_approved_workflow_states,
            },
        )
    }
}

/// Compact `O(1)` judged summary attached to [`crate::connector_contract::CheckResult`] for
/// `linear.access-request-approvals` so portable exports stay within `portable::MAX_BYTES`
/// (64 KiB) while replaying offline.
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
    fn shared_counts(&self) -> AccessJudgedCounts {
        AccessJudgedCounts {
            judged: self.judged,
            sampled_tickets: self.sampled_tickets,
            approved: self.approved,
            self_approved: self.self_approved,
            unapproved: self.unapproved,
            approved_after_grant: self.approved_after_grant,
            undecided: self.undecided,
            rule_counts: None,
        }
    }

    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        judged_access_consistent(&self.shared_counts())
    }

    /// Recomputes the contract outcome from the compact judged counts and normalized access
    /// settings.
    pub fn outcome(&self, parameters: &AccessParameters) -> Option<ContractOutcome> {
        let normalized = parameters.normalized();
        let has_blocking_or_overlap =
            !normalized.blocking_keys().is_empty() || !normalized.overlapping_states().is_empty();
        let has_approved_workflow_states = normalized
            .approved_states
            .as_deref()
            .is_some_and(|states| !states.is_empty());
        judged_access_outcome(
            &self.shared_counts(),
            AccessOutcomeContext {
                has_blocking_or_overlap,
                has_approved_workflow_states,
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
