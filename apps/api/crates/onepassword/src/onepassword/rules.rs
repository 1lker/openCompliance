//! 1Password workforce enrolment and leaver suspension rule as pure functions of what one run
//! read.
//!
//! A stored receipt carries every input (including the HR people roster snapshot read when the run
//! started, deduplicated 1Password users, and 120-day MFA and sign-in event metadata) and the
//! operator parameters used, and each recorded check carries its operator settings and compact
//! judged inputs (`JudgedInputs`), so both [`Receipt::replay`] and portable connector-check replay
//! reproduce the verdict offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        leavers,
        portable::{self, Judge, Judged},
    },
    hr_roster::{self, MatchKey, Status as HrStatus},
    test_settings::{Parameter, RuleParameters, Settings},
};

/// Narrowest 1Password scope required to list active and suspended users.
pub const USERS_SCOPE: &str = "users.view";
/// Narrowest 1Password scope required to read 120-day MFA and sign-in audit event metadata.
pub const AUDIT_EVENTS_SCOPE: &str = "audit-events.view";
/// Every scope the connector reads with; read-only only.
pub const SCOPES: [&str; 2] = [USERS_SCOPE, AUDIT_EVENTS_SCOPE];

pub const RULE_ID: &str = "onepassword-enrolment-and-leavers";
pub const RULE_VERSION: &str = "onepassword-enrolment-and-leavers@1";
pub const SOURCE: &str = "1Password API";
pub const COLLECTOR_VERSION: &str = "onepassword-collector@1";
pub const LOOKBACK_DAYS: u32 = 120;

/// CamelCase parameter name reported in `missing_parameters` and observations.
pub const LEAVER_GRACE_DAYS_PARAMETER: &str = "leaverGraceDays";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Onepassword,
    permissions: &SCOPES,
    check_prefix: "onepassword-enrolment-and-leavers",
    record_addressed: true,
    title: "1Password workforce enrolment and leaver suspension",
    statement: "Every active person on the workspace's HR people roster must hold an ACTIVE 1Password vault account, and every leaver past the operator's grace period must be SUSPENDED or absent, supported by complete 1Password user and 120-day MFA and sign-in audit event metadata.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Every active person and leaver on the workspace's recorded HR people roster matched against the users and 120-day MFA and sign-in audit events of one 1Password Business or Enterprise account.",
    how_to_fix: "Enrol every active person in 1Password and ensure their account is ACTIVE, and suspend or remove every leaver's 1Password account within the grace period. When evidence is insufficient, grant the 1Password OAuth app users.view and audit-events.view (note that the Users API is not supported on accounts with SCIM automated provisioning), connect an HR connector with a complete people roster, configure Leaver grace days in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Matches active HR people and leavers against 1Password accounts and audit metadata. Reads active and suspended users from GET /v1/accounts/{account}/users and 120-day MFA and sign-in event metadata from GET /v3/accounts/{account}/audit-events without reading or storing vault item contents or secrets, then matches normalized work emails against the workspace's latest HR people roster.",
        passes_when: "Both the 1Password user listing (non-empty) and 120-day audit events were read in full alongside a complete HR people roster, every active person holds an ACTIVE 1Password account, every leaver past the grace period is SUSPENDED or absent, no person is undecided, and at least one active person or leaver was judged as enrolled or satisfied.",
        fails_when: "Both 1Password endpoints and the HR roster were read in full and either an active person has no 1Password account or a SUSPENDED one, or a leaver still holds an ACTIVE 1Password account after their HR end date plus Leaver grace days.",
        insufficient_when: "The 1Password OAuth app lacks users.view or audit-events.view, the account uses SCIM automated provisioning where the Users API is unsupported, authentication or pagination fails, 1Password returns zero users, no HR connector has recorded a complete people roster, there are zero active people and zero leavers, an active person or leaver cannot be matched unambiguously or has an unknown state, or an overdue active leaver awaits Leaver grace days.",
    }],
};

/// Whole number of days after a leaver's HR end date before an active 1Password account fails this
/// check. Starts unset.
pub const LEAVER_GRACE_DAYS: Parameter = leavers::grace_days_parameter(
    "Whole number of days after a leaver's HR end date before an active 1Password account fails this check.",
);

/// All operator parameters of the 1Password rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_enrolment_and_leavers,
};

/// Why a 1Password Users API v1 or Events API v3 listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    /// 1Password refused the client credentials or bearer token (`401`, or empty-body `403` on Events API v3).
    Authentication,
    /// The OAuth app lacks the required scope (`users.view` or `audit-events.view`).
    ScopeDenied,
    /// The 1Password account uses automated provisioning (SCIM), where the Users API is unsupported.
    ScimUnsupported,
    /// The configured Account ID did not match the OAuth app's 1Password account (`account_uuid_mismatch`).
    AccountMismatch,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A later page failed, returned malformed data, or repeated a cursor.
    PaginationGap,
    /// Network error, timeout, 404 or 5xx from 1Password.
    Unavailable,
    /// Unreadable JSON body or unexpected API response on page 1.
    InvalidResponse,
}

/// Maps a 1Password API error to a contract [`CoverageReason`].
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication
        | SourceError::ScimUnsupported
        | SourceError::AccountMismatch
        | SourceError::Unavailable
        | SourceError::InvalidResponse => CoverageReason::SourceUnavailable,
    }
}

/// Derives connection health from the 1Password API outcome of a run.
///
/// An empty 1Password user listing reports `Degraded` (`SourceUnavailable`), while missing or
/// incomplete HR rosters with non-empty 1Password users leave 1Password health `Verified` because
/// 1Password itself answered in full.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    let errors = [inputs.users_error, inputs.audit_events_error];
    if matches!(
        failure,
        Some(Failure::SecretUnreadable | Failure::TokenRefused)
    ) || errors.contains(&Some(SourceError::Authentication))
    {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&Some(SourceError::ScopeDenied)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if failure == Some(Failure::RateLimited) || errors.contains(&Some(SourceError::RateLimited)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        };
    }
    if errors.contains(&Some(SourceError::PaginationGap)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::PaginationGap),
        };
    }
    if failure == Some(Failure::TokenUnavailable)
        || errors.iter().any(|error| {
            matches!(
                error,
                Some(
                    SourceError::ScimUnsupported
                        | SourceError::AccountMismatch
                        | SourceError::Unavailable
                        | SourceError::InvalidResponse
                )
            )
        })
        || inputs.users.is_empty()
    {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Operator settings resolved for [`PARAMETERS`]. Starts unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordParameters)]
pub struct Parameters {
    /// Whole days after a leaver's HR end date before an active 1Password account fails; null while unset.
    #[schema(required = true)]
    pub leaver_grace_days: Option<u32>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            leaver_grace_days: leavers::grace_days(settings),
        }
    }
}

/// Flat wire representation of a 1Password user's account state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordVaultState)]
pub enum VaultState {
    Active,
    Suspended,
    Unknown,
}

impl VaultState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Suspended => "SUSPENDED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Per-user 120-day sign-in and MFA audit event metadata (zero vault item contents or secrets).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordUserEventMetadata)]
pub struct UserEventMetadata {
    pub sign_in_count: u64,
    pub mfa_sign_in_count: u64,
    pub failed_mfa_sign_in_count: u64,
    #[schema(required = true)]
    pub last_sign_in_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_mfa_sign_in_at: Option<DateTime<Utc>>,
    pub mfa_event_count: u64,
    #[schema(required = true)]
    pub last_mfa_event_action: Option<String>,
    #[schema(required = true)]
    pub last_mfa_event_at: Option<DateTime<Utc>>,
}

impl UserEventMetadata {
    /// Merges two disjoint event buckets (by user ID and by email) using checked arithmetic and
    /// latest timestamps.
    pub fn merge(&self, other: &Self) -> Self {
        let (last_mfa_event_action, last_mfa_event_at) =
            match (self.last_mfa_event_at, other.last_mfa_event_at) {
                (Some(a), Some(b)) if b > a => (other.last_mfa_event_action.clone(), Some(b)),
                (Some(a), Some(_)) => (self.last_mfa_event_action.clone(), Some(a)),
                (Some(a), None) => (self.last_mfa_event_action.clone(), Some(a)),
                (None, Some(b)) => (other.last_mfa_event_action.clone(), Some(b)),
                (None, None) => (
                    self.last_mfa_event_action
                        .clone()
                        .or_else(|| other.last_mfa_event_action.clone()),
                    None,
                ),
            };
        Self {
            sign_in_count: self.sign_in_count.saturating_add(other.sign_in_count),
            mfa_sign_in_count: self
                .mfa_sign_in_count
                .saturating_add(other.mfa_sign_in_count),
            failed_mfa_sign_in_count: self
                .failed_mfa_sign_in_count
                .saturating_add(other.failed_mfa_sign_in_count),
            last_sign_in_at: match (self.last_sign_in_at, other.last_sign_in_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            last_mfa_sign_in_at: match (self.last_mfa_sign_in_at, other.last_mfa_sign_in_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            mfa_event_count: self.mfa_event_count.saturating_add(other.mfa_event_count),
            last_mfa_event_action,
            last_mfa_event_at,
        }
    }
}

/// Aggregated 120-day sign-in and MFA audit event metadata stored in the run receipt.
/// Disjointly indexed: events with a non-empty user ID go into `by_user_id`; events without a user
/// ID go into `by_email`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEventsSummary {
    pub events_scanned: u64,
    pub mfa_events_total: u64,
    pub sign_in_events_total: u64,
    pub account_mfa_disabled_events: u64,
    pub by_user_id: BTreeMap<String, UserEventMetadata>,
    pub by_email: BTreeMap<String, UserEventMetadata>,
}

impl AuditEventsSummary {
    pub fn for_user(&self, user: &User) -> UserEventMetadata {
        let by_id = self.by_user_id.get(user.id.trim());
        let norm_email = leavers::normalize_email(&user.email);
        let by_email = (!norm_email.is_empty())
            .then(|| self.by_email.get(&norm_email))
            .flatten();
        match (by_id, by_email) {
            (Some(a), Some(b)) => a.merge(b),
            (Some(a), None) => a.clone(),
            (None, Some(b)) => b.clone(),
            (None, None) => UserEventMetadata::default(),
        }
    }
}

/// Serializable snapshot of [`hr_roster::Recorded`] stored inside the run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RosterSnapshot {
    pub provider: Provider,
    pub roster: hr_roster::Roster,
}

impl RosterSnapshot {
    pub fn from_recorded(recorded: hr_roster::Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster,
        }
    }

    pub fn as_recorded(&self) -> hr_roster::Recorded {
        hr_roster::Recorded {
            provider: self.provider,
            roster: self.roster.clone(),
        }
    }
}

/// One 1Password user returned by `GET /v1/accounts/{account}/users`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct User {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub state: VaultState,
    pub raw_state: Option<String>,
    pub create_time: Option<DateTime<Utc>>,
}

/// Everything one run read from 1Password and the workspace's recorded HR people roster.
/// Stored in full in `onepassword_runs.receipt` for offline replay. Holds zero secrets or vault
/// item contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub window_from: DateTime<Utc>,
    pub roster: Option<RosterSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    /// Explicit scopes reported by `POST /v1/oauth/token`, if any (scope names only; never tokens).
    pub token_scopes: Option<Vec<String>>,
    pub users: Vec<User>,
    pub users_error: Option<SourceError>,
    pub audit_events: AuditEventsSummary,
    pub audit_events_error: Option<SourceError>,
    pub missing_scopes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordOutcome)]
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

/// What the rule established for one person on the HR people roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordPersonStanding)]
pub enum PersonStanding {
    ActiveEnrolled,
    ActiveNoVaultAccount,
    ActiveVaultSuspended,
    LeaverNoAccount,
    LeaverSuspended,
    LeaverActiveAfterGrace,
    LeaverWithinGrace,
    LeaverGraceNotSet,
    LeaverNoEndDate,
    NoWorkEmail,
    Ambiguous,
    VaultStateUnknown,
    NotStarted,
    RosterStatusUnknown,
}

impl PersonStanding {
    fn is_failure(self) -> bool {
        matches!(
            self,
            Self::ActiveNoVaultAccount | Self::ActiveVaultSuspended | Self::LeaverActiveAfterGrace
        )
    }

    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::NoWorkEmail
                | Self::Ambiguous
                | Self::VaultStateUnknown
                | Self::LeaverNoEndDate
                | Self::LeaverGraceNotSet
                | Self::RosterStatusUnknown
        )
    }

    fn observation_priority(self) -> u8 {
        if self.is_failure() {
            0
        } else if self.is_undecided() {
            1
        } else {
            // Unmatched accounts take priority 2; enrolled/satisfied/within-grace/not-started take 3.
            3
        }
    }
}

/// Per-person enrolment and leaver suspension result stored in the assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordPersonResult)]
pub struct PersonResult {
    pub person_id: String,
    #[schema(required = true)]
    pub work_email: Option<String>,
    pub hr_status: HrStatus,
    #[schema(required = true)]
    pub end_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub matched_user_id: Option<String>,
    #[schema(required = true)]
    pub vault_email: Option<String>,
    #[schema(required = true)]
    pub vault_display_name: Option<String>,
    #[schema(required = true)]
    pub vault_state: Option<VaultState>,
    #[schema(required = true)]
    pub vault_raw_state: Option<String>,
    pub standing: PersonStanding,
    pub reason: String,
    pub events: UserEventMetadata,
}

/// A 1Password user whose normalized email matches zero entries on the HR people roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordUnmatchedAccount)]
pub struct UnmatchedAccount {
    pub user_id: String,
    pub email: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    pub state: VaultState,
    #[schema(required = true)]
    pub raw_state: Option<String>,
    #[schema(required = true)]
    pub create_time: Option<DateTime<Utc>>,
    pub events: UserEventMetadata,
}

/// Full assessment stored in the receipt and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// CamelCase names of unset parameters that block deciding (empty whenever outcome is Failed).
    pub missing_parameters: Vec<String>,
    #[schema(required = true)]
    pub roster_source: Option<String>,
    pub roster_complete: bool,
    pub scim_unsupported: bool,
    pub lookback_days: u32,
    pub events_scanned: u64,
    pub mfa_events_total: u64,
    pub sign_in_events_total: u64,
    pub account_mfa_disabled_events: u64,
    pub active_people: u32,
    pub active_enrolled: u32,
    pub active_missing_or_suspended: u32,
    pub leavers_total: u32,
    pub leavers_satisfied: u32,
    pub leavers_active_past_grace: u32,
    pub leavers_within_grace: u32,
    pub undecided: u32,
    pub unmatched_accounts_count: u32,
    pub people: Vec<PersonResult>,
    pub unmatched_accounts: Vec<UnmatchedAccount>,
}

/// Compact judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub active_enrolled: u32,
    pub active_missing_or_suspended: u32,
    pub leaver_satisfied: u32,
    pub leaver_within_grace_or_active: BTreeMap<NaiveDate, u32>,
    pub undecided: u32,
}

impl JudgedInputs {
    /// Enforces structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.active_enrolled == 0
                && self.active_missing_or_suspended == 0
                && self.leaver_satisfied == 0
                && self.undecided == 0
                && self.leaver_within_grace_or_active.is_empty();
        }
        if !self
            .leaver_within_grace_or_active
            .values()
            .all(|&count| count > 0)
        {
            return false;
        }
        let total = self
            .active_enrolled
            .checked_add(self.active_missing_or_suspended)
            .and_then(|n| n.checked_add(self.leaver_satisfied))
            .and_then(|n| n.checked_add(self.undecided))
            .and_then(|n| {
                self.leaver_within_grace_or_active
                    .values()
                    .try_fold(n, |acc, &count| acc.checked_add(count))
            });
        total.is_some_and(|sum| sum > 0)
    }

    /// Recomputes the contract outcome using exact verdict precedence:
    /// 1. `!judged` -> `InsufficientEvidence`
    /// 2. Any failure (`active_missing_or_suspended > 0` or any overdue active leaver) -> `Failed`
    /// 3. Any undecided (`undecided > 0` or any active leaver waiting on unset grace days) -> `InsufficientEvidence`
    /// 4. `active_enrolled + leaver_satisfied > 0` -> `Passed`
    /// 5. Otherwise -> `InsufficientEvidence`
    pub fn outcome(&self, parameters: &Parameters, today: NaiveDate) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let mut leaver_failed = false;
        let mut leaver_grace_not_set = false;
        for &end_date in self.leaver_within_grace_or_active.keys() {
            match parameters.leaver_grace_days {
                Some(days) => {
                    if end_date
                        .checked_add_days(Days::new(u64::from(days)))
                        .is_some_and(|last| last < today)
                    {
                        leaver_failed = true;
                    }
                }
                None => {
                    if end_date < today {
                        leaver_grace_not_set = true;
                    }
                }
            }
        }
        if self.active_missing_or_suspended > 0 || leaver_failed {
            return Some(ContractOutcome::Failed);
        }
        if self.undecided > 0 || leaver_grace_not_set {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let passed_count = self.active_enrolled.checked_add(self.leaver_satisfied)?;
        if passed_count > 0 {
            Some(ContractOutcome::Passed)
        } else {
            Some(ContractOutcome::InsufficientEvidence)
        }
    }
}

/// Deduplicates records by ID, last occurrence winning, returned deterministically sorted by ID.
pub(crate) fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item).trim().to_owned(), item);
    }
    latest.into_values().collect()
}

fn empty_assessment(
    inputs: &Inputs,
    coverage: Coverage,
    roster_source: Option<String>,
    roster_complete: bool,
) -> Assessment {
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        roster_source,
        roster_complete,
        scim_unsupported: inputs.users_error == Some(SourceError::ScimUnsupported),
        lookback_days: LOOKBACK_DAYS,
        events_scanned: inputs.audit_events.events_scanned,
        mfa_events_total: inputs.audit_events.mfa_events_total,
        sign_in_events_total: inputs.audit_events.sign_in_events_total,
        account_mfa_disabled_events: inputs.audit_events.account_mfa_disabled_events,
        active_people: 0,
        active_enrolled: 0,
        active_missing_or_suspended: 0,
        leavers_total: 0,
        leavers_satisfied: 0,
        leavers_active_past_grace: 0,
        leavers_within_grace: 0,
        undecided: 0,
        unmatched_accounts_count: 0,
        people: Vec::new(),
        unmatched_accounts: Vec::new(),
    }
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let roster_source = inputs
        .roster
        .as_ref()
        .map(|snapshot| snapshot.roster.source_label(snapshot.provider));
    let roster_complete = inputs
        .roster
        .as_ref()
        .is_some_and(|snapshot| snapshot.roster.complete);

    // 1. Provider gaps -> InsufficientEvidence.
    if inputs.users_error.is_some() || inputs.audit_events_error.is_some() {
        let mut coverage = Coverage::complete();
        let observed_users = !inputs.users.is_empty();
        let observed_events = inputs.audit_events.events_scanned > 0;
        if let Some(error) = inputs.users_error {
            coverage = coverage.and(observed_users || observed_events, coverage_reason(error));
        }
        if let Some(error) = inputs.audit_events_error {
            coverage = coverage.and(
                observed_events || (inputs.users_error.is_none() && observed_users),
                coverage_reason(error),
            );
        }
        return (
            empty_assessment(inputs, coverage, roster_source, roster_complete),
            JudgedInputs::default(),
        );
    }

    // 2. Empty 1Password user listing (e.g. 200 `{}`) -> InsufficientEvidence.
    let users = latest_by_id(&inputs.users, |user| &user.id);
    if users.is_empty() {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            empty_assessment(inputs, coverage, roster_source, roster_complete),
            JudgedInputs::default(),
        );
    }

    // 3. Conflicting, missing, or incomplete HR roster -> InsufficientEvidence.
    if !inputs.hr_roster_conflicts.is_empty() {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            empty_assessment(inputs, coverage, None, false),
            JudgedInputs::default(),
        );
    }
    let Some(snapshot) = inputs
        .roster
        .as_ref()
        .filter(|snapshot| snapshot.roster.complete)
    else {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            empty_assessment(inputs, coverage, roster_source, roster_complete),
            JudgedInputs::default(),
        );
    };

    let people = latest_by_id(&snapshot.roster.people, |person| &person.id);
    let today = inputs.observed_at.date_naive();

    // Index 1Password users by normalized email.
    let mut users_by_email: BTreeMap<String, Vec<&User>> = BTreeMap::new();
    for user in &users {
        let email = leavers::normalize_email(&user.email);
        if !email.is_empty() {
            users_by_email.entry(email).or_default().push(*user);
        }
    }

    // Count HR people per normalized email and record every HR email (including NotStarted,
    // collided, and conflicting emails) so no claimed or conflicted 1Password account is mislabeled
    // as unmatched.
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &people {
        if let Some(email) = person.key(MatchKey::WorkEmail) {
            *hr_email_counts.entry(email).or_default() += 1;
        }
    }
    let conflict_emails: BTreeSet<String> = snapshot
        .roster
        .conflicts
        .iter()
        .map(|conflict| leavers::normalize_email(&conflict.work_email))
        .filter(|email| !email.is_empty())
        .collect();
    let roster_conflicts: u32 = snapshot
        .roster
        .conflicts
        .len()
        .try_into()
        .unwrap_or(u32::MAX);

    let mut unmatched_accounts: Vec<UnmatchedAccount> = users
        .iter()
        .filter(|user| {
            let norm = leavers::normalize_email(&user.email);
            norm.is_empty()
                || (!hr_email_counts.contains_key(&norm) && !conflict_emails.contains(&norm))
        })
        .map(|user| UnmatchedAccount {
            user_id: user.id.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            state: user.state,
            raw_state: user.raw_state.clone(),
            create_time: user.create_time,
            events: inputs.audit_events.for_user(user),
        })
        .collect();
    unmatched_accounts.sort_by(|a, b| {
        (leavers::normalize_email(&a.email), &a.user_id)
            .cmp(&(leavers::normalize_email(&b.email), &b.user_id))
    });

    let mut person_results: Vec<PersonResult> = Vec::with_capacity(people.len());
    let mut judged = JudgedInputs {
        judged: true,
        undecided: roster_conflicts,
        ..JudgedInputs::default()
    };
    let mut active_people = 0u32;
    let mut active_enrolled = 0u32;
    let mut active_missing_or_suspended = 0u32;
    let mut leavers_total = 0u32;
    let mut leavers_satisfied = 0u32;
    let mut leavers_active_past_grace = 0u32;
    let mut leavers_within_grace = 0u32;
    let mut undecided_count = roster_conflicts;
    let mut grace_not_set_count = 0u32;

    for person in &people {
        let norm_email = person.key(MatchKey::WorkEmail);
        let matched_slice = norm_email
            .as_deref()
            .and_then(|email| users_by_email.get(email))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let hr_holders = norm_email
            .as_deref()
            .and_then(|email| hr_email_counts.get(email).copied())
            .unwrap_or(0);

        match person.status {
            HrStatus::NotStarted => {
                let unique =
                    (matched_slice.len() == 1 && hr_holders == 1).then(|| matched_slice[0]);
                person_results.push(PersonResult {
                    person_id: person.id.clone(),
                    work_email: person.work_email.clone(),
                    hr_status: person.status,
                    end_date: person.end_date,
                    matched_user_id: unique.map(|u| u.id.clone()),
                    vault_email: unique.map(|u| u.email.clone()),
                    vault_display_name: unique.and_then(|u| u.display_name.clone()),
                    vault_state: unique.map(|u| u.state),
                    vault_raw_state: unique.and_then(|u| u.raw_state.clone()),
                    standing: PersonStanding::NotStarted,
                    reason: "Person has not started yet; out of scope for vault enrolment."
                        .to_owned(),
                    events: unique
                        .map(|u| inputs.audit_events.for_user(u))
                        .unwrap_or_default(),
                });
            }
            HrStatus::Other => {
                undecided_count = undecided_count.saturating_add(1);
                judged.undecided = judged.undecided.saturating_add(1);
                person_results.push(PersonResult {
                    person_id: person.id.clone(),
                    work_email: person.work_email.clone(),
                    hr_status: person.status,
                    end_date: person.end_date,
                    matched_user_id: None,
                    vault_email: None,
                    vault_display_name: None,
                    vault_state: None,
                    vault_raw_state: None,
                    standing: PersonStanding::RosterStatusUnknown,
                    reason: format!(
                        "HR roster status '{}' is not mapped to active, leaver, or not started.",
                        person.source_status
                    ),
                    events: UserEventMetadata::default(),
                });
            }
            HrStatus::Active => {
                active_people = active_people.saturating_add(1);
                let Some(_) = norm_email else {
                    undecided_count = undecided_count.saturating_add(1);
                    judged.undecided = judged.undecided.saturating_add(1);
                    person_results.push(PersonResult {
                        person_id: person.id.clone(),
                        work_email: person.work_email.clone(),
                        hr_status: person.status,
                        end_date: person.end_date,
                        matched_user_id: None,
                        vault_email: None,
                        vault_display_name: None,
                        vault_state: None,
                        vault_raw_state: None,
                        standing: PersonStanding::NoWorkEmail,
                        reason: "Active person has no work email on the HR roster to match against 1Password."
                            .to_owned(),
                        events: UserEventMetadata::default(),
                    });
                    continue;
                };
                if matched_slice.len() > 1 || (matched_slice.len() == 1 && hr_holders > 1) {
                    undecided_count = undecided_count.saturating_add(1);
                    judged.undecided = judged.undecided.saturating_add(1);
                    let detail = if matched_slice.len() > 1 {
                        "Multiple 1Password users share this work email, so enrolment is ambiguous."
                    } else {
                        "Multiple HR roster entries share this work email for one 1Password account."
                    };
                    person_results.push(PersonResult {
                        person_id: person.id.clone(),
                        work_email: person.work_email.clone(),
                        hr_status: person.status,
                        end_date: person.end_date,
                        matched_user_id: None,
                        vault_email: None,
                        vault_display_name: None,
                        vault_state: None,
                        vault_raw_state: None,
                        standing: PersonStanding::Ambiguous,
                        reason: detail.to_owned(),
                        events: UserEventMetadata::default(),
                    });
                    continue;
                }
                match matched_slice.first().copied() {
                    None => {
                        active_missing_or_suspended = active_missing_or_suspended.saturating_add(1);
                        judged.active_missing_or_suspended =
                            judged.active_missing_or_suspended.saturating_add(1);
                        person_results.push(PersonResult {
                            person_id: person.id.clone(),
                            work_email: person.work_email.clone(),
                            hr_status: person.status,
                            end_date: person.end_date,
                            matched_user_id: None,
                            vault_email: None,
                            vault_display_name: None,
                            vault_state: None,
                            vault_raw_state: None,
                            standing: PersonStanding::ActiveNoVaultAccount,
                            reason: "Active person has no 1Password vault account matching their work email."
                                .to_owned(),
                            events: UserEventMetadata::default(),
                        });
                    }
                    Some(user) => {
                        let events = inputs.audit_events.for_user(user);
                        let (standing, reason) = match user.state {
                            VaultState::Active => {
                                active_enrolled = active_enrolled.saturating_add(1);
                                judged.active_enrolled = judged.active_enrolled.saturating_add(1);
                                (
                                    PersonStanding::ActiveEnrolled,
                                    "Active person holds an ACTIVE 1Password vault account."
                                        .to_owned(),
                                )
                            }
                            VaultState::Suspended => {
                                active_missing_or_suspended =
                                    active_missing_or_suspended.saturating_add(1);
                                judged.active_missing_or_suspended =
                                    judged.active_missing_or_suspended.saturating_add(1);
                                (
                                    PersonStanding::ActiveVaultSuspended,
                                    "Active person's 1Password vault account is SUSPENDED."
                                        .to_owned(),
                                )
                            }
                            VaultState::Unknown => {
                                undecided_count = undecided_count.saturating_add(1);
                                judged.undecided = judged.undecided.saturating_add(1);
                                let raw = user.raw_state.as_deref().unwrap_or("unspecified");
                                (
                                    PersonStanding::VaultStateUnknown,
                                    format!(
                                        "Matched 1Password account state ({raw}) is unknown, so enrolment cannot be decided."
                                    ),
                                )
                            }
                        };
                        person_results.push(PersonResult {
                            person_id: person.id.clone(),
                            work_email: person.work_email.clone(),
                            hr_status: person.status,
                            end_date: person.end_date,
                            matched_user_id: Some(user.id.clone()),
                            vault_email: Some(user.email.clone()),
                            vault_display_name: user.display_name.clone(),
                            vault_state: Some(user.state),
                            vault_raw_state: user.raw_state.clone(),
                            standing,
                            reason,
                            events,
                        });
                    }
                }
            }
            HrStatus::Leaver => {
                leavers_total = leavers_total.saturating_add(1);
                let Some(_) = norm_email else {
                    undecided_count = undecided_count.saturating_add(1);
                    judged.undecided = judged.undecided.saturating_add(1);
                    person_results.push(PersonResult {
                        person_id: person.id.clone(),
                        work_email: person.work_email.clone(),
                        hr_status: person.status,
                        end_date: person.end_date,
                        matched_user_id: None,
                        vault_email: None,
                        vault_display_name: None,
                        vault_state: None,
                        vault_raw_state: None,
                        standing: PersonStanding::NoWorkEmail,
                        reason:
                            "Leaver has no work email on the HR roster to match against 1Password."
                                .to_owned(),
                        events: UserEventMetadata::default(),
                    });
                    continue;
                };
                if matched_slice.len() > 1 || (matched_slice.len() == 1 && hr_holders > 1) {
                    undecided_count = undecided_count.saturating_add(1);
                    judged.undecided = judged.undecided.saturating_add(1);
                    let detail = if matched_slice.len() > 1 {
                        "Multiple 1Password users share this leaver's work email, so suspension cannot be verified."
                    } else {
                        "Multiple HR roster entries share this work email for one 1Password account."
                    };
                    person_results.push(PersonResult {
                        person_id: person.id.clone(),
                        work_email: person.work_email.clone(),
                        hr_status: person.status,
                        end_date: person.end_date,
                        matched_user_id: None,
                        vault_email: None,
                        vault_display_name: None,
                        vault_state: None,
                        vault_raw_state: None,
                        standing: PersonStanding::Ambiguous,
                        reason: detail.to_owned(),
                        events: UserEventMetadata::default(),
                    });
                    continue;
                }
                match matched_slice.first().copied() {
                    None => {
                        leavers_satisfied = leavers_satisfied.saturating_add(1);
                        judged.leaver_satisfied = judged.leaver_satisfied.saturating_add(1);
                        person_results.push(PersonResult {
                            person_id: person.id.clone(),
                            work_email: person.work_email.clone(),
                            hr_status: person.status,
                            end_date: person.end_date,
                            matched_user_id: None,
                            vault_email: None,
                            vault_display_name: None,
                            vault_state: None,
                            vault_raw_state: None,
                            standing: PersonStanding::LeaverNoAccount,
                            reason: "Leaver has no 1Password vault account.".to_owned(),
                            events: UserEventMetadata::default(),
                        });
                    }
                    Some(user) => {
                        let events = inputs.audit_events.for_user(user);
                        let (standing, reason) = match user.state {
                            VaultState::Suspended => {
                                leavers_satisfied = leavers_satisfied.saturating_add(1);
                                judged.leaver_satisfied = judged.leaver_satisfied.saturating_add(1);
                                (
                                    PersonStanding::LeaverSuspended,
                                    "Leaver's 1Password vault account is SUSPENDED.".to_owned(),
                                )
                            }
                            VaultState::Unknown => {
                                undecided_count = undecided_count.saturating_add(1);
                                judged.undecided = judged.undecided.saturating_add(1);
                                let raw = user.raw_state.as_deref().unwrap_or("unspecified");
                                (
                                    PersonStanding::VaultStateUnknown,
                                    format!(
                                        "Leaver's 1Password account state ({raw}) is unknown, so suspension cannot be decided."
                                    ),
                                )
                            }
                            VaultState::Active => match person.end_date {
                                None => {
                                    undecided_count = undecided_count.saturating_add(1);
                                    judged.undecided = judged.undecided.saturating_add(1);
                                    (
                                        PersonStanding::LeaverNoEndDate,
                                        "Leaver still holds an ACTIVE 1Password account and the HR roster records no end date."
                                            .to_owned(),
                                    )
                                }
                                Some(end_date) => {
                                    let entry = judged
                                        .leaver_within_grace_or_active
                                        .entry(end_date)
                                        .or_default();
                                    *entry = entry.saturating_add(1);
                                    match parameters.leaver_grace_days {
                                        Some(grace) => {
                                            if end_date
                                                .checked_add_days(Days::new(u64::from(grace)))
                                                .is_some_and(|last| last < today)
                                            {
                                                leavers_active_past_grace =
                                                    leavers_active_past_grace.saturating_add(1);
                                                (
                                                    PersonStanding::LeaverActiveAfterGrace,
                                                    format!(
                                                        "Leaver left on {} and still holds an ACTIVE 1Password account past the {grace}-day grace period.",
                                                        leavers::day(end_date)
                                                    ),
                                                )
                                            } else {
                                                leavers_within_grace =
                                                    leavers_within_grace.saturating_add(1);
                                                (
                                                    PersonStanding::LeaverWithinGrace,
                                                    format!(
                                                        "Leaver left on {} and is within the {grace}-day grace period.",
                                                        leavers::day(end_date)
                                                    ),
                                                )
                                            }
                                        }
                                        None => {
                                            if end_date >= today {
                                                leavers_within_grace =
                                                    leavers_within_grace.saturating_add(1);
                                                (
                                                    PersonStanding::LeaverWithinGrace,
                                                    format!(
                                                        "Leaver's HR end date ({}) has not passed yet.",
                                                        leavers::day(end_date)
                                                    ),
                                                )
                                            } else {
                                                undecided_count = undecided_count.saturating_add(1);
                                                grace_not_set_count =
                                                    grace_not_set_count.saturating_add(1);
                                                (
                                                    PersonStanding::LeaverGraceNotSet,
                                                    format!(
                                                        "Leaver left on {} and still holds an ACTIVE 1Password account, waiting for Leaver grace days to be set.",
                                                        leavers::day(end_date)
                                                    ),
                                                )
                                            }
                                        }
                                    }
                                }
                            },
                        };
                        person_results.push(PersonResult {
                            person_id: person.id.clone(),
                            work_email: person.work_email.clone(),
                            hr_status: person.status,
                            end_date: person.end_date,
                            matched_user_id: Some(user.id.clone()),
                            vault_email: Some(user.email.clone()),
                            vault_display_name: user.display_name.clone(),
                            vault_state: Some(user.state),
                            vault_raw_state: user.raw_state.clone(),
                            standing,
                            reason,
                            events,
                        });
                    }
                }
            }
        }
    }

    person_results.sort_by(|a, b| {
        (
            a.standing.observation_priority(),
            a.work_email
                .as_deref()
                .map(leavers::normalize_email)
                .unwrap_or_default(),
            &a.person_id,
        )
            .cmp(&(
                b.standing.observation_priority(),
                b.work_email
                    .as_deref()
                    .map(leavers::normalize_email)
                    .unwrap_or_default(),
                &b.person_id,
            ))
    });

    // Complete roster with 0 Active, 0 Leaver, and 0 conflicting HR records -> InsufficientEvidence
    // (`judged: false`).
    if active_people == 0 && leavers_total == 0 && roster_conflicts == 0 {
        judged = JudgedInputs::default();
    }

    let outcome = Outcome::from_contract(
        judged
            .outcome(parameters, today)
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    );

    let mut coverage = Coverage::complete();
    let mut missing_parameters = Vec::new();
    if outcome == Outcome::InsufficientEvidence && grace_not_set_count > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        missing_parameters.push(LEAVER_GRACE_DAYS_PARAMETER.to_owned());
    }
    if outcome == Outcome::Failed {
        coverage = coverage.without_setting_not_set();
        missing_parameters.clear();
    }

    let unmatched_accounts_count = unmatched_accounts.len().try_into().unwrap_or(u32::MAX);

    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            roster_source,
            roster_complete,
            scim_unsupported: false,
            lookback_days: LOOKBACK_DAYS,
            events_scanned: inputs.audit_events.events_scanned,
            mfa_events_total: inputs.audit_events.mfa_events_total,
            sign_in_events_total: inputs.audit_events.sign_in_events_total,
            account_mfa_disabled_events: inputs.audit_events.account_mfa_disabled_events,
            active_people,
            active_enrolled,
            active_missing_or_suspended,
            leavers_total,
            leavers_satisfied,
            leavers_active_past_grace,
            leavers_within_grace,
            undecided: undecided_count,
            unmatched_accounts_count,
            people: person_results,
            unmatched_accounts,
        },
        judged,
    )
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    evaluate(inputs, &parameters).0
}

pub(crate) fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_enrolment_and_leavers(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters, judged.finished_at.date_naive())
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
        || "none in last 120 days".to_owned(),
        |value| value.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
}

fn users_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "1Password refused the OAuth client credentials or bearer token, so users could not be listed."
        }
        SourceError::ScopeDenied => {
            "1Password refused GET /v1/accounts/{account}/users: grant the OAuth app the users.view scope."
        }
        SourceError::ScimUnsupported => {
            "1Password reported that automated provisioning (SCIM) is active on this account; the 1Password Users API is not supported on SCIM-provisioned accounts, so workforce enrolment cannot be judged."
        }
        SourceError::AccountMismatch => {
            "The configured 1Password Account ID does not match the OAuth app's account (account_uuid_mismatch)."
        }
        SourceError::RateLimited => {
            "1Password returned HTTP 429 on Users API v1 beyond the retry budget, so users could not be listed in full."
        }
        SourceError::PaginationGap => {
            "The 1Password user listing stopped before its final page or repeated a cursor, so coverage is incomplete."
        }
        SourceError::Unavailable => {
            "1Password Users API v1 could not be reached, so users could not be listed."
        }
        SourceError::InvalidResponse => {
            "1Password Users API v1 returned an unreadable or malformed user listing."
        }
    }
}

fn events_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "1Password refused the bearer token on Events API v3 (HTTP 401 or expired-token 403), so 120-day audit events could not be read."
        }
        SourceError::ScopeDenied => {
            "1Password refused GET /v3/accounts/{account}/audit-events: grant the OAuth app the audit-events.view scope."
        }
        SourceError::ScimUnsupported => {
            "1Password reported automated provisioning (SCIM) prevented reading audit events."
        }
        SourceError::AccountMismatch => {
            "The configured 1Password Account ID does not match the OAuth app's account on Events API v3 (account_uuid_mismatch)."
        }
        SourceError::RateLimited => {
            "1Password returned HTTP 429 on Events API v3 beyond the retry budget, so 120-day audit events could not be read in full."
        }
        SourceError::PaginationGap => {
            "The 1Password Events API v3 listing stopped before its final page or repeated a cursor, so 120-day audit event coverage is incomplete."
        }
        SourceError::Unavailable => {
            "1Password Events API v3 could not be reached, so 120-day audit events could not be read."
        }
        SourceError::InvalidResponse => {
            "1Password Events API v3 returned an unreadable or malformed audit event response."
        }
    }
}

fn person_observation(
    person: &PersonResult,
    hr_source: Option<&str>,
    observed_at: DateTime<Utc>,
) -> Observation {
    let who = person
        .work_email
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(&person.person_id);
    let vault = match (&person.matched_user_id, person.vault_state) {
        (Some(uid), Some(state)) => format!("1Password user {uid} ({})", state.label()),
        _ => "no matched 1Password account".to_owned(),
    };
    let events_text = if person.matched_user_id.is_some() {
        format!(
            " 120-day events: {} sign-ins ({} MFA successes, {} failed MFA; last sign-in: {}; last MFA sign-in: {}), {} MFA events (last: {} at {}).",
            person.events.sign_in_count,
            person.events.mfa_sign_in_count,
            person.events.failed_mfa_sign_in_count,
            when(person.events.last_sign_in_at),
            when(person.events.last_mfa_sign_in_at),
            person.events.mfa_event_count,
            person
                .events
                .last_mfa_event_action
                .as_deref()
                .unwrap_or("none"),
            when(person.events.last_mfa_event_at),
        )
    } else {
        String::new()
    };
    Observation {
        key: format!("person-{}", person.person_id.trim()),
        label: format!("Person {who}"),
        detail: format!(
            "HR status {:?}; matched {vault}. {}{events_text}",
            person.hr_status, person.reason,
        ),
        source: match hr_source {
            Some(hr) => format!("{SOURCE}; {hr} person {}", person.person_id),
            None => format!("{SOURCE}, HR person {}", person.person_id),
        },
        observed_at,
    }
}

fn unmatched_account_observation(
    account: &UnmatchedAccount,
    observed_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: format!("unmatched-account-{}", account.user_id.trim()),
        label: format!("Unmatched 1Password account {}", account.email),
        detail: format!(
            "1Password user {} ({}) has state {} and matched no entry on the HR people roster. 120-day events: {} sign-ins ({} MFA successes), {} MFA events.",
            account.user_id,
            account.display_name.as_deref().unwrap_or("no display name"),
            account.state.label(),
            account.events.sign_in_count,
            account.events.mfa_sign_in_count,
            account.events.mfa_event_count,
        ),
        source: format!("{SOURCE}, user {}", account.user_id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs and binary-searching listed observations so the export always
/// fits within `portable::MAX_BYTES` (64 KiB).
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
    let (_, judged_inputs) = evaluate(inputs, &parameters);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let blocking_settings: Vec<&'static str> = if assessment.outcome
        == Outcome::InsufficientEvidence
        && assessment
            .missing_parameters
            .iter()
            .any(|name| name == LEAVER_GRACE_DAYS_PARAMETER)
    {
        vec![LEAVER_GRACE_DAYS.key]
    } else {
        Vec::new()
    };

    let roster_recorded = inputs.roster.as_ref().map(RosterSnapshot::as_recorded);
    let roster_conflicts = roster_recorded
        .as_ref()
        .filter(|recorded| recorded.roster.complete)
        .map_or(0, |recorded| recorded.roster.conflicts.len());

    let summary_detail = if let Some(error) = inputs.users_error {
        users_error_detail(error).to_owned()
    } else if let Some(error) = inputs.audit_events_error {
        events_error_detail(error).to_owned()
    } else if inputs.users.is_empty() {
        "1Password returned zero users (empty listing). Confirm the Account ID and check whether SCIM automated provisioning is active on the account."
            .to_owned()
    } else if !inputs.hr_roster_conflicts.is_empty() {
        hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts)
    } else if inputs.roster.is_none() {
        "No HR connector has recorded a people roster for this workspace yet, so 1Password workforce enrolment and leaver suspension cannot be judged."
            .to_owned()
    } else if !assessment.roster_complete {
        if let Some(recorded) = roster_recorded
            .as_ref()
            .filter(|recorded| recorded.roster.sources.len() >= 2)
        {
            hr_roster::incomplete_roster_detail(recorded)
        } else {
            format!(
                "The latest HR people roster from {} is incomplete, so 1Password workforce enrolment and leaver suspension cannot be judged.",
                assessment
                    .roster_source
                    .as_deref()
                    .unwrap_or("the HR connector")
            )
        }
    } else if assessment.active_people == 0
        && assessment.leavers_total == 0
        && roster_conflicts == 0
    {
        "The HR people roster contains zero active people and zero leavers, so there are no in-scope workforce records to judge."
            .to_owned()
    } else if assessment.active_people == 0 && assessment.leavers_total == 0 {
        format!(
            "{roster_conflicts} conflicting HR {} across connected HR sources; 1Password workforce enrolment and leaver suspension cannot be decided until the HR conflicts are resolved. {} unmatched 1Password accounts.",
            if roster_conflicts == 1 {
                "record"
            } else {
                "records"
            },
            assessment.unmatched_accounts_count,
        )
    } else if roster_conflicts == 0 {
        format!(
            "{} of {} active people hold an ACTIVE 1Password vault account ({} missing or suspended); {} of {} leavers are suspended or absent ({} active past grace, {} within grace); {} undecided; {} unmatched 1Password accounts.",
            assessment.active_enrolled,
            assessment.active_people,
            assessment.active_missing_or_suspended,
            assessment.leavers_satisfied,
            assessment.leavers_total,
            assessment.leavers_active_past_grace,
            assessment.leavers_within_grace,
            assessment.undecided,
            assessment.unmatched_accounts_count,
        )
    } else {
        format!(
            "{} of {} active people hold an ACTIVE 1Password vault account ({} missing or suspended); {} of {} leavers are suspended or absent ({} active past grace, {} within grace); {} undecided; {} unmatched 1Password accounts. Conflicting HR records: {roster_conflicts}.",
            assessment.active_enrolled,
            assessment.active_people,
            assessment.active_missing_or_suspended,
            assessment.leavers_satisfied,
            assessment.leavers_total,
            assessment.leavers_active_past_grace,
            assessment.leavers_within_grace,
            assessment.undecided,
            assessment.unmatched_accounts_count,
        )
    };

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Workforce enrolment and leavers".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if inputs.users_error == Some(SourceError::ScimUnsupported) {
        facts.push(Observation {
            key: "evidence-gap-scim".to_owned(),
            label: "SCIM automated provisioning unsupported".to_owned(),
            detail: "Automated provisioning (SCIM) is active on this 1Password account. 1Password does not support the Users API on SCIM-provisioned accounts, so user enrolment cannot be collected."
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    } else if let Some(error) = inputs.users_error {
        facts.push(Observation {
            key: "evidence-gap-users".to_owned(),
            label: "Users API gap".to_owned(),
            detail: users_error_detail(error).to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if let Some(error) = inputs.audit_events_error {
        facts.push(Observation {
            key: "evidence-gap-audit-events".to_owned(),
            label: "Events API v3 gap".to_owned(),
            detail: events_error_detail(error).to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    } else {
        facts.push(Observation {
            key: "audit-events".to_owned(),
            label: "120-day MFA and sign-in audit events".to_owned(),
            detail: format!(
                "Scanned {} audit events over the last {LOOKBACK_DAYS} days: {} sign-in events, {} MFA events ({} account MFA disable events). No vault item contents or secrets were read or stored.",
                assessment.events_scanned,
                assessment.sign_in_events_total,
                assessment.mfa_events_total,
                assessment.account_mfa_disabled_events,
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let missing_scopes: BTreeSet<&str> = inputs.missing_scopes.iter().map(String::as_str).collect();
    for scope in missing_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("1Password refused access because the OAuth app lacks {scope}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if inputs.users_error.is_none()
        && inputs.audit_events_error.is_none()
        && inputs.users.is_empty()
    {
        facts.push(Observation {
            key: "evidence-gap-users-empty".to_owned(),
            label: "Empty user listing".to_owned(),
            detail: "1Password returned zero users from GET /v1/accounts/{account}/users. Check the configured Account ID and whether SCIM automated provisioning is active."
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if let Some(recorded) = roster_recorded.as_ref() {
        facts.push(leavers::roster_fact(recorded, finished_at));
    }

    if inputs.users_error.is_none()
        && inputs.audit_events_error.is_none()
        && !inputs.users.is_empty()
        && !inputs.hr_roster_conflicts.is_empty()
    {
        facts.push(Observation {
            key: "evidence-gap-roster".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts),
            source: "Open Compliance people roster".to_owned(),
            observed_at: finished_at,
        });
    } else if inputs.users_error.is_none()
        && inputs.audit_events_error.is_none()
        && !inputs.users.is_empty()
        && !assessment.roster_complete
    {
        facts.push(leavers::missing_roster_gap(
            roster_recorded.as_ref(),
            finished_at,
        ));
    }

    if !blocking_settings.is_empty() {
        facts.push(Observation {
            key: format!("parameter-{LEAVER_GRACE_DAYS_PARAMETER}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {LEAVER_GRACE_DAYS_PARAMETER} ({}) is not set on this test's Settings page, so overdue active leavers cannot be decided.",
                LEAVER_GRACE_DAYS.label,
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let person_sources: BTreeMap<&str, String> = roster_recorded
        .as_ref()
        .map(|recorded| {
            recorded
                .roster
                .people
                .iter()
                .map(|person| (person.id.as_str(), person.source_label(recorded.provider)))
                .collect()
        })
        .unwrap_or_default();

    // Build variable observations ordered: failures (0), HR conflicts and undecided people (1),
    // unmatched accounts (2), enrolled / satisfied / within-grace / not-started (3).
    let mut variable_observations: Vec<(u8, Observation)> = Vec::new();
    if inputs.users_error.is_none()
        && inputs.audit_events_error.is_none()
        && !inputs.users.is_empty()
        && inputs.hr_roster_conflicts.is_empty()
        && assessment.roster_complete
        && let Some(recorded) = roster_recorded.as_ref()
    {
        for obs in hr_roster::conflict_observations(&recorded.roster.conflicts, finished_at) {
            variable_observations.push((1, obs));
        }
    }
    for person in &assessment.people {
        variable_observations.push((
            person.standing.observation_priority(),
            person_observation(
                person,
                person_sources
                    .get(person.person_id.as_str())
                    .map(String::as_str),
                finished_at,
            ),
        ));
    }
    for account in &assessment.unmatched_accounts {
        variable_observations.push((2, unmatched_account_observation(account, finished_at)));
    }
    variable_observations.sort_by(|(pa, oa), (pb, ob)| (pa, &oa.key).cmp(&(pb, &ob.key)));
    let listed: Vec<Observation> = variable_observations
        .into_iter()
        .map(|(_, obs)| obs)
        .collect();

    let description = if inputs.users_error.is_some()
        || inputs.audit_events_error.is_some()
        || inputs.users.is_empty()
        || !assessment.roster_complete
    {
        "1Password workforce enrolment and leaver suspension could not be judged because the 1Password listings or HR people roster was incomplete."
            .to_owned()
    } else {
        format!(
            "1Password workforce enrolment of {} active people and suspension of {} leavers with {LOOKBACK_DAYS}-day MFA and sign-in audit event metadata.",
            assessment.active_people, assessment.leavers_total,
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(listed[..kept].iter().cloned());
        if kept < listed.len() {
            let mut omitted_conflicts = 0usize;
            let mut omitted_other = 0usize;
            for obs in &listed[kept..] {
                if obs.key.starts_with("hr-roster-conflict-") {
                    omitted_conflicts += 1;
                } else {
                    omitted_other += 1;
                }
            }
            if omitted_conflicts > 0 {
                observations.push(leavers::unlisted_conflicts_fact(
                    omitted_conflicts,
                    finished_at,
                ));
            }
            if omitted_other > 0 {
                observations.push(Observation {
                    key: "unlisted-records".to_owned(),
                    label: "Not listed".to_owned(),
                    detail: format!(
                        "{omitted_other} more person or unmatched account records are counted above and not listed here; the run's receipt holds each of them."
                    ),
                    source: SOURCE.to_owned(),
                    observed_at: finished_at,
                });
            }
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
                        "audit_events".to_owned(),
                        "hr_roster".to_owned(),
                        "users".to_owned(),
                    ],
                    window_from: Some(inputs.window_from),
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
        .with_blocking_settings(blocking_settings.iter().copied())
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

/// Stored record of one run: rule version, full inputs (HR roster snapshot, deduplicated 1Password
/// users, and 120-day MFA/sign-in event metadata), parameters used, and full assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub parameters: Parameters,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let assessment = assess_parameters(&inputs, &parameters);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            parameters,
            assessment,
        }
    }

    /// Recomputes the assessment offline from the stored inputs under `settings` without network or
    /// database calls.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays using the parameters recorded on the receipt, returning `None` if `rule_version` is
    /// not recognized by this release.
    pub fn replay_recorded(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(&self.inputs, &self.parameters).outcome)
    }
}
