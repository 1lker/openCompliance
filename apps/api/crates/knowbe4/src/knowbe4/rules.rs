//! KnowBe4 security awareness training completion rule as pure functions of what one run read.
//!
//! A stored receipt carries every input (including the HR people roster snapshot read when the run
//! started) and the operator parameters used, and each recorded check carries its operator
//! settings and compact `O(1)` judged inputs ([`JudgedInputs`]), so both [`Receipt::replay`] and
//! portable connector-check replay ([`JUDGE`]) reproduce the verdict offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        health::{HealthChange, HealthState},
        leavers::{normalize_email, unlisted_conflicts_fact},
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    hr_roster,
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings, State as SettingState,
    },
};

/// Narrowest KnowBe4 permission required for training completion evidence (read-only Reporting API).
pub(crate) const REPORTING_API_PERMISSION: &str = "KnowBe4 Reporting API (read-only)";
/// Every permission the connector reads with; read-only only.
pub const SCOPES: [&str; 1] = [REPORTING_API_PERMISSION];

pub const RULE_ID: &str = "knowbe4-training-completion";
pub const RULE_VERSION: &str = "knowbe4-training-completion@1";
pub const SOURCE: &str = "KnowBe4 Reporting API";
pub const COLLECTOR_VERSION: &str = "knowbe4-collector@1";

/// Research parameter names reported in `missing_parameters` and observations.
pub(crate) const TRAINING_WINDOW_DAYS_PARAMETER: &str = "trainingWindowDays";
pub(crate) const ONBOARDING_GRACE_DAYS_PARAMETER: &str = "onboardingGraceDays";
pub(crate) const EXCLUDED_EMAILS_PARAMETER: &str = "excludedEmails";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Knowbe4,
    permissions: &SCOPES,
    check_prefix: "knowbe4-training-completion",
    record_addressed: true,
    title: "Every active person completed security awareness training in the window",
    statement: "Every active person on the workspace's HR roster (excluding approved work emails and new hires within onboarding grace) must have a completed or passed KnowBe4 training enrolment within the operator's training window and no overdue enrolment.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Active people on the workspace's recorded HR roster matched by work email against KnowBe4 users and non-cancelled training enrolments.",
    how_to_fix: "Enrol the listed people in a required KnowBe4 security awareness training campaign and ensure every overdue or incomplete training module is completed within the configured window. When evidence is insufficient, confirm a valid KnowBe4 Reporting API token on a Platinum, Diamond, SAT Foundation, or SAT Advanced plan, ensure the KnowBe4 console is not anonymized, connect an HR connector with a complete people roster, configure this test's settings, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads KnowBe4 account metadata (GET /v1/account), users (GET /v1/users), training campaigns (GET /v1/training/campaigns?exclude_percentages=true), and non-archived training enrolments (GET /v1/training/enrollments?exclude_archived_users=true) via cursor pagination, ignores cancelled campaigns, and reconciles active people on the workspace's latest HR roster by work email against their KnowBe4 training completion dates and overdue status.",
        passes_when: "All four KnowBe4 endpoints and the HR people roster were read in full without anonymized or unidentifiable records, at least one active person is in scope, and every in-scope active person (excluding operator-approved work emails) either has a Completed or Passed training enrolment within the training window with no Past Due or unknown-status enrolment, or has no completions yet and is within onboarding grace.",
        fails_when: "All four KnowBe4 endpoints and the HR people roster were read in full, settings allow deciding (including excluded work emails set or confirmed none), and an in-scope active person has a Past Due enrolment, has no qualifying completion within the training window, or is past onboarding grace without completing training.",
        insufficient_when: "The KnowBe4 Reporting API key is unreadable or revoked, the account plan does not include the Reporting API, KnowBe4 refuses access or rate-limits past the retry budget, cursor pagination fails, loops, or truncates, the KnowBe4 console returns anonymized or unidentifiable records, no HR connector has recorded a complete people roster, required operator settings are unset, an active person has no work email, ambiguous email match, unknown enrolment status, or undated completion blocking judgment, or no active person is in scope.",
        ..RuleVersion::BASE
    }],
};

/// Validates a work email address for [`EXCLUDED_EMAILS`].
pub(crate) fn valid_work_email(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 3 || trimmed.len() > 254 {
        return false;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

/// Maximum whole days (`1..=65535`) since a person's newest Completed or Passed training
/// enrolment. Starts unset (`default: None`).
pub const TRAINING_WINDOW_DAYS: Parameter = Parameter {
    key: "training_window_days",
    label: "Training completion window",
    description: "Maximum whole number of days (at least 1) since a person's newest Completed or Passed KnowBe4 training enrolment.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// Whole days (`0..=65535`) after an active person's HR start date during which a new hire with
/// no completion yet (and no overdue enrolment) counts as within onboarding grace. Starts unset.
pub const ONBOARDING_GRACE_DAYS: Parameter = Parameter {
    key: "onboarding_grace_days",
    label: "New-hire onboarding grace days",
    description: "Whole days after an active person's HR start date during which a new hire with no completed training yet (and no Past Due enrolment) is within onboarding grace; 0 means due the day after start date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<0, { test_settings::MAX_DAYS }>,
    name_hint: "",
    ignore_case: false,
};

/// Work emails of active HR people explicitly approved as exempt from training. Starts unset.
pub const EXCLUDED_EMAILS: Parameter = Parameter {
    key: "excluded_emails",
    label: "Excluded work emails",
    description: "Work email addresses of active HR people explicitly approved as exempt from security awareness training.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_work_email,
    name_hint: "Work email address",
    ignore_case: true,
};

/// All operator parameters of the KnowBe4 training completion rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[TRAINING_WINDOW_DAYS, ONBOARDING_GRACE_DAYS, EXCLUDED_EMAILS],
};

/// Explicit parameter input metadata extending [`ParameterInput::default_for`]: `training_window_days`
/// requires at least 1 day (`min: 1`) matching [`test_settings::valid_positive_days`].
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: TRAINING_WINDOW_DAYS.key,
    input: ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds {
            min: 1,
            max: Some(test_settings::MAX_DAYS as u32),
        }),
        options: &[],
    },
}];

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_training,
};

/// Why reading KnowBe4's Reporting API did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Knowbe4SourceError)]
pub enum SourceError {
    /// KnowBe4 refused the Reporting API Bearer token (`401`) or the key file was unreadable.
    Authentication,
    /// KnowBe4 refused access (`403`) without indicating a plan/licence exclusion.
    AccessDenied,
    /// KnowBe4 refused access (`403`) because the account's plan does not include Reporting API.
    OutOfLicence,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A cursor repeated, a `Link` header left the origin or omitted `cursor`, a full page
    /// stopped without a next cursor, or a later page failed.
    PaginationGap,
    /// Network error, timeout, redirect, 404/406, or 5xx from KnowBe4.
    Unavailable,
    /// Unreadable JSON body or unexpected top-level JSON shape.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a KnowBe4 Reporting API error to a contract [`CoverageReason`].
/// `Authentication` is never classified as `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::AccessDenied => CoverageReason::MissingPermission,
        SourceError::OutOfLicence => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Derives connection health from the KnowBe4 API outcome of a run.
///
/// Missing/incomplete HR rosters or anonymized consoles leave KnowBe4 health `Verified` when
/// KnowBe4 itself answered cleanly. Unreadable or `401` keys record `Revoked` with `reason: None`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    match inputs.source_error {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Operator settings resolved for [`PARAMETERS`]. All parameters start unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4Parameters)]
pub struct Parameters {
    /// Maximum whole days (`>= 1`) since completion; null while unset.
    #[schema(required = true)]
    pub training_window_days: Option<u32>,
    /// Whole days of new-hire onboarding grace (`>= 0`); null while unset.
    #[schema(required = true)]
    pub onboarding_grace_days: Option<u32>,
    /// Normalized excluded work emails (`None` while unset; `Some([])` when confirmed none).
    #[schema(required = true)]
    pub excluded_emails: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let training_window_days = settings
            .days(TRAINING_WINDOW_DAYS.key)
            .filter(|&days| days >= 1)
            .map(u32::from);
        let onboarding_grace_days = settings.days(ONBOARDING_GRACE_DAYS.key).map(u32::from);
        let excluded_emails = settings.names(EXCLUDED_EMAILS.key).map(|names| {
            names
                .iter()
                .map(|email| normalize_email(email))
                .filter(|email| !email.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        });
        Self {
            training_window_days,
            onboarding_grace_days,
            excluded_emails,
        }
    }
}

/// Account metadata returned by `GET /v1/account`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4Account)]
pub struct Account {
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub account_type: Option<String>,
    #[schema(required = true)]
    pub subscription_level: Option<String>,
    #[schema(required = true)]
    pub number_of_seats: Option<u64>,
    pub domains: Vec<String>,
}

/// One KnowBe4 user returned by `GET /v1/users`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4User)]
pub struct KnowBe4User {
    pub id: i64,
    #[schema(required = true)]
    pub email: Option<String>,
    pub aliases: Vec<String>,
    #[schema(required = true)]
    pub first_name: Option<String>,
    #[schema(required = true)]
    pub last_name: Option<String>,
    #[schema(required = true)]
    pub employee_number: Option<String>,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub joined_on: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub employee_start_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub archived_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_sign_in: Option<DateTime<Utc>>,
}

/// One KnowBe4 training campaign returned by `GET /v1/training/campaigns`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4TrainingCampaign)]
pub struct TrainingCampaign {
    pub campaign_id: i64,
    pub name: String,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub duration_type: Option<String>,
    #[schema(required = true)]
    pub start_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub end_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub relative_duration: Option<String>,
    #[schema(required = true)]
    pub auto_enroll: Option<bool>,
}

/// One KnowBe4 training enrolment returned by `GET /v1/training/enrollments`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4TrainingEnrollment)]
pub struct TrainingEnrollment {
    pub enrollment_id: i64,
    #[schema(required = true)]
    pub campaign_id: Option<i64>,
    #[schema(required = true)]
    pub campaign_name: Option<String>,
    #[schema(required = true)]
    pub store_purchase_id: Option<i64>,
    #[schema(required = true)]
    pub content_type: Option<String>,
    #[schema(required = true)]
    pub module_name: Option<String>,
    #[schema(required = true)]
    pub user_id: Option<i64>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub user_employee_number: Option<String>,
    #[schema(required = true)]
    pub enrollment_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub start_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub completion_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub time_spent: Option<i64>,
    #[schema(required = true)]
    pub policy_acknowledged: Option<bool>,
}

/// Snapshot of the latest recorded HR people roster stored inside the KnowBe4 run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4RecordedRoster)]
pub struct RecordedRoster {
    pub provider: Provider,
    pub roster: hr_roster::Roster,
}

impl From<hr_roster::Recorded> for RecordedRoster {
    fn from(recorded: hr_roster::Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster,
        }
    }
}

impl RecordedRoster {
    fn as_recorded(&self) -> hr_roster::Recorded {
        hr_roster::Recorded {
            provider: self.provider,
            roster: self.roster.clone(),
        }
    }
}

/// Which KnowBe4 Reporting API endpoint stopped collection on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Knowbe4Endpoint)]
pub enum Endpoint {
    Account,
    Users,
    Campaigns,
    Enrollments,
}

impl Endpoint {
    /// Zero-based index matching [`super::routes::SCOPE_PURPOSES`].
    pub const fn index(self) -> usize {
        match self {
            Self::Account => 0,
            Self::Users => 1,
            Self::Campaigns => 2,
            Self::Enrollments => 3,
        }
    }
}

/// Everything one run read from KnowBe4 and the workspace's recorded HR roster. Stored in full in
/// `knowbe4_runs.receipt` for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4Inputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub roster: Option<RecordedRoster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    #[schema(required = true)]
    pub account: Option<Account>,
    pub users: Vec<KnowBe4User>,
    pub campaigns: Vec<TrainingCampaign>,
    pub enrollments: Vec<TrainingEnrollment>,
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
    /// Which KnowBe4 endpoint stopped collection on error, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_endpoint: Option<Endpoint>,
    /// Whether any KnowBe4 response arrived before a mid-collection error (preserved for partial
    /// coverage even when page 1 returned zero items before page 2 failed).
    #[serde(default)]
    pub observed_any: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Knowbe4Outcome)]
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

/// What the training completion rule established for one active HR person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Knowbe4PersonStanding)]
pub enum Standing {
    /// Completed or passed a non-cancelled training module within `trainingWindowDays`, with no
    /// Past Due or unknown-status enrolment.
    Completed,
    /// Zero completions yet (and no Past Due or unknown-status enrolment), within
    /// `onboardingGraceDays` of HR start date.
    WithinOnboardingGrace,
    /// At least one non-cancelled enrolment is `Past Due`.
    Overdue,
    /// Completion is outside `trainingWindowDays`, or active `Not Started`/`In Progress`
    /// enrolment with no completion past onboarding grace or without an HR start date.
    Incomplete,
    /// Zero non-cancelled enrolments past onboarding grace or without an HR start date.
    NotEnrolled,
    /// Qualifying completion exists, but its `completion_date` is missing/unreadable (or the
    /// newest dated completion is outside the window while an undated completion also exists).
    CompletionDateUnknown,
    /// At least one non-cancelled enrolment has a missing or unrecognized status (and none is
    /// `Past Due`).
    UnknownStatus,
    /// Active HR person has no work email address to match against KnowBe4.
    NoWorkEmail,
    /// Multiple active HR people or active KnowBe4 users collide on the same email or KnowBe4 user.
    Ambiguous,
    /// Waiting for `trainingWindowDays` or `onboardingGraceDays` to be configured.
    NotDecided,
    /// Excluded by `excludedEmails`.
    Excluded,
}

impl Standing {
    pub fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::CompletionDateUnknown
                | Self::UnknownStatus
                | Self::NoWorkEmail
                | Self::Ambiguous
                | Self::NotDecided
        )
    }

    fn observation_order(self) -> u8 {
        match self {
            Self::Overdue | Self::NotEnrolled | Self::Incomplete => 0,
            Self::UnknownStatus
            | Self::CompletionDateUnknown
            | Self::Ambiguous
            | Self::NoWorkEmail
            | Self::NotDecided => 1,
            Self::WithinOnboardingGrace => 2,
            Self::Completed => 3,
            Self::Excluded => 4,
        }
    }
}

/// Per-person training evaluation result stored in the full DB receipt and shown on the KnowBe4
/// connection page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4PersonResult)]
pub struct PersonRecord {
    pub roster_person_id: String,
    #[schema(required = true)]
    pub work_email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub knowbe4_user_id: Option<i64>,
    #[schema(required = true)]
    pub knowbe4_status: Option<String>,
    #[schema(required = true)]
    pub campaign_name: Option<String>,
    #[schema(required = true)]
    pub module_name: Option<String>,
    #[schema(required = true)]
    pub enrollment_status: Option<String>,
    #[schema(required = true)]
    pub latest_completion_at: Option<DateTime<Utc>>,
    pub enrollment_count: u32,
    pub standing: Standing,
    pub reason: String,
}

/// Non-excluded active HR person who matched no active KnowBe4 user and no non-cancelled
/// enrolment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4UnmatchedRosterPerson)]
pub struct UnmatchedRosterPerson {
    pub roster_person_id: String,
    #[schema(required = true)]
    pub work_email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub archived_knowbe4_user_id: Option<i64>,
    pub standing: Standing,
}

/// Active KnowBe4 user whose email and aliases matched no active HR roster person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4UnmatchedUser)]
pub struct UnmatchedKnowBe4User {
    pub user_id: i64,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub hr_roster_status: Option<hr_roster::Status>,
}

/// Full assessment stored in the receipt and returned on the KnowBe4 connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4Assessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Research names of unset parameters that block deciding.
    pub missing_parameters: Vec<String>,
    /// Reporting API error that stopped collection, if any.
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
    /// True when KnowBe4 returned anonymized or unidentifiable user/enrolment records.
    pub anonymized_console: bool,
    #[schema(required = true)]
    pub account_name: Option<String>,
    #[schema(required = true)]
    pub subscription_level: Option<String>,
    /// Human-readable name of the HR connector that supplied the people roster, if any.
    #[schema(required = true)]
    pub roster_source: Option<String>,
    /// Whether the latest HR people roster was read in full.
    pub roster_complete: bool,
    pub campaigns_observed: u32,
    pub cancelled_campaigns_ignored: u32,
    pub in_scope: u32,
    pub completed: u32,
    pub within_onboarding_grace: u32,
    pub overdue: u32,
    pub incomplete: u32,
    pub not_enrolled: u32,
    pub undecided: u32,
    pub excluded: u32,
    pub people: Vec<PersonRecord>,
    pub unmatched_roster_people: Vec<UnmatchedRosterPerson>,
    pub unmatched_knowbe4_users: Vec<UnmatchedKnowBe4User>,
}

/// Whether `start` plus `grace` days is strictly before `today`. A sum past the calendar maximum
/// returns `false` and never falsely fails.
pub(crate) fn past_grace(start: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    start
        .checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any headcount while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub excluded: u32,
    pub overdue: u32,
    pub missing_no_start: u32,
    pub missing_with_start_count: u32,
    pub oldest_missing_start_date: Option<NaiveDate>,
    pub completed_only_dated_count: u32,
    pub oldest_dated_completion_at: Option<DateTime<Utc>>,
    pub completed_also_undated_count: u32,
    pub oldest_also_undated_completion_at: Option<DateTime<Utc>>,
    pub undecided: u32,
}

impl JudgedInputs {
    fn in_scope_checked(&self) -> Option<u32> {
        self.overdue
            .checked_add(self.missing_no_start)?
            .checked_add(self.missing_with_start_count)?
            .checked_add(self.completed_only_dated_count)?
            .checked_add(self.completed_also_undated_count)?
            .checked_add(self.undecided)
    }

    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.excluded == 0
                && self.overdue == 0
                && self.missing_no_start == 0
                && self.missing_with_start_count == 0
                && self.oldest_missing_start_date.is_none()
                && self.completed_only_dated_count == 0
                && self.oldest_dated_completion_at.is_none()
                && self.completed_also_undated_count == 0
                && self.oldest_also_undated_completion_at.is_none()
                && self.undecided == 0;
        }
        if (self.missing_with_start_count > 0) != self.oldest_missing_start_date.is_some()
            || (self.completed_only_dated_count > 0) != self.oldest_dated_completion_at.is_some()
            || (self.completed_also_undated_count > 0)
                != self.oldest_also_undated_completion_at.is_some()
        {
            return false;
        }
        self.in_scope_checked()
            .and_then(|in_scope| in_scope.checked_add(self.excluded))
            .is_some()
    }

    /// Recomputes both the contract outcome and the blocking research parameter names under the
    /// exact precedence table shared by [`evaluate`] and [`judge_training`].
    pub(crate) fn decision(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<(ContractOutcome, Vec<&'static str>)> {
        if !self.judged {
            return Some((ContractOutcome::InsufficientEvidence, Vec::new()));
        }
        let in_scope = self.in_scope_checked()?;
        let _total = in_scope.checked_add(self.excluded)?;
        if in_scope == 0 {
            return Some((ContractOutcome::InsufficientEvidence, Vec::new()));
        }

        let today = observed_at.date_naive();
        let window = parameters
            .training_window_days
            .filter(|&days| days >= 1)
            .and_then(|days| Duration::try_days(i64::from(days)));
        let grace = parameters.onboarding_grace_days;

        let unconditional_fail = self.overdue > 0 || self.missing_no_start > 0;
        let grace_expired = self.missing_with_start_count > 0
            && grace.is_some_and(|g| {
                self.oldest_missing_start_date
                    .is_some_and(|start| past_grace(start, g, today))
            });
        let needs_grace = self.missing_with_start_count > 0
            && grace.is_none()
            && self
                .oldest_missing_start_date
                .is_some_and(|start| past_grace(start, 0, today));
        let dated_expired = self.completed_only_dated_count > 0
            && window.is_some_and(|w| {
                self.oldest_dated_completion_at
                    .is_some_and(|completed| observed_at.signed_duration_since(completed) > w)
            });
        let also_undated_expired = self.completed_also_undated_count > 0
            && window.is_some_and(|w| {
                self.oldest_also_undated_completion_at
                    .is_some_and(|completed| observed_at.signed_duration_since(completed) > w)
            });
        let needs_window = (self.completed_only_dated_count > 0
            || self.completed_also_undated_count > 0)
            && window.is_none();
        let has_failure = unconditional_fail || grace_expired || dated_expired;
        let has_undecided = self.undecided > 0 || also_undated_expired;

        let mut blocking_window_or_grace = Vec::new();
        if needs_window {
            blocking_window_or_grace.push(TRAINING_WINDOW_DAYS_PARAMETER);
        }
        if needs_grace {
            blocking_window_or_grace.push(ONBOARDING_GRACE_DAYS_PARAMETER);
        }

        Some(if parameters.excluded_emails.is_none() {
            if has_failure {
                let mut missing = Vec::with_capacity(1 + blocking_window_or_grace.len());
                missing.push(EXCLUDED_EMAILS_PARAMETER);
                missing.extend(blocking_window_or_grace);
                (ContractOutcome::InsufficientEvidence, missing)
            } else if needs_window || needs_grace {
                (
                    ContractOutcome::InsufficientEvidence,
                    blocking_window_or_grace,
                )
            } else if has_undecided {
                (ContractOutcome::InsufficientEvidence, Vec::new())
            } else {
                (ContractOutcome::Passed, Vec::new())
            }
        } else if has_failure {
            (ContractOutcome::Failed, Vec::new())
        } else if needs_window || needs_grace {
            (
                ContractOutcome::InsufficientEvidence,
                blocking_window_or_grace,
            )
        } else if has_undecided {
            (ContractOutcome::InsufficientEvidence, Vec::new())
        } else {
            (ContractOutcome::Passed, Vec::new())
        })
    }

    /// Recomputes the contract outcome from the compact judged inputs and recorded settings.
    pub fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        self.decision(parameters, observed_at)
            .map(|(outcome, _)| outcome)
    }
}

pub(crate) fn latest_by_key<'a, T, K: Ord>(items: &'a [T], key: impl Fn(&'a T) -> K) -> Vec<&'a T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(key(item), item);
    }
    latest.into_values().collect()
}

pub(crate) fn normalized_text(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_ascii_lowercase)
}

pub(crate) fn user_addresses(user: &KnowBe4User) -> BTreeSet<String> {
    let mut addresses = BTreeSet::new();
    if let Some(email) = normalized_text(user.email.as_deref()) {
        addresses.insert(email);
    }
    for alias in &user.aliases {
        let normalized = normalize_email(alias);
        if !normalized.is_empty() {
            addresses.insert(normalized);
        }
    }
    addresses
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnrollmentClass {
    PastDue,
    QualifyingCompletion,
    ActiveIncomplete,
    Unknown,
}

fn classify_enrollment_status(status: Option<&str>) -> EnrollmentClass {
    match normalized_text(status).as_deref() {
        Some("past due") => EnrollmentClass::PastDue,
        Some("completed" | "passed") => EnrollmentClass::QualifyingCompletion,
        Some("not started" | "in progress") => EnrollmentClass::ActiveIncomplete,
        _ => EnrollmentClass::Unknown,
    }
}

pub(crate) fn is_cancelled_status(status: Option<&str>) -> bool {
    matches!(
        normalized_text(status).as_deref(),
        Some("cancelled" | "canceled")
    )
}

fn pick_newest_enrollment<'a>(
    enrollments: &[&'a TrainingEnrollment],
    by_completion: bool,
) -> Option<&'a TrainingEnrollment> {
    enrollments.iter().copied().max_by_key(|enrollment| {
        let primary = if by_completion {
            enrollment.completion_date
        } else {
            enrollment.enrollment_date
        };
        (
            primary,
            enrollment.enrollment_date,
            enrollment.enrollment_id,
        )
    })
}

#[derive(Clone, Copy)]
struct CampaignCounts {
    observed: u32,
    cancelled_ignored: u32,
}

fn empty_assessment(
    coverage: &Coverage,
    source_error: Option<SourceError>,
    anonymized_console: bool,
    account: Option<&Account>,
    roster_source: Option<String>,
    roster_complete: bool,
    campaigns: CampaignCounts,
) -> Assessment {
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        source_error,
        anonymized_console,
        account_name: account.and_then(|acc| acc.name.clone()),
        subscription_level: account.and_then(|acc| acc.subscription_level.clone()),
        roster_source,
        roster_complete,
        campaigns_observed: campaigns.observed,
        cancelled_campaigns_ignored: campaigns.cancelled_ignored,
        in_scope: 0,
        completed: 0,
        within_onboarding_grace: 0,
        overdue: 0,
        incomplete: 0,
        not_enrolled: 0,
        undecided: 0,
        excluded: 0,
        people: Vec::new(),
        unmatched_roster_people: Vec::new(),
        unmatched_knowbe4_users: Vec::new(),
    }
}

fn resolved_campaign_name(
    enrollment: &TrainingEnrollment,
    campaigns_by_id: &BTreeMap<i64, &TrainingCampaign>,
) -> Option<String> {
    enrollment
        .campaign_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            enrollment
                .campaign_id
                .and_then(|id| campaigns_by_id.get(&id))
                .map(|campaign| campaign.name.trim())
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
        })
}

#[derive(Clone, Copy, Debug)]
struct RepresentativeEnrollment {
    enrollment_id: i64,
    enrollment_date: Option<DateTime<Utc>>,
    start_date: Option<DateTime<Utc>>,
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let (assessment, judged, _) = evaluate_detailed(inputs, parameters);
    (assessment, judged)
}

fn evaluate_detailed(
    inputs: &Inputs,
    parameters: &Parameters,
) -> (
    Assessment,
    JudgedInputs,
    BTreeMap<String, RepresentativeEnrollment>,
) {
    let roster_source = inputs
        .roster
        .as_ref()
        .map(|recorded| recorded.roster.source_label(recorded.provider));
    let roster_complete = inputs
        .roster
        .as_ref()
        .is_some_and(|recorded| recorded.roster.complete);

    // Deduplicate campaigns early for receipt counters.
    let campaigns = latest_by_key(&inputs.campaigns, |campaign| campaign.campaign_id);
    let campaigns_by_id: BTreeMap<i64, &TrainingCampaign> = campaigns
        .iter()
        .map(|campaign| (campaign.campaign_id, *campaign))
        .collect();
    let cancelled_campaign_ids: BTreeSet<i64> = campaigns
        .iter()
        .filter(|campaign| is_cancelled_status(campaign.status.as_deref()))
        .map(|campaign| campaign.campaign_id)
        .collect();
    let mut campaign_name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for campaign in &campaigns {
        if let Some(name) = normalized_text(Some(campaign.name.as_str())) {
            *campaign_name_counts.entry(name).or_default() += 1;
        }
    }
    let unique_cancelled_names: BTreeSet<String> = campaigns
        .iter()
        .filter(|campaign| is_cancelled_status(campaign.status.as_deref()))
        .filter_map(|campaign| normalized_text(Some(campaign.name.as_str())))
        .filter(|name| campaign_name_counts.get(name).copied().unwrap_or(0) == 1)
        .collect();

    let campaign_counts = CampaignCounts {
        observed: campaigns.len().try_into().unwrap_or(u32::MAX),
        cancelled_ignored: cancelled_campaign_ids.len().try_into().unwrap_or(u32::MAX),
    };

    if let Some(error) = inputs.source_error {
        let observed_any = inputs.observed_any
            || inputs.account.is_some()
            || !inputs.users.is_empty()
            || !inputs.campaigns.is_empty()
            || !inputs.enrollments.is_empty();
        let coverage = Coverage::interrupted(observed_any, coverage_reason(error));
        return (
            empty_assessment(
                &coverage,
                Some(error),
                false,
                inputs.account.as_ref(),
                roster_source,
                roster_complete,
                campaign_counts,
            ),
            JudgedInputs::default(),
            BTreeMap::new(),
        );
    }

    if !inputs.hr_roster_conflicts.is_empty() {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            empty_assessment(
                &coverage,
                None,
                false,
                inputs.account.as_ref(),
                None,
                false,
                campaign_counts,
            ),
            JudgedInputs::default(),
            BTreeMap::new(),
        );
    }

    let Some(recorded) = inputs
        .roster
        .as_ref()
        .filter(|recorded| recorded.roster.complete)
    else {
        let coverage = Coverage::interrupted(
            false,
            crate::connector_contract::leavers::roster_gap_reason(inputs.roster.is_some()),
        );
        return (
            empty_assessment(
                &coverage,
                None,
                false,
                inputs.account.as_ref(),
                roster_source,
                roster_complete,
                campaign_counts,
            ),
            JudgedInputs::default(),
            BTreeMap::new(),
        );
    };

    // Deduplicate users and non-cancelled enrollments.
    let users = latest_by_key(&inputs.users, |user| user.id);
    let known_user_ids: BTreeSet<i64> = users.iter().map(|user| user.id).collect();
    let mut active_users: Vec<&KnowBe4User> = Vec::new();
    let mut archived_users: Vec<&KnowBe4User> = Vec::new();
    let mut unknown_status_user = false;
    for user in &users {
        match normalized_text(user.status.as_deref()).as_deref() {
            Some("active") => active_users.push(*user),
            Some("archived") => archived_users.push(*user),
            _ => unknown_status_user = true,
        }
    }

    let enrollments: Vec<&TrainingEnrollment> =
        latest_by_key(&inputs.enrollments, |enrollment| enrollment.enrollment_id)
            .into_iter()
            .filter(|enrollment| {
                if let Some(cid) = enrollment.campaign_id {
                    !cancelled_campaign_ids.contains(&cid)
                } else {
                    !normalized_text(enrollment.campaign_name.as_deref())
                        .is_some_and(|name| unique_cancelled_names.contains(&name))
                }
            })
            .collect();

    // Fail closed on anonymized consoles or unidentifiable KnowBe4 records.
    let active_user_missing_email = active_users
        .iter()
        .any(|user| user_addresses(user).is_empty());
    let enrollment_unidentifiable = enrollments.iter().any(|enrollment| {
        enrollment.user_id.is_none() && normalized_text(enrollment.user_email.as_deref()).is_none()
    });
    if unknown_status_user || active_user_missing_email || enrollment_unidentifiable {
        let coverage = Coverage::interrupted(false, CoverageReason::NotStated);
        return (
            empty_assessment(
                &coverage,
                None,
                true,
                inputs.account.as_ref(),
                roster_source,
                roster_complete,
                campaign_counts,
            ),
            JudgedInputs::default(),
            BTreeMap::new(),
        );
    }

    let all_people = latest_by_key(&recorded.roster.people, |person| person.id.as_str());
    let active_people: Vec<&hr_roster::Person> = all_people
        .iter()
        .copied()
        .filter(|person| person.status == hr_roster::Status::Active)
        .collect();
    let roster_conflicts: u32 = recorded
        .roster
        .conflicts
        .len()
        .try_into()
        .unwrap_or(u32::MAX);

    if active_people.is_empty() && roster_conflicts == 0 {
        let coverage = Coverage::complete();
        return (
            empty_assessment(
                &coverage,
                None,
                false,
                inputs.account.as_ref(),
                roster_source,
                roster_complete,
                campaign_counts,
            ),
            JudgedInputs {
                judged: true,
                ..JudgedInputs::default()
            },
            BTreeMap::new(),
        );
    }

    // Index KnowBe4 active users and archived users separately by normalized email/alias.
    let mut active_users_by_email: BTreeMap<String, Vec<&KnowBe4User>> = BTreeMap::new();
    for user in &active_users {
        for address in user_addresses(user) {
            active_users_by_email
                .entry(address)
                .or_default()
                .push(*user);
        }
    }
    let mut archived_users_by_email: BTreeMap<String, Vec<&KnowBe4User>> = BTreeMap::new();
    for user in &archived_users {
        for address in user_addresses(user) {
            archived_users_by_email
                .entry(address)
                .or_default()
                .push(*user);
        }
    }

    // Group non-cancelled enrollments by user_id and normalized user_email.
    let mut enrollments_by_user_id: BTreeMap<i64, Vec<&TrainingEnrollment>> = BTreeMap::new();
    let mut enrollments_by_email: BTreeMap<String, Vec<&TrainingEnrollment>> = BTreeMap::new();
    for enrollment in &enrollments {
        if let Some(uid) = enrollment.user_id {
            enrollments_by_user_id
                .entry(uid)
                .or_default()
                .push(*enrollment);
        }
        if let Some(email) = normalized_text(enrollment.user_email.as_deref()) {
            enrollments_by_email
                .entry(email)
                .or_default()
                .push(*enrollment);
        }
    }

    // Index all HR people by normalized email for unmatched KnowBe4 user diagnostics.
    let mut all_hr_statuses_by_email: BTreeMap<String, Vec<hr_roster::Status>> = BTreeMap::new();
    for person in &all_people {
        if let Some(email) = normalized_text(person.work_email.as_deref()) {
            all_hr_statuses_by_email
                .entry(email)
                .or_default()
                .push(person.status);
        }
    }

    // Count active HR email collisions and KnowBe4 user ID collisions (including conflicting HR
    // records so an aliased KnowBe4 user shared with a conflicting HR person becomes Ambiguous
    // rather than falsely Failing).
    let mut active_hr_emails: BTreeSet<String> = BTreeSet::new();
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut kb4_user_hr_counts: BTreeMap<i64, usize> = BTreeMap::new();
    for person in &active_people {
        if let Some(email) = normalized_text(person.work_email.as_deref()) {
            active_hr_emails.insert(email.clone());
            *hr_email_counts.entry(email.clone()).or_default() += 1;
            if let Some(matched) = active_users_by_email.get(&email)
                && matched.len() == 1
            {
                *kb4_user_hr_counts.entry(matched[0].id).or_default() += 1;
            }
        }
    }
    for conflict in &recorded.roster.conflicts {
        if let Some(email) = normalized_text(Some(conflict.work_email.as_str()))
            && let Some(matched) = active_users_by_email.get(&email)
        {
            for user in matched {
                *kb4_user_hr_counts.entry(user.id).or_default() += 1;
            }
        }
    }

    let excluded_set: BTreeSet<&str> = parameters
        .excluded_emails
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    let window = parameters
        .training_window_days
        .filter(|&days| days >= 1)
        .and_then(|days| Duration::try_days(i64::from(days)));
    let grace = parameters.onboarding_grace_days;
    let today = inputs.observed_at.date_naive();

    let mut judged = JudgedInputs {
        judged: true,
        undecided: roster_conflicts,
        ..JudgedInputs::default()
    };
    let mut people_results: Vec<PersonRecord> = Vec::with_capacity(active_people.len());
    let mut unmatched_roster_people: Vec<UnmatchedRosterPerson> = Vec::new();
    let mut representative_by_person: BTreeMap<String, RepresentativeEnrollment> = BTreeMap::new();

    for person in &active_people {
        let norm_email = normalized_text(person.work_email.as_deref());

        if let Some(email) = &norm_email
            && excluded_set.contains(email.as_str())
        {
            judged.excluded = judged.excluded.saturating_add(1);
            let active_match = active_users_by_email
                .get(email)
                .filter(|matched| matched.len() == 1)
                .map(|matched| matched[0]);
            people_results.push(PersonRecord {
                roster_person_id: person.id.clone(),
                work_email: person.work_email.clone(),
                department: person.department.clone(),
                start_date: person.start_date,
                knowbe4_user_id: active_match.map(|user| user.id),
                knowbe4_status: active_match.and_then(|user| user.status.clone()),
                campaign_name: None,
                module_name: None,
                enrollment_status: None,
                latest_completion_at: None,
                enrollment_count: 0,
                standing: Standing::Excluded,
                reason: "Work email is listed in excludedEmails.".to_owned(),
            });
            continue;
        }

        let Some(email) = norm_email else {
            judged.undecided = judged.undecided.saturating_add(1);
            people_results.push(PersonRecord {
                roster_person_id: person.id.clone(),
                work_email: person.work_email.clone(),
                department: person.department.clone(),
                start_date: person.start_date,
                knowbe4_user_id: None,
                knowbe4_status: None,
                campaign_name: None,
                module_name: None,
                enrollment_status: None,
                latest_completion_at: None,
                enrollment_count: 0,
                standing: Standing::NoWorkEmail,
                reason: "HR roster records no work email, so KnowBe4 training cannot be matched."
                    .to_owned(),
            });
            unmatched_roster_people.push(UnmatchedRosterPerson {
                roster_person_id: person.id.clone(),
                work_email: person.work_email.clone(),
                department: person.department.clone(),
                start_date: person.start_date,
                archived_knowbe4_user_id: None,
                standing: Standing::NoWorkEmail,
            });
            continue;
        };

        let active_matches = active_users_by_email
            .get(&email)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let archived_match = archived_users_by_email
            .get(&email)
            .and_then(|matched| matched.first().copied());
        let duplicate_hr_email = hr_email_counts.get(&email).copied().unwrap_or(0) > 1;
        let duplicate_kb4_user = active_matches.len() > 1;
        let shared_kb4_user = active_matches.len() == 1
            && kb4_user_hr_counts
                .get(&active_matches[0].id)
                .copied()
                .unwrap_or(0)
                > 1;

        if duplicate_hr_email || duplicate_kb4_user || shared_kb4_user {
            judged.undecided = judged.undecided.saturating_add(1);
            let reason = if duplicate_kb4_user {
                "Multiple active KnowBe4 users share this work email, so matching is ambiguous."
                    .to_owned()
            } else if duplicate_hr_email {
                "Multiple active HR roster people share this work email, so matching is ambiguous."
                    .to_owned()
            } else {
                "Multiple active HR roster people resolve to the same active KnowBe4 user, so matching is ambiguous."
                    .to_owned()
            };
            let has_email_enrollment = enrollments_by_email.get(&email).is_some_and(|list| {
                list.iter()
                    .any(|e| e.user_id.is_none_or(|uid| !known_user_ids.contains(&uid)))
            });
            if active_matches.is_empty() && !has_email_enrollment {
                unmatched_roster_people.push(UnmatchedRosterPerson {
                    roster_person_id: person.id.clone(),
                    work_email: person.work_email.clone(),
                    department: person.department.clone(),
                    start_date: person.start_date,
                    archived_knowbe4_user_id: archived_match.map(|user| user.id),
                    standing: Standing::Ambiguous,
                });
            }
            people_results.push(PersonRecord {
                roster_person_id: person.id.clone(),
                work_email: person.work_email.clone(),
                department: person.department.clone(),
                start_date: person.start_date,
                knowbe4_user_id: None,
                knowbe4_status: None,
                campaign_name: None,
                module_name: None,
                enrollment_status: None,
                latest_completion_at: None,
                enrollment_count: 0,
                standing: Standing::Ambiguous,
                reason,
            });
            continue;
        }

        let active_user = active_matches.first().copied();
        let mut matched_enrollments_map: BTreeMap<i64, &TrainingEnrollment> = BTreeMap::new();
        let belongs_to_active_user = |enrollment: &TrainingEnrollment| match active_user {
            Some(user) => enrollment.user_id.is_none() || enrollment.user_id == Some(user.id),
            None => enrollment
                .user_id
                .is_none_or(|uid| !known_user_ids.contains(&uid)),
        };
        if let Some(user) = active_user {
            if let Some(list) = enrollments_by_user_id.get(&user.id) {
                for enrollment in list {
                    matched_enrollments_map.insert(enrollment.enrollment_id, *enrollment);
                }
            }
            for addr in user_addresses(user) {
                let Some(matched) = active_users_by_email.get(&addr) else {
                    continue;
                };
                if matched.len() == 1
                    && let Some(list) = enrollments_by_email.get(&addr)
                {
                    for enrollment in list {
                        if belongs_to_active_user(enrollment) {
                            matched_enrollments_map.insert(enrollment.enrollment_id, *enrollment);
                        }
                    }
                }
            }
        }
        if let Some(list) = enrollments_by_email.get(&email) {
            for enrollment in list {
                if belongs_to_active_user(enrollment) {
                    matched_enrollments_map.insert(enrollment.enrollment_id, *enrollment);
                }
            }
        }
        let matched_enrollments: Vec<&TrainingEnrollment> =
            matched_enrollments_map.into_values().collect();

        let (knowbe4_user_id, knowbe4_status) = match (active_user, archived_match) {
            (Some(user), _) => (Some(user.id), Some("active".to_owned())),
            (None, Some(archived)) => (Some(archived.id), Some("archived".to_owned())),
            (None, None) => (None, None),
        };

        let mut past_due: Vec<&TrainingEnrollment> = Vec::new();
        let mut unknown_status: Vec<&TrainingEnrollment> = Vec::new();
        let mut completions: Vec<&TrainingEnrollment> = Vec::new();
        let mut active_incomplete: Vec<&TrainingEnrollment> = Vec::new();

        for enrollment in &matched_enrollments {
            match classify_enrollment_status(enrollment.status.as_deref()) {
                EnrollmentClass::PastDue => past_due.push(*enrollment),
                EnrollmentClass::Unknown => unknown_status.push(*enrollment),
                EnrollmentClass::QualifyingCompletion => completions.push(*enrollment),
                EnrollmentClass::ActiveIncomplete => active_incomplete.push(*enrollment),
            }
        }

        let newest_dated_completion = completions
            .iter()
            .filter_map(|enrollment| enrollment.completion_date)
            .max();
        let has_undated_completion = completions
            .iter()
            .any(|enrollment| enrollment.completion_date.is_none());

        let (standing, representative, reason) = if !past_due.is_empty() {
            judged.overdue = judged.overdue.saturating_add(1);
            (
                Standing::Overdue,
                pick_newest_enrollment(&past_due, false),
                "Has a Past Due KnowBe4 training enrolment.".to_owned(),
            )
        } else if !unknown_status.is_empty() {
            judged.undecided = judged.undecided.saturating_add(1);
            (
                Standing::UnknownStatus,
                pick_newest_enrollment(&unknown_status, false),
                "Has a KnowBe4 training enrolment with a missing or unrecognized status."
                    .to_owned(),
            )
        } else if !completions.is_empty() {
            let rep = if newest_dated_completion.is_some() {
                pick_newest_enrollment(&completions, true)
            } else {
                pick_newest_enrollment(&completions, false)
            };
            match newest_dated_completion {
                None => {
                    judged.undecided = judged.undecided.saturating_add(1);
                    (
                        Standing::CompletionDateUnknown,
                        rep,
                        "Completed KnowBe4 training has a missing or unreadable completion_date."
                            .to_owned(),
                    )
                }
                Some(completed_at) => {
                    if has_undated_completion {
                        judged.completed_also_undated_count =
                            judged.completed_also_undated_count.saturating_add(1);
                        judged.oldest_also_undated_completion_at = Some(
                            judged
                                .oldest_also_undated_completion_at
                                .map_or(completed_at, |oldest| oldest.min(completed_at)),
                        );
                    } else {
                        judged.completed_only_dated_count =
                            judged.completed_only_dated_count.saturating_add(1);
                        judged.oldest_dated_completion_at = Some(
                            judged
                                .oldest_dated_completion_at
                                .map_or(completed_at, |oldest| oldest.min(completed_at)),
                        );
                    }
                    match window {
                        None => (
                            Standing::NotDecided,
                            rep,
                            "Has a completed KnowBe4 training enrolment, waiting for trainingWindowDays to be set."
                                .to_owned(),
                        ),
                        Some(w) if inputs.observed_at.signed_duration_since(completed_at) <= w => (
                            Standing::Completed,
                            rep,
                            "Completed security awareness training within the configured window."
                                .to_owned(),
                        ),
                        Some(_) if has_undated_completion => (
                            Standing::CompletionDateUnknown,
                            rep,
                            "Dated completion is outside the window, and another completed enrolment has no usable completion_date."
                                .to_owned(),
                        ),
                        Some(_) => (
                            Standing::Incomplete,
                            rep,
                            "Newest completed KnowBe4 training enrolment is older than trainingWindowDays."
                                .to_owned(),
                        ),
                    }
                }
            }
        } else {
            let base_failure = if matched_enrollments.is_empty() {
                Standing::NotEnrolled
            } else {
                Standing::Incomplete
            };
            let rep = pick_newest_enrollment(&active_incomplete, false);
            let archived_note = if active_user.is_none() && archived_match.is_some() {
                " (matched only an archived KnowBe4 user)"
            } else {
                ""
            };
            match person.start_date {
                None => {
                    judged.missing_no_start = judged.missing_no_start.saturating_add(1);
                    let reason = if base_failure == Standing::NotEnrolled {
                        format!(
                            "No KnowBe4 training enrolment found{archived_note} and HR roster has no start date for onboarding grace."
                        )
                    } else {
                        "No completed KnowBe4 training enrolment yet and HR roster has no start date for onboarding grace."
                            .to_owned()
                    };
                    (base_failure, rep, reason)
                }
                Some(start) => {
                    judged.missing_with_start_count =
                        judged.missing_with_start_count.saturating_add(1);
                    judged.oldest_missing_start_date = Some(
                        judged
                            .oldest_missing_start_date
                            .map_or(start, |oldest| oldest.min(start)),
                    );
                    match grace {
                        Some(g) if past_grace(start, g, today) => {
                            let reason = if base_failure == Standing::NotEnrolled {
                                format!(
                                    "No KnowBe4 training enrolment found{archived_note} and onboarding grace has passed."
                                )
                            } else {
                                "Training enrolment is still incomplete and onboarding grace has passed."
                                    .to_owned()
                            };
                            (base_failure, rep, reason)
                        }
                        Some(_) => (
                            Standing::WithinOnboardingGrace,
                            rep,
                            format!(
                                "No completed training yet{archived_note}, but within onboardingGraceDays of HR start date."
                            ),
                        ),
                        None if past_grace(start, 0, today) => (
                            Standing::NotDecided,
                            rep,
                            format!(
                                "No completed training yet{archived_note}; waiting for onboardingGraceDays to be set."
                            ),
                        ),
                        None => (
                            Standing::WithinOnboardingGrace,
                            rep,
                            format!(
                                "No completed training yet{archived_note}, and HR start date is today or in the future."
                            ),
                        ),
                    }
                }
            }
        };

        if let Some(enrollment) = representative {
            representative_by_person.insert(
                person.id.clone(),
                RepresentativeEnrollment {
                    enrollment_id: enrollment.enrollment_id,
                    enrollment_date: enrollment.enrollment_date,
                    start_date: enrollment.start_date,
                },
            );
        }

        if active_user.is_none() && matched_enrollments.is_empty() {
            unmatched_roster_people.push(UnmatchedRosterPerson {
                roster_person_id: person.id.clone(),
                work_email: person.work_email.clone(),
                department: person.department.clone(),
                start_date: person.start_date,
                archived_knowbe4_user_id: archived_match.map(|user| user.id),
                standing,
            });
        }

        people_results.push(PersonRecord {
            roster_person_id: person.id.clone(),
            work_email: person.work_email.clone(),
            department: person.department.clone(),
            start_date: person.start_date,
            knowbe4_user_id,
            knowbe4_status,
            campaign_name: representative
                .and_then(|enrollment| resolved_campaign_name(enrollment, &campaigns_by_id)),
            module_name: representative.and_then(|enrollment| enrollment.module_name.clone()),
            enrollment_status: representative.and_then(|enrollment| enrollment.status.clone()),
            latest_completion_at: newest_dated_completion,
            enrollment_count: matched_enrollments.len().try_into().unwrap_or(u32::MAX),
            standing,
            reason,
        });
    }

    people_results.sort_by(|a, b| {
        (
            a.standing.observation_order(),
            &a.work_email,
            &a.roster_person_id,
        )
            .cmp(&(
                b.standing.observation_order(),
                &b.work_email,
                &b.roster_person_id,
            ))
    });
    unmatched_roster_people.sort_by(|a, b| {
        (&a.work_email, &a.roster_person_id).cmp(&(&b.work_email, &b.roster_person_id))
    });

    let conflict_emails: BTreeSet<String> = recorded
        .roster
        .conflicts
        .iter()
        .filter_map(|conflict| normalized_text(Some(conflict.work_email.as_str())))
        .collect();
    let mut unmatched_knowbe4_users: Vec<UnmatchedKnowBe4User> = active_users
        .into_iter()
        .filter(|user| {
            user_addresses(user).iter().all(|address| {
                !active_hr_emails.contains(address) && !conflict_emails.contains(address)
            })
        })
        .map(|user| {
            let mut non_active_statuses: BTreeSet<hr_roster::Status> = BTreeSet::new();
            for address in user_addresses(user) {
                if let Some(statuses) = all_hr_statuses_by_email.get(&address) {
                    for status in statuses {
                        if *status != hr_roster::Status::Active {
                            non_active_statuses.insert(*status);
                        }
                    }
                }
            }
            let hr_roster_status = if non_active_statuses.contains(&hr_roster::Status::Leaver) {
                Some(hr_roster::Status::Leaver)
            } else if non_active_statuses.contains(&hr_roster::Status::NotStarted) {
                Some(hr_roster::Status::NotStarted)
            } else if non_active_statuses.contains(&hr_roster::Status::Other) {
                Some(hr_roster::Status::Other)
            } else {
                None
            };
            UnmatchedKnowBe4User {
                user_id: user.id,
                email: user.email.clone(),
                status: user.status.clone(),
                department: user.department.clone(),
                hr_roster_status,
            }
        })
        .collect();
    unmatched_knowbe4_users.sort_by(|a, b| (&a.email, a.user_id).cmp(&(&b.email, b.user_id)));

    let count = |pred: fn(Standing) -> bool| -> u32 {
        people_results
            .iter()
            .filter(|person| pred(person.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let completed = count(|standing| standing == Standing::Completed);
    let within_onboarding_grace = count(|standing| standing == Standing::WithinOnboardingGrace);
    let overdue = count(|standing| standing == Standing::Overdue);
    let incomplete = count(|standing| standing == Standing::Incomplete);
    let not_enrolled = count(|standing| standing == Standing::NotEnrolled);
    let undecided = count(Standing::is_undecided).saturating_add(roster_conflicts);
    let excluded = count(|standing| standing == Standing::Excluded);
    let in_scope = completed
        .saturating_add(within_onboarding_grace)
        .saturating_add(overdue)
        .saturating_add(incomplete)
        .saturating_add(not_enrolled)
        .saturating_add(undecided);

    let (contract_outcome, missing_keys) = judged
        .decision(parameters, inputs.observed_at)
        .unwrap_or((ContractOutcome::InsufficientEvidence, Vec::new()));
    let outcome = Outcome::from_contract(contract_outcome);
    let missing_parameters: Vec<String> = missing_keys.into_iter().map(str::to_owned).collect();

    let mut coverage = Coverage::complete();
    if outcome == Outcome::InsufficientEvidence && !missing_parameters.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }

    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            source_error: None,
            anonymized_console: false,
            account_name: inputs.account.as_ref().and_then(|acc| acc.name.clone()),
            subscription_level: inputs
                .account
                .as_ref()
                .and_then(|acc| acc.subscription_level.clone()),
            roster_source,
            roster_complete,
            campaigns_observed: campaign_counts.observed,
            cancelled_campaigns_ignored: campaign_counts.cancelled_ignored,
            in_scope,
            completed,
            within_onboarding_grace,
            overdue,
            incomplete,
            not_enrolled,
            undecided,
            excluded,
            people: people_results,
            unmatched_roster_people,
            unmatched_knowbe4_users,
        },
        judged,
        representative_by_person,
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

fn judge_training(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let excluded_allowed = matches!(
        judged
            .settings
            .get(EXCLUDED_EMAILS.key)
            .map(|setting| &setting.state),
        Some(SettingState::Operator { .. })
    );
    if inputs.excluded > 0 && !excluded_allowed {
        return None;
    }
    inputs.outcome(
        &Parameters::from_settings(&judged.settings),
        judged.finished_at,
    )
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|name| match name.as_str() {
            TRAINING_WINDOW_DAYS_PARAMETER => Some(TRAINING_WINDOW_DAYS.key),
            ONBOARDING_GRACE_DAYS_PARAMETER => Some(ONBOARDING_GRACE_DAYS.key),
            EXCLUDED_EMAILS_PARAMETER => Some(EXCLUDED_EMAILS.key),
            _ => None,
        })
        .collect()
}

fn day(value: Option<NaiveDate>) -> String {
    value.map_or_else(
        || "none".to_owned(),
        |value| value.format("%-d %b %Y").to_string(),
    )
}

fn person_observation(
    person: &PersonRecord,
    hr_source: Option<&str>,
    rep: Option<RepresentativeEnrollment>,
    observed_at: DateTime<Utc>,
) -> Observation {
    let identifier = person
        .work_email
        .as_deref()
        .filter(|email| !email.trim().is_empty())
        .unwrap_or(&person.roster_person_id);
    let kb4 = match (person.knowbe4_user_id, person.knowbe4_status.as_deref()) {
        (Some(id), Some(status)) => format!("KnowBe4 user {id} ({status})"),
        (Some(id), None) => format!("KnowBe4 user {id}"),
        _ => "no KnowBe4 user".to_owned(),
    };
    let enrollment_summary = match rep {
        Some(rep) => format!(
            "enrolment {} (enrolled {}, started {})",
            rep.enrollment_id,
            format_when(rep.enrollment_date, "none"),
            format_when(rep.start_date, "none"),
        ),
        None => "enrolment none".to_owned(),
    };
    Observation {
        key: format!("person-{}", person.roster_person_id),
        label: format!("Person {identifier}"),
        detail: format!(
            "HR start {}; matched {kb4}; {enrollment_summary}; campaign {}; module {}; status {}; latest completion {}; {} enrolments. {}",
            day(person.start_date),
            person.campaign_name.as_deref().unwrap_or("none"),
            person.module_name.as_deref().unwrap_or("none"),
            person.enrollment_status.as_deref().unwrap_or("none"),
            format_when(person.latest_completion_at, "none"),
            person.enrollment_count,
            person.reason,
        ),
        source: match hr_source {
            Some(hr) => format!("{SOURCE}; {hr} person {}", person.roster_person_id),
            None => format!("{SOURCE}, HR person {}", person.roster_person_id),
        },
        observed_at,
    }
}

fn unmatched_knowbe4_user_observation(
    user: &UnmatchedKnowBe4User,
    observed_at: DateTime<Utc>,
) -> Observation {
    let fallback_id = user.user_id.to_string();
    let identifier = user
        .email
        .as_deref()
        .filter(|email| !email.trim().is_empty())
        .unwrap_or(&fallback_id);
    let hr_status = match user.hr_roster_status {
        Some(hr_roster::Status::Leaver) => "leaver",
        Some(hr_roster::Status::NotStarted) => "not started",
        Some(hr_roster::Status::Other) => "other",
        Some(hr_roster::Status::Active) => "active",
        None => "not on HR roster",
    };
    Observation {
        key: format!("unmatched-knowbe4-user-{}", user.user_id),
        label: format!("Unmatched KnowBe4 user {identifier}"),
        detail: format!(
            "KnowBe4 user {} (status {}; department {}); HR roster status: {}. Active in KnowBe4 without a matching active HR roster person.",
            user.user_id,
            user.status.as_deref().unwrap_or("unknown"),
            user.department.as_deref().unwrap_or("none"),
            hr_status,
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

fn source_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "KnowBe4 refused the Reporting API Bearer token (HTTP 401) or the key file could not be read."
        }
        SourceError::AccessDenied => {
            "KnowBe4 refused access to the Reporting API endpoint (HTTP 403)."
        }
        SourceError::OutOfLicence => {
            "The KnowBe4 account plan does not include the Reporting API (requires Platinum, Diamond, SAT Foundation, or SAT Advanced)."
        }
        SourceError::RateLimited => {
            "KnowBe4 returned HTTP 429 beyond the retry budget, so training records could not be read in full."
        }
        SourceError::PaginationGap => {
            "KnowBe4 cursor pagination stopped early, repeated a cursor, returned a cross-origin or invalid Link header, or returned a full page without a next cursor."
        }
        SourceError::Unavailable => {
            "KnowBe4 could not be reached or returned an error status, so training records could not be read."
        }
        SourceError::InvalidResponse => "KnowBe4 returned an unreadable JSON response.",
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

fn failing_resources(assessment: &Assessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.undecided != 0
    {
        return None;
    }

    assessment
        .people
        .iter()
        .filter(|person| {
            matches!(
                person.standing,
                Standing::Overdue | Standing::Incomplete | Standing::NotEnrolled
            )
        })
        .map(|person| {
            // An unmatched roster person must never be accepted via another user's ID.
            let id = person.knowbe4_user_id.filter(|id| *id > 0)?;
            Some(FailingResource::new(
                format!("user/{id}"),
                format!("User {id}"),
            ))
        })
        .collect()
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, and `.with_blocking_settings(...)` on ALL runs (including errors and
/// missing/incomplete rosters) and binary-searching listed person observations to guarantee the
/// export fits within `portable::MAX_BYTES` (64 KiB).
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
    let (_, judged_inputs, representative_by_person) = evaluate_detailed(inputs, &parameters);
    let resources = failing_resources(assessment);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);

    let roster_conflicts = inputs
        .roster
        .as_ref()
        .filter(|recorded| recorded.roster.complete)
        .map_or(0, |recorded| recorded.roster.conflicts.len());

    let summary_detail = if let Some(error) = inputs.source_error {
        source_error_detail(error).to_owned()
    } else if !inputs.hr_roster_conflicts.is_empty() {
        hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts)
    } else if inputs.roster.is_none() {
        "No HR connector has recorded a people roster for this workspace yet, so active people cannot be judged."
            .to_owned()
    } else if !assessment.roster_complete {
        if let Some(recorded) = inputs
            .roster
            .as_ref()
            .filter(|recorded| recorded.roster.sources.len() >= 2)
        {
            hr_roster::incomplete_roster_detail(&recorded.as_recorded())
        } else {
            format!(
                "The latest HR people roster from {} is incomplete, so active people cannot be judged.",
                assessment
                    .roster_source
                    .as_deref()
                    .unwrap_or("the HR connector")
            )
        }
    } else if assessment.anonymized_console {
        "KnowBe4 returned anonymized or unidentifiable user or enrolment records, so population completeness cannot be verified."
            .to_owned()
    } else if assessment.in_scope == 0 {
        format!(
            "No active people are in scope ({} excluded), so training completion cannot pass.",
            assessment.excluded
        )
    } else if assessment.people.is_empty() && roster_conflicts > 0 {
        format!(
            "{roster_conflicts} conflicting HR {} across connected HR sources; training completion cannot be decided until the HR conflicts are resolved.",
            if roster_conflicts == 1 {
                "record"
            } else {
                "records"
            },
        )
    } else if roster_conflicts == 0 {
        format!(
            "{} of {} active people in scope completed training in the window; {} within onboarding grace, {} overdue, {} incomplete, {} not enrolled, {} undecided, {} excluded.",
            assessment.completed,
            assessment.in_scope,
            assessment.within_onboarding_grace,
            assessment.overdue,
            assessment.incomplete,
            assessment.not_enrolled,
            assessment.undecided,
            assessment.excluded,
        )
    } else {
        format!(
            "{} of {} active people in scope completed training in the window; {} within onboarding grace, {} overdue, {} incomplete, {} not enrolled, {} undecided, {} excluded. Conflicting HR records: {roster_conflicts}.",
            assessment.completed,
            assessment.in_scope,
            assessment.within_onboarding_grace,
            assessment.overdue,
            assessment.incomplete,
            assessment.not_enrolled,
            assessment.undecided,
            assessment.excluded,
        )
    };

    let mut facts = vec![Observation {
        key: "people".to_owned(),
        label: "Active people".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if let Some(account) = &inputs.account {
        facts.push(Observation {
            key: "account".to_owned(),
            label: "KnowBe4 account".to_owned(),
            detail: format!(
                "Account {}; subscription {}; {} training campaigns observed ({} cancelled ignored).",
                account.name.as_deref().unwrap_or("unknown"),
                account.subscription_level.as_deref().unwrap_or("unknown"),
                assessment.campaigns_observed,
                assessment.cancelled_campaigns_ignored,
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if inputs.source_error.is_none() && !inputs.hr_roster_conflicts.is_empty() {
        facts.push(Observation {
            key: "evidence-gap-roster".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts),
            source: "Open Compliance people roster".to_owned(),
            observed_at: finished_at,
        });
    }

    if let Some(recorded) = &inputs.roster {
        let source = recorded.roster.source_label(recorded.provider);
        let detail = if recorded.roster.complete {
            if recorded.roster.conflicts.is_empty() {
                format!(
                    "Read from {source} on {}: {} people recorded.",
                    recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                    recorded.roster.people.len(),
                )
            } else {
                let conflicts = recorded.roster.conflicts.len();
                format!(
                    "Read from {source} on {}: {} people recorded, and {conflicts} conflicting HR {}.",
                    recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                    recorded.roster.people.len(),
                    if conflicts == 1 { "record" } else { "records" },
                )
            }
        } else if recorded.roster.sources.len() >= 2 {
            let incomplete = hr_roster::format_provider_names(
                &recorded.roster.incomplete_providers(recorded.provider),
            );
            format!(
                "Read from {source} on {}, not in full (incomplete: {incomplete}).",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            )
        } else {
            format!(
                "Read from {source} on {}, not in full.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            )
        };
        facts.push(Observation {
            key: "roster".to_owned(),
            label: "People roster".to_owned(),
            detail,
            source: format!("{source} people roster"),
            observed_at: finished_at,
        });
    }

    for name in &assessment.missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    if !assessment.unmatched_knowbe4_users.is_empty() {
        let unmatched_kb4_count = assessment.unmatched_knowbe4_users.len();
        let unmatched_hr_count = assessment.unmatched_roster_people.len();
        facts.push(Observation {
            key: "unmatched-knowbe4-users".to_owned(),
            label: "Unmatched KnowBe4 users".to_owned(),
            detail: format!(
                "{unmatched_kb4_count} active KnowBe4 {} did not match an active HR roster person ({unmatched_hr_count} unmatched HR roster {}).",
                if unmatched_kb4_count == 1 { "user" } else { "users" },
                if unmatched_hr_count == 1 { "person" } else { "people" },
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let person_sources: BTreeMap<&str, String> = inputs
        .roster
        .as_ref()
        .filter(|recorded| !recorded.roster.sources.is_empty())
        .map(|recorded| {
            recorded
                .roster
                .people
                .iter()
                .map(|person| (person.id.as_str(), person.source_label(recorded.provider)))
                .collect()
        })
        .unwrap_or_default();

    let conflict_facts: Vec<Observation> = if inputs.source_error.is_none()
        && inputs.hr_roster_conflicts.is_empty()
        && assessment.roster_complete
        && !assessment.anonymized_console
    {
        inputs
            .roster
            .as_ref()
            .map(|recorded| {
                hr_roster::conflict_observations(&recorded.roster.conflicts, finished_at)
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    enum ListedItem<'a> {
        Person(&'a PersonRecord),
        Conflict(&'a Observation),
        UnmatchedKnowBe4User(&'a UnmatchedKnowBe4User),
    }

    let mut listed: Vec<ListedItem<'_>> = Vec::with_capacity(
        assessment.people.len() + conflict_facts.len() + assessment.unmatched_knowbe4_users.len(),
    );
    listed.extend(
        assessment
            .people
            .iter()
            .filter(|person| person.standing.observation_order() == 0)
            .map(ListedItem::Person),
    );
    listed.extend(conflict_facts.iter().map(ListedItem::Conflict));
    listed.extend(
        assessment
            .people
            .iter()
            .filter(|person| person.standing.observation_order() == 1)
            .map(ListedItem::Person),
    );
    listed.extend(
        assessment
            .unmatched_knowbe4_users
            .iter()
            .map(ListedItem::UnmatchedKnowBe4User),
    );
    listed.extend(
        assessment
            .people
            .iter()
            .filter(|person| person.standing.observation_order() >= 2)
            .map(ListedItem::Person),
    );

    let description = if inputs.source_error.is_some()
        || !assessment.roster_complete
        || assessment.anonymized_console
    {
        "KnowBe4 security awareness training completion could not be judged because KnowBe4 records or the HR people roster were incomplete or unidentifiable."
            .to_owned()
    } else {
        format!(
            "KnowBe4 security awareness training completion of the {} active people in scope.",
            assessment.in_scope
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(listed[..kept].iter().map(|item| {
            match item {
                ListedItem::Person(person) => person_observation(
                    person,
                    person_sources
                        .get(person.roster_person_id.as_str())
                        .map(String::as_str),
                    representative_by_person
                        .get(&person.roster_person_id)
                        .copied(),
                    finished_at,
                ),
                ListedItem::Conflict(obs) => (*obs).clone(),
                ListedItem::UnmatchedKnowBe4User(user) => {
                    unmatched_knowbe4_user_observation(user, finished_at)
                }
            }
        }));
        if kept < listed.len() {
            let mut omitted_people = 0usize;
            let mut omitted_conflicts = 0usize;
            let mut omitted_unmatched = 0usize;
            for item in &listed[kept..] {
                match item {
                    ListedItem::Person(_) => omitted_people += 1,
                    ListedItem::Conflict(_) => omitted_conflicts += 1,
                    ListedItem::UnmatchedKnowBe4User(_) => omitted_unmatched += 1,
                }
            }
            if omitted_conflicts > 0 {
                observations.push(unlisted_conflicts_fact(omitted_conflicts, finished_at));
            }
            if omitted_people > 0 {
                observations.push(Observation {
                    key: "people-not-listed".to_owned(),
                    label: "Not listed".to_owned(),
                    detail: format!(
                        "{omitted_people} more people are counted above and not listed here; the run's receipt holds each of them."
                    ),
                    source: SOURCE.to_owned(),
                    observed_at: finished_at,
                });
            }
            if omitted_unmatched > 0 {
                observations.push(Observation {
                    key: "unmatched-knowbe4-users-not-listed".to_owned(),
                    label: "Unmatched KnowBe4 users not listed".to_owned(),
                    detail: format!(
                        "{omitted_unmatched} more unmatched KnowBe4 {} counted above and not listed here; the run's receipt holds each of them.",
                        if omitted_unmatched == 1 { "user is" } else { "users are" },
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
                        "account".to_owned(),
                        "hr_roster".to_owned(),
                        "training_campaigns".to_owned(),
                        "training_enrollments".to_owned(),
                        "users".to_owned(),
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
            description.clone(),
        )
        .with_failing_resources(resources.clone())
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

/// Stored record of one run: rule version, full inputs (including the HR roster snapshot),
/// parameters used, and full assessment including per-person evidence and unmatched lists on both
/// sides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Knowbe4Receipt)]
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

    /// Recomputes the assessment offline from the stored inputs under `settings` without network
    /// or database calls.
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
