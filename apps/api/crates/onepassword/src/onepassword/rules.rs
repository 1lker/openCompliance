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
use open_compliance_core::{
    canonical_json::sha256_hex,
    limits::{EMAIL_MAX, EXTERNAL_CODE_MAX},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Failure, mfa};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        health::{HealthChange, HealthState},
        leavers,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    hr_roster::{self, MatchKey, Status as HrStatus},
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

pub use super::mfa::{
    CATALOG_MFA, MFA_JUDGE, MFA_PARAMETERS, MFA_RULE, MFA_RULE_ID, MFA_RULE_VERSION,
    MfaAccountResult, MfaAccountStanding, MfaAssessment, MfaJudgedInputs, MfaParameters,
    PARAMETER_INPUTS, SSO_ENFORCED, SSO_ENFORCED_PARAMETER, assess_mfa, evaluate_mfa, mfa_result,
};

/// Narrowest 1Password scope required to list active and suspended users.
pub const USERS_SCOPE: &str = "users.view";
/// Narrowest 1Password scope required to read 120-day MFA and sign-in audit event metadata.
pub(crate) const AUDIT_EVENTS_SCOPE: &str = "audit-events.view";
/// Every scope the connector reads with; read-only only.
pub const SCOPES: [&str; 2] = [USERS_SCOPE, AUDIT_EVENTS_SCOPE];

pub const RULE_ID: &str = "onepassword-enrolment-and-leavers";
pub const RULE_VERSION_V1: &str = "onepassword-enrolment-and-leavers@1";
pub const RULE_VERSION: &str = "onepassword-enrolment-and-leavers@2";
pub const SOURCE: &str = "1Password API";
pub const COLLECTOR_VERSION: &str = "onepassword-collector@1";
pub const LOOKBACK_DAYS: u32 = 120;

/// Maximum length of an email local part (RFC 5321).
const EMAIL_LOCAL_MAX: usize = 64;

/// CamelCase parameter names reported in `missing_parameters` and observations.
pub(crate) const LEAVER_GRACE_DAYS_PARAMETER: &str = "leaverGraceDays";
pub const APPROVED_UNMATCHED_ACCOUNTS_PARAMETER: &str = "approvedUnmatchedAccounts";

/// Historical `@1` identity kept for offline replay of recorded `@1` checks.
pub const RULE_V1: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION_V1,
    provider: Provider::Onepassword,
    permissions: &SCOPES,
    check_prefix: "onepassword-enrolment-and-leavers",
    record_addressed: true,
    title: "1Password workforce enrolment and leaver suspension",
    statement: "Every active person on the workspace's HR people roster must hold an ACTIVE 1Password vault account, and every leaver past the operator's grace period must be SUSPENDED or absent, supported by complete 1Password user and 120-day MFA and sign-in audit event metadata.",
};

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Onepassword,
    permissions: &SCOPES,
    check_prefix: "onepassword-enrolment-and-leavers",
    record_addressed: true,
    title: "1Password workforce enrolment and leaver suspension",
    statement: "Every active person on the workspace's HR people roster must hold an ACTIVE 1Password vault account, every leaver past the operator's grace period must be SUSPENDED or absent, and every active 1Password account with no HR roster match must be approved by the operator, supported by complete 1Password user and 120-day MFA and sign-in audit event metadata.",
};

/// All current 1Password rules.
pub const RULES: [RuleIdentity; 2] = [RULE, MFA_RULE];

/// Historical 1Password rule versions retained for offline portable verification.
pub const V1_RULES: [RuleIdentity; 1] = [RULE_V1];

pub const CATALOG_ENROLMENT: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Every active person and leaver on the workspace's recorded HR people roster and every 1Password user account and 120-day MFA and sign-in audit event stream of one 1Password Business or Enterprise account.",
    how_to_fix: "Enrol every active person in 1Password and ensure their account is ACTIVE, suspend or remove every leaver's 1Password account within the grace period, and suspend, remove, or approve any active 1Password account that does not match an HR roster person in Approved unmatched accounts. When evidence is insufficient, grant the 1Password OAuth app users.view and audit-events.view (note that the Users API is not supported on accounts with SCIM automated provisioning), choose a source of people (People, Source) that is read in full, configure Leaver grace days and Approved unmatched accounts in this test's Settings section, and run the check again.",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Matches active HR people, leavers, and unmatched 1Password accounts against 1Password users and audit metadata. Reads active and suspended users from GET /v1/accounts/{account}/users and 120-day MFA and sign-in event metadata from GET /v3/accounts/{account}/audit-events without reading or storing vault item contents or secrets, joins normalized work emails against the workspace's latest HR people roster, and checks active unmatched 1Password accounts against Approved unmatched accounts.",
            passes_when: "Both the 1Password user listing (non-empty) and 120-day audit events were read in full alongside a complete HR people roster, every active person holds an ACTIVE 1Password account, every leaver past the grace period is SUSPENDED or absent, every ACTIVE 1Password account with no HR roster match is listed in Approved unmatched accounts, no person or unmatched account is undecided, and at least one active person or leaver was judged as enrolled or satisfied.",
            fails_when: "Both 1Password endpoints and the HR roster were read in full and either an active person has no 1Password account or a SUSPENDED one, a leaver still holds an ACTIVE 1Password account after their HR end date plus Leaver grace days, or an ACTIVE 1Password account with no HR roster match is not listed in Approved unmatched accounts (once Approved unmatched accounts is set).",
            insufficient_when: "The 1Password OAuth app lacks users.view or audit-events.view, the account uses SCIM automated provisioning where the Users API is unsupported, authentication or pagination fails, 1Password returns zero users, no HR connector has recorded a complete people roster, there are zero active people and zero leavers (with no failing unmatched accounts), a person or unmatched account cannot be matched unambiguously or has an unknown state, an overdue active leaver awaits Leaver grace days, or an active unmatched 1Password account awaits Approved unmatched accounts.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: RULE_VERSION_V1,
            checks: "Matches active HR people and leavers against 1Password accounts and audit metadata. Reads active and suspended users from GET /v1/accounts/{account}/users and 120-day MFA and sign-in event metadata from GET /v3/accounts/{account}/audit-events without reading or storing vault item contents or secrets, then matches normalized work emails against the workspace's latest HR people roster.",
            passes_when: "Both the 1Password user listing (non-empty) and 120-day audit events were read in full alongside a complete HR people roster, every active person holds an ACTIVE 1Password account, every leaver past the grace period is SUSPENDED or absent, no person is undecided, and at least one active person or leaver was judged as enrolled or satisfied.",
            fails_when: "Both 1Password endpoints and the HR roster were read in full and either an active person has no 1Password account or a SUSPENDED one, or a leaver still holds an ACTIVE 1Password account after their HR end date plus Leaver grace days.",
            insufficient_when: "The 1Password OAuth app lacks users.view or audit-events.view, the account uses SCIM automated provisioning where the Users API is unsupported, authentication or pagination fails, 1Password returns zero users, no HR connector has recorded a complete people roster, there are zero active people and zero leavers, an active person or leaver cannot be matched unambiguously or has an unknown state, or an overdue active leaver awaits Leaver grace days.",
            ..RuleVersion::BASE
        },
    ],
};

/// All shipped 1Password catalog rules.
pub const CATALOG: [CatalogRule; 2] = [CATALOG_ENROLMENT, CATALOG_MFA];

fn valid_email(email: &str) -> bool {
    if email.is_empty()
        || email.len() > EMAIL_MAX
        || !email.is_ascii()
        || email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ':')
    {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > EMAIL_LOCAL_MAX
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Validates one `approved_unmatched_accounts` entry: either an RFC 5321 email address or a
/// 1Password user ID (`1..=64` ASCII alphanumeric, `-`, or `_` characters). Never matches display
/// names.
pub(crate) fn valid_unmatched_account_identifier(value: &str) -> bool {
    if value.is_empty()
        || !value.is_ascii()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ':')
    {
        return false;
    }
    if value.contains('@') {
        valid_email(value)
    } else {
        value.len() <= EXTERNAL_CODE_MAX
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    }
}

/// Whole number of days after a leaver's HR end date before an active 1Password account fails this
/// check. Starts unset.
pub const LEAVER_GRACE_DAYS: Parameter = leavers::grace_days_parameter(
    "Whole number of days after a leaver's HR end date before an active 1Password account fails this check.",
);

/// 1Password account emails or user IDs approved to hold active access without matching a person
/// on the HR people roster. Starts unset.
pub const APPROVED_UNMATCHED_ACCOUNTS: Parameter = Parameter {
    key: "approved_unmatched_accounts",
    label: "Approved unmatched accounts",
    description: "1Password account emails or user IDs approved to hold active access without matching a person on the HR people roster (for example break-glass or service accounts).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_unmatched_account_identifier,
    name_hint: "1Password email or user ID",
    ignore_case: true,
};

const PARAMETERS_V1: &[Parameter] = &[LEAVER_GRACE_DAYS];

/// Operator parameters of [`RULE`] (`onepassword-enrolment-and-leavers@2`).
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[LEAVER_GRACE_DAYS, APPROVED_UNMATCHED_ACCOUNTS],
};

/// All operator parameter groups for the 1Password connector.
pub const ALL_PARAMETERS: [RuleParameters; 2] = [PARAMETERS, MFA_PARAMETERS];

/// Offline replay judge for historical [`RULE_V1`] (`onepassword-enrolment-and-leavers@1`).
pub const JUDGE_V1: Judge = Judge {
    rule_id: RULE_V1.id,
    rule_version: RULE_V1.version,
    judge: judge_enrolment_and_leavers_v1,
};

/// Offline replay judge for [`RULE`] (`onepassword-enrolment-and-leavers@2`).
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_enrolment_and_leavers_v2,
};

/// All offline replay judges for 1Password rules (current and historical).
pub const JUDGES: [Judge; 3] = [JUDGE, JUDGE_V1, MFA_JUDGE];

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
    /// A 1Password response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

/// Maps a 1Password API error to a contract [`CoverageReason`].
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::ScimUnsupported
        | SourceError::AccountMismatch
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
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
                        | SourceError::ResponseTooLarge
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

/// Operator settings resolved for [`PARAMETERS`]. Both parameters start unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordParameters)]
pub struct Parameters {
    /// Whole days after a leaver's HR end date before an active 1Password account fails; null while unset.
    #[schema(required = true)]
    pub leaver_grace_days: Option<u32>,
    /// Approved unmatched 1Password account emails or user IDs (normalized lowercase); null while
    /// unset, empty array when operator confirmed none.
    #[serde(default)]
    #[schema(required = true)]
    pub approved_unmatched_accounts: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let approved_unmatched_accounts =
            settings
                .names(APPROVED_UNMATCHED_ACCOUNTS.key)
                .map(|names| {
                    names
                        .into_iter()
                        .map(|name| name.trim().to_ascii_lowercase())
                        .filter(|name| !name.is_empty())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect()
                });
        Self {
            leaver_grace_days: leavers::grace_days(settings),
            approved_unmatched_accounts,
        }
    }

    pub(crate) fn approved_unmatched_set(&self) -> Option<BTreeSet<String>> {
        self.approved_unmatched_accounts.as_ref().map(|names| {
            names
                .iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect()
        })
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

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// Per-user 120-day MFA disable and re-enrolment state derived from Events API v3.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserMfaEventState {
    #[serde(default)]
    pub disable_count: u64,
    #[serde(default)]
    pub last_disable_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub disable_without_time: bool,
    #[serde(default)]
    pub create_count: u64,
    #[serde(default)]
    pub last_create_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub create_without_time: bool,
}

impl UserMfaEventState {
    pub fn merge(&self, other: &Self) -> Self {
        Self {
            disable_count: self.disable_count.saturating_add(other.disable_count),
            last_disable_at: match (self.last_disable_at, other.last_disable_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            disable_without_time: self.disable_without_time || other.disable_without_time,
            create_count: self.create_count.saturating_add(other.create_count),
            last_create_at: match (self.last_create_at, other.last_create_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            create_without_time: self.create_without_time || other.create_without_time,
        }
    }
}

/// Aggregated 120-day sign-in and MFA audit event metadata stored in the run receipt.
/// Disjointly indexed: events with a non-empty user ID go into `by_user_id` /
/// `mfa_state_by_user_id`; events without a user ID go into `by_email` / `mfa_state_by_email`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEventsSummary {
    pub events_scanned: u64,
    pub mfa_events_total: u64,
    pub sign_in_events_total: u64,
    pub account_mfa_disabled_events: u64,
    pub by_user_id: BTreeMap<String, UserEventMetadata>,
    pub by_email: BTreeMap<String, UserEventMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_account_mfa_disable_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub account_mfa_disable_without_time: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unattributed_user_mfa_disable_events: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mfa_state_by_user_id: BTreeMap<String, UserMfaEventState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mfa_state_by_email: BTreeMap<String, UserMfaEventState>,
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

    /// Merges disjointly indexed per-user MFA disable/create event state for `user`.
    ///
    /// Never synthesizes disable state from `by_user_id` / `by_email` when `mfa_state_by_*` is
    /// empty: `UserEventMetadata` also records failed/denied MFA attempts and other MFA actions
    /// (`user.mfa.update`), and historical `@1` receipts predate `onepassword-mfa-not-disabled@1`.
    pub fn mfa_state_for_user(&self, user: &User) -> UserMfaEventState {
        let by_id = self.mfa_state_by_user_id.get(user.id.trim());
        let norm_email = leavers::normalize_email(&user.email);
        let by_email = (!norm_email.is_empty())
            .then(|| self.mfa_state_by_email.get(&norm_email))
            .flatten();
        match (by_id, by_email) {
            (Some(a), Some(b)) => a.merge(b),
            (Some(a), None) => a.clone(),
            (None, Some(b)) => b.clone(),
            (None, None) => UserMfaEventState::default(),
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
    NotApplicable,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::NotApplicable => ContractOutcome::NotApplicable,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::NotApplicable => Self::NotApplicable,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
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

/// What `@2` established for an unmatched 1Password account (no HR roster email match).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordUnmatchedStanding)]
pub enum UnmatchedStanding {
    /// ACTIVE unmatched account listed in `approved_unmatched_accounts`.
    Approved,
    /// ACTIVE unmatched account not listed in `approved_unmatched_accounts` (fails the check).
    UnapprovedActive,
    /// ACTIVE unmatched account waiting for `approved_unmatched_accounts` to be set.
    ApprovalNotSet,
    /// SUSPENDED unmatched account (holds no active access; does not fail).
    Suspended,
    /// Unmatched account with an unknown vault state (undecided).
    VaultStateUnknown,
    /// Recorded by historical `@1` runs where unmatched accounts were visibility-only.
    #[default]
    RecordedOnly,
}

impl UnmatchedStanding {
    fn observation_priority(self) -> u8 {
        match self {
            Self::UnapprovedActive => 0,
            Self::ApprovalNotSet | Self::VaultStateUnknown => 1,
            Self::Approved => 2,
            Self::Suspended | Self::RecordedOnly => 3,
        }
    }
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
    #[serde(default)]
    pub standing: UnmatchedStanding,
    #[serde(default)]
    pub reason: String,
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
    #[serde(default)]
    pub unmatched_active_approved: u32,
    #[serde(default)]
    pub unmatched_active_unapproved: u32,
    #[serde(default)]
    pub unmatched_waiting_approval: u32,
    pub people: Vec<PersonResult>,
    pub unmatched_accounts: Vec<UnmatchedAccount>,
}

/// Compact judged summary for historical `@1` checks (`onepassword-enrolment-and-leavers@1`).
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

    /// Recomputes the `@1` contract outcome using exact verdict precedence.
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

/// Normalized identifiers of one active unmatched 1Password account for offline `@2` replay.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnmatchedActiveKey {
    pub user_id: String,
    pub email: String,
}

fn is_normalized_nonempty(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value == value.to_ascii_lowercase()
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn is_normalized_optional(value: &str) -> bool {
    value.is_empty() || is_normalized_nonempty(value)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn strictly_sorted_unique<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

/// Canonical SHA-256 hex digest of `approved_unmatched_accounts` used to guard compacted overflow
/// counts against settings tampering during offline replay.
fn approved_unmatched_digest(approved: Option<&[String]>) -> String {
    let payload = match approved {
        None => "unset".to_owned(),
        Some(names) => {
            let normalized: Vec<String> = names
                .iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            format!("set:{}", normalized.join("\n"))
        }
    };
    sha256_hex(payload.as_bytes())
}

/// Compact judged summary attached to `@2` [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputsV2 {
    pub judged: bool,
    pub active_enrolled: u32,
    pub active_missing_or_suspended: u32,
    pub leaver_satisfied: u32,
    pub leaver_within_grace_or_active: BTreeMap<NaiveDate, u32>,
    pub undecided: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmatched_active: Vec<UnmatchedActiveKey>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub omitted_unmatched_approved: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub omitted_unmatched_unapproved: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub omitted_unmatched_waiting: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted_settings_digest: Option<String>,
}

impl JudgedInputsV2 {
    fn has_omitted(&self) -> bool {
        self.omitted_unmatched_approved > 0
            || self.omitted_unmatched_unapproved > 0
            || self.omitted_unmatched_waiting > 0
    }

    /// Enforces structural consistency, normalization, digest presence, and overflow safety using
    /// checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.active_enrolled == 0
                && self.active_missing_or_suspended == 0
                && self.leaver_satisfied == 0
                && self.undecided == 0
                && self.leaver_within_grace_or_active.is_empty()
                && self.unmatched_active.is_empty()
                && !self.has_omitted()
                && self.omitted_settings_digest.is_none();
        }
        if !self
            .leaver_within_grace_or_active
            .values()
            .all(|&count| count > 0)
        {
            return false;
        }
        if !strictly_sorted_unique(&self.unmatched_active)
            || !self.unmatched_active.iter().all(|key| {
                is_normalized_nonempty(&key.user_id) && is_normalized_optional(&key.email)
            })
        {
            return false;
        }
        let digest_ok = if self.has_omitted() {
            self.omitted_settings_digest
                .as_deref()
                .is_some_and(is_sha256_hex)
        } else {
            self.omitted_settings_digest.is_none()
        };
        if !digest_ok {
            return false;
        }
        if self.omitted_unmatched_waiting > 0
            && (self.omitted_unmatched_approved > 0 || self.omitted_unmatched_unapproved > 0)
        {
            return false;
        }
        let Ok(unmatched_len) = u32::try_from(self.unmatched_active.len()) else {
            return false;
        };
        let total = self
            .active_enrolled
            .checked_add(self.active_missing_or_suspended)
            .and_then(|n| n.checked_add(self.leaver_satisfied))
            .and_then(|n| n.checked_add(self.undecided))
            .and_then(|n| n.checked_add(unmatched_len))
            .and_then(|n| n.checked_add(self.omitted_unmatched_approved))
            .and_then(|n| n.checked_add(self.omitted_unmatched_unapproved))
            .and_then(|n| n.checked_add(self.omitted_unmatched_waiting))
            .and_then(|n| {
                self.leaver_within_grace_or_active
                    .values()
                    .try_fold(n, |acc, &count| acc.checked_add(count))
            });
        total.is_some_and(|sum| sum > 0)
    }

    /// Recomputes the `@2` contract outcome strictly from recorded inputs, `parameters`, and
    /// `today`. Returns `None` on overflow or when compacted counts disagree with `parameters`.
    pub fn outcome(&self, parameters: &Parameters, today: NaiveDate) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let approved = parameters.approved_unmatched_set();
        if self.has_omitted() {
            let expected_digest =
                approved_unmatched_digest(parameters.approved_unmatched_accounts.as_deref());
            if self.omitted_settings_digest.as_deref() != Some(expected_digest.as_str()) {
                return None;
            }
            if approved.is_none() && self.omitted_unmatched_waiting == 0 {
                return None;
            }
            if approved.is_some() && self.omitted_unmatched_waiting > 0 {
                return None;
            }
            if self.omitted_unmatched_approved > 0
                && approved.as_ref().is_none_or(BTreeSet::is_empty)
            {
                return None;
            }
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

        let mut unmatched_failed = self.omitted_unmatched_unapproved > 0;
        let mut unmatched_waiting = self.omitted_unmatched_waiting > 0;
        for key in &self.unmatched_active {
            match approved.as_ref() {
                None => {
                    unmatched_waiting = true;
                }
                Some(set) => {
                    if !set.contains(&key.user_id)
                        && (key.email.is_empty() || !set.contains(&key.email))
                    {
                        unmatched_failed = true;
                    }
                }
            }
        }

        if self.active_missing_or_suspended > 0 || leaver_failed || unmatched_failed {
            return Some(ContractOutcome::Failed);
        }
        if self.undecided > 0 || leaver_grace_not_set || unmatched_waiting {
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

fn compact_judged_v2(
    judged: &JudgedInputsV2,
    keep_unmatched: usize,
    parameters: &Parameters,
) -> JudgedInputsV2 {
    if keep_unmatched >= judged.unmatched_active.len() {
        return judged.clone();
    }
    let mut compacted = judged.clone();
    let overflow = compacted.unmatched_active.split_off(keep_unmatched);
    let approved = parameters.approved_unmatched_set();
    for key in overflow {
        match approved.as_ref() {
            None => {
                compacted.omitted_unmatched_waiting =
                    compacted.omitted_unmatched_waiting.saturating_add(1);
            }
            Some(set) => {
                if set.contains(&key.user_id) || (!key.email.is_empty() && set.contains(&key.email))
                {
                    compacted.omitted_unmatched_approved =
                        compacted.omitted_unmatched_approved.saturating_add(1);
                } else {
                    compacted.omitted_unmatched_unapproved =
                        compacted.omitted_unmatched_unapproved.saturating_add(1);
                }
            }
        }
    }
    compacted.omitted_settings_digest = Some(approved_unmatched_digest(
        parameters.approved_unmatched_accounts.as_deref(),
    ));
    compacted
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
        unmatched_active_approved: 0,
        unmatched_active_unapproved: 0,
        unmatched_waiting_approval: 0,
        people: Vec::new(),
        unmatched_accounts: Vec::new(),
    }
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputsV2) {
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
            JudgedInputsV2::default(),
        );
    }

    // 2. Empty 1Password user listing (e.g. 200 `{}`) -> InsufficientEvidence.
    let users = latest_by_id(&inputs.users, |user| &user.id);
    if users.is_empty() {
        let coverage = Coverage::interrupted(false, CoverageReason::NotStated);
        return (
            empty_assessment(inputs, coverage, roster_source, roster_complete),
            JudgedInputsV2::default(),
        );
    }

    // 3. Conflicting, missing, or incomplete HR roster -> InsufficientEvidence.
    if !inputs.hr_roster_conflicts.is_empty() {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            empty_assessment(inputs, coverage, None, false),
            JudgedInputsV2::default(),
        );
    }
    let Some(snapshot) = inputs
        .roster
        .as_ref()
        .filter(|snapshot| snapshot.roster.complete)
    else {
        let coverage =
            Coverage::interrupted(false, leavers::roster_gap_reason(inputs.roster.is_some()));
        return (
            empty_assessment(inputs, coverage, roster_source, roster_complete),
            JudgedInputsV2::default(),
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

    let approved_unmatched = parameters.approved_unmatched_set();
    let mut judged = JudgedInputsV2 {
        judged: true,
        undecided: roster_conflicts,
        ..JudgedInputsV2::default()
    };
    let mut unmatched_active_keys: BTreeSet<UnmatchedActiveKey> = BTreeSet::new();
    let mut unmatched_active_approved = 0u32;
    let mut unmatched_active_unapproved = 0u32;
    let mut unmatched_waiting_approval = 0u32;
    let mut unmatched_unknown_count = 0u32;
    let mut undecided_count = roster_conflicts;

    let mut unmatched_accounts: Vec<UnmatchedAccount> = users
        .iter()
        .filter(|user| {
            let norm = leavers::normalize_email(&user.email);
            norm.is_empty()
                || (!hr_email_counts.contains_key(&norm) && !conflict_emails.contains(&norm))
        })
        .map(|user| {
            let norm_id = user.id.trim().to_ascii_lowercase();
            let norm_email = leavers::normalize_email(&user.email);
            let (standing, reason) = match user.state {
                VaultState::Suspended => (
                    UnmatchedStanding::Suspended,
                    "Unmatched 1Password account is SUSPENDED and holds no active access."
                        .to_owned(),
                ),
                VaultState::Unknown => {
                    undecided_count = undecided_count.saturating_add(1);
                    judged.undecided = judged.undecided.saturating_add(1);
                    unmatched_unknown_count = unmatched_unknown_count.saturating_add(1);
                    let raw = user.raw_state.as_deref().unwrap_or("unspecified");
                    (
                        UnmatchedStanding::VaultStateUnknown,
                        format!(
                            "Unmatched 1Password account state ({raw}) is unknown, so active access cannot be decided."
                        ),
                    )
                }
                VaultState::Active => {
                    unmatched_active_keys.insert(UnmatchedActiveKey {
                        user_id: norm_id.clone(),
                        email: norm_email.clone(),
                    });
                    match approved_unmatched.as_ref() {
                        Some(set)
                            if set.contains(&norm_id)
                                || (!norm_email.is_empty() && set.contains(&norm_email)) =>
                        {
                            unmatched_active_approved = unmatched_active_approved.saturating_add(1);
                            (
                                UnmatchedStanding::Approved,
                                "ACTIVE unmatched 1Password account is approved in Approved unmatched accounts."
                                    .to_owned(),
                            )
                        }
                        Some(_) => {
                            unmatched_active_unapproved =
                                unmatched_active_unapproved.saturating_add(1);
                            (
                                UnmatchedStanding::UnapprovedActive,
                                "ACTIVE 1Password account has no HR roster match and is not listed in Approved unmatched accounts."
                                    .to_owned(),
                            )
                        }
                        None => {
                            unmatched_waiting_approval =
                                unmatched_waiting_approval.saturating_add(1);
                            undecided_count = undecided_count.saturating_add(1);
                            (
                                UnmatchedStanding::ApprovalNotSet,
                                "ACTIVE 1Password account has no HR roster match, waiting for Approved unmatched accounts to be set."
                                    .to_owned(),
                            )
                        }
                    }
                }
            };
            UnmatchedAccount {
                user_id: user.id.clone(),
                email: user.email.clone(),
                display_name: user.display_name.clone(),
                state: user.state,
                raw_state: user.raw_state.clone(),
                create_time: user.create_time,
                events: inputs.audit_events.for_user(user),
                standing,
                reason,
            }
        })
        .collect();
    unmatched_accounts.sort_by(|a, b| {
        (
            a.standing.observation_priority(),
            leavers::normalize_email(&a.email),
            &a.user_id,
        )
            .cmp(&(
                b.standing.observation_priority(),
                leavers::normalize_email(&b.email),
                &b.user_id,
            ))
    });
    judged.unmatched_active = unmatched_active_keys.into_iter().collect();

    let mut person_results: Vec<PersonResult> = Vec::with_capacity(people.len());
    let mut active_people = 0u32;
    let mut active_enrolled = 0u32;
    let mut active_missing_or_suspended = 0u32;
    let mut leavers_total = 0u32;
    let mut leavers_satisfied = 0u32;
    let mut leavers_active_past_grace = 0u32;
    let mut leavers_within_grace = 0u32;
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

    // Complete roster with 0 Active, 0 Leaver, 0 active/unknown unmatched accounts, and 0
    // conflicting HR records -> InsufficientEvidence (`judged: false`).
    let has_unmatched_judged = !judged.unmatched_active.is_empty() || unmatched_unknown_count > 0;
    if active_people == 0 && leavers_total == 0 && !has_unmatched_judged && roster_conflicts == 0 {
        judged = JudgedInputsV2::default();
    }

    let outcome = Outcome::from_contract(
        judged
            .outcome(parameters, today)
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    );

    let mut coverage = Coverage::complete();
    let mut missing_parameters = Vec::new();
    if outcome == Outcome::InsufficientEvidence {
        if grace_not_set_count > 0 {
            coverage = coverage.and(true, CoverageReason::SettingNotSet);
            missing_parameters.push(LEAVER_GRACE_DAYS_PARAMETER.to_owned());
        }
        if unmatched_waiting_approval > 0 {
            coverage = coverage.and(true, CoverageReason::SettingNotSet);
            missing_parameters.push(APPROVED_UNMATCHED_ACCOUNTS_PARAMETER.to_owned());
        }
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
            unmatched_active_approved,
            unmatched_active_unapproved,
            unmatched_waiting_approval,
            people: person_results,
            unmatched_accounts,
        },
        judged,
    )
}

/// Evaluates `inputs` under `settings` using `@2` (`onepassword-enrolment-and-leavers@2`).
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    evaluate(inputs, &parameters).0
}

pub(crate) fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

/// Replays historical `@1` outcome (where unmatched accounts were visibility-only) for stored `@1`
/// receipts.
fn assess_parameters_v1_outcome(inputs: &Inputs, parameters: &Parameters) -> Outcome {
    let (assessment, judged_v2) = evaluate(inputs, parameters);
    if !judged_v2.judged || (assessment.active_people == 0 && assessment.leavers_total == 0) {
        return Outcome::InsufficientEvidence;
    }
    let unmatched_unknown = assessment
        .unmatched_accounts
        .iter()
        .filter(|account| account.standing == UnmatchedStanding::VaultStateUnknown)
        .count()
        .try_into()
        .unwrap_or(u32::MAX);
    let judged_v1 = JudgedInputs {
        judged: true,
        active_enrolled: judged_v2.active_enrolled,
        active_missing_or_suspended: judged_v2.active_missing_or_suspended,
        leaver_satisfied: judged_v2.leaver_satisfied,
        leaver_within_grace_or_active: judged_v2.leaver_within_grace_or_active,
        undecided: judged_v2.undecided.saturating_sub(unmatched_unknown),
    };
    Outcome::from_contract(
        judged_v1
            .outcome(parameters, inputs.observed_at.date_naive())
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    )
}

fn judge_enrolment_and_leavers_v1(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS_V1) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters, judged.finished_at.date_naive())
}

fn judge_enrolment_and_leavers_v2(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputsV2>(judged.judged.clone())
        .ok()
        .filter(JudgedInputsV2::consistent)?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters, judged.finished_at.date_naive())
}

pub(crate) fn users_error_detail(error: SourceError) -> &'static str {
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
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

pub(crate) fn events_error_detail(error: SourceError) -> &'static str {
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
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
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
            format_when(person.events.last_sign_in_at, "none in last 120 days"),
            format_when(person.events.last_mfa_sign_in_at, "none in last 120 days"),
            person.events.mfa_event_count,
            person
                .events
                .last_mfa_event_action
                .as_deref()
                .unwrap_or("none"),
            format_when(person.events.last_mfa_event_at, "none in last 120 days"),
        )
    } else {
        String::new()
    };
    let key = if person.hr_status == HrStatus::Leaver {
        let order = match person.standing {
            PersonStanding::LeaverActiveAfterGrace => 0,
            PersonStanding::LeaverWithinGrace => 2,
            PersonStanding::LeaverNoAccount | PersonStanding::LeaverSuspended => 3,
            _ => 1,
        };
        leavers::leaver_key(order, &person.person_id)
    } else {
        format!("person-{}", person.person_id.trim())
    };
    Observation {
        key,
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
    let status_note = if account.reason.is_empty() {
        String::new()
    } else {
        format!(" {}", account.reason)
    };
    Observation {
        key: format!("unmatched-account-{}", account.user_id.trim()),
        label: format!("Unmatched 1Password account {}", account.email),
        detail: format!(
            "1Password user {} ({}) has state {} and matched no entry on the HR people roster.{status_note} 120-day events: {} sign-ins ({} MFA successes), {} MFA events.",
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

pub(super) fn failing_users<'a>(
    accounts: impl Iterator<Item = Option<(&'a str, Option<&'a str>)>>,
) -> Option<Vec<FailingResource>> {
    let mut users = Vec::new();
    for account in accounts {
        let (id, email) = account?;
        if users.len() == FAILING_RESOURCES_MAX
            || id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        users.push(FailingResource::named_or_id(
            format!("user/{id}"),
            email,
            id,
        ));
    }
    Some(users)
}

impl Assessment {
    fn failing_resources(&self) -> Option<Vec<FailingResource>> {
        if self.outcome != Outcome::Failed
            || self.coverage != CoverageState::Complete
            || self.undecided != 0
            || self.unmatched_waiting_approval != 0
        {
            return None;
        }
        // A missing vault account has no 1Password ID. Never accept just the named subset.
        let matched = self
            .people
            .iter()
            .filter(|p| p.standing.is_failure())
            .map(|p| Some((p.matched_user_id.as_deref()?, p.vault_email.as_deref())));
        let unmatched = self
            .unmatched_accounts
            .iter()
            .filter(|a| a.standing == UnmatchedStanding::UnapprovedActive)
            .map(|a| Some((a.user_id.as_str(), Some(a.email.as_str()))));
        failing_users(matched.chain(unmatched))
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs and binary-searching listed observations (and compacting
/// overflow `unmatched_active` keys when necessary) so the export always fits within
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
    let (_, judged_inputs) = evaluate(inputs, &parameters);
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if assessment.outcome == Outcome::InsufficientEvidence {
        if assessment
            .missing_parameters
            .iter()
            .any(|name| name == LEAVER_GRACE_DAYS_PARAMETER)
        {
            blocking_settings.push(LEAVER_GRACE_DAYS.key);
        }
        if assessment
            .missing_parameters
            .iter()
            .any(|name| name == APPROVED_UNMATCHED_ACCOUNTS_PARAMETER)
        {
            blocking_settings.push(APPROVED_UNMATCHED_ACCOUNTS.key);
        }
    }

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
        "This workspace has no people list, so 1Password workforce enrolment and leaver suspension cannot be judged. Choose a source of people under People, Source."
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
        && assessment.unmatched_active_unapproved == 0
        && assessment.unmatched_waiting_approval == 0
        && assessment.undecided == 0
        && roster_conflicts == 0
    {
        "The HR people roster contains zero active people and zero leavers, so there are no in-scope workforce records to judge."
            .to_owned()
    } else if assessment.active_people == 0
        && assessment.leavers_total == 0
        && roster_conflicts > 0
        && assessment.unmatched_active_unapproved == 0
        && assessment.unmatched_waiting_approval == 0
    {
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
            "{} of {} active people hold an ACTIVE 1Password vault account ({} missing or suspended); {} of {} leavers are suspended or absent ({} active past grace, {} within grace); {} unmatched 1Password accounts ({} unapproved active, {} approved active, {} awaiting approval); {} undecided.",
            assessment.active_enrolled,
            assessment.active_people,
            assessment.active_missing_or_suspended,
            assessment.leavers_satisfied,
            assessment.leavers_total,
            assessment.leavers_active_past_grace,
            assessment.leavers_within_grace,
            assessment.unmatched_accounts_count,
            assessment.unmatched_active_unapproved,
            assessment.unmatched_active_approved,
            assessment.unmatched_waiting_approval,
            assessment.undecided,
        )
    } else {
        format!(
            "{} of {} active people hold an ACTIVE 1Password vault account ({} missing or suspended); {} of {} leavers are suspended or absent ({} active past grace, {} within grace); {} unmatched 1Password accounts ({} unapproved active, {} approved active, {} awaiting approval); {} undecided. Conflicting HR records: {roster_conflicts}.",
            assessment.active_enrolled,
            assessment.active_people,
            assessment.active_missing_or_suspended,
            assessment.leavers_satisfied,
            assessment.leavers_total,
            assessment.leavers_active_past_grace,
            assessment.leavers_within_grace,
            assessment.unmatched_accounts_count,
            assessment.unmatched_active_unapproved,
            assessment.unmatched_active_approved,
            assessment.unmatched_waiting_approval,
            assessment.undecided,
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

    if blocking_settings.contains(&LEAVER_GRACE_DAYS.key) {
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
    if blocking_settings.contains(&APPROVED_UNMATCHED_ACCOUNTS.key) {
        facts.push(Observation {
            key: format!("parameter-{APPROVED_UNMATCHED_ACCOUNTS_PARAMETER}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {APPROVED_UNMATCHED_ACCOUNTS_PARAMETER} ({}) is not set on this test's Settings page, so active 1Password accounts with no HR roster match cannot be decided.",
                APPROVED_UNMATCHED_ACCOUNTS.label,
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let person_sources: BTreeMap<&str, String> = roster_recorded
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

    // Build variable observations ordered: failures (0), HR conflicts and undecided (1),
    // approved unmatched (2), enrolled / satisfied / within-grace / not-started / suspended
    // unmatched (3).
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
        variable_observations.push((
            account.standing.observation_priority(),
            unmatched_account_observation(account, finished_at),
        ));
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
            "1Password workforce enrolment of {} active people, suspension of {} leavers, and {} unmatched accounts with {LOOKBACK_DAYS}-day MFA and sign-in audit event metadata.",
            assessment.active_people, assessment.leavers_total, assessment.unmatched_accounts_count,
        )
    };

    let failing = assessment.failing_resources();
    let keeping = |kept: usize, judged_value: &serde_json::Value| {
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
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_failing_resources(failing.clone())
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let full_judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let whole = keeping(listed.len(), &full_judged);
    if portable::fits(workspace, &whole) {
        return whole;
    }
    let zero_obs = keeping(0, &full_judged);
    if portable::fits(workspace, &zero_obs) {
        let (mut fitting, mut over) = (0, listed.len());
        while over - fitting > 1 {
            let middle = fitting + (over - fitting) / 2;
            if portable::fits(workspace, &keeping(middle, &full_judged)) {
                fitting = middle;
            } else {
                over = middle;
            }
        }
        return keeping(fitting, &full_judged);
    }
    // Overflow unmatched_active list: binary-search kept keys and compact the tail with a
    // settings-digest guard so portable export fits within `portable::MAX_BYTES`.
    let compacted_result = |keep_unmatched: usize| {
        let compacted = compact_judged_v2(&judged_inputs, keep_unmatched, &parameters);
        let value = serde_json::to_value(&compacted).unwrap_or_default();
        keeping(0, &value)
    };
    let (mut fitting, mut over) = (0, judged_inputs.unmatched_active.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &compacted_result(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    compacted_result(fitting)
}

/// Stored record of one run: rule version, full inputs (HR roster snapshot, deduplicated 1Password
/// users, and 120-day MFA/sign-in event metadata), parameters used, and full assessments for both
/// `onepassword-enrolment-and-leavers@2` and `onepassword-mfa-not-disabled@1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub parameters: Parameters,
    pub assessment: Assessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_rule_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_parameters: Option<MfaParameters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_assessment: Option<MfaAssessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_check_id: Option<String>,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let default_mfa = Settings::defaults(MFA_PARAMETERS.parameters);
        Self::new_with_mfa(inputs, settings, &default_mfa)
    }

    pub fn new_with_mfa(inputs: Inputs, settings: &Settings, mfa_settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let assessment = assess_parameters(&inputs, &parameters);
        let mfa_parameters = MfaParameters::from_settings(mfa_settings);
        let mfa_assessment = mfa::assess_mfa_parameters(&inputs, &mfa_parameters);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            parameters,
            assessment,
            mfa_rule_version: Some(MFA_RULE_VERSION.to_owned()),
            mfa_parameters: Some(mfa_parameters),
            mfa_assessment: Some(mfa_assessment),
            mfa_check_id: None,
        }
    }

    /// Recomputes the `@2` enrolment/leavers assessment offline from the stored inputs under
    /// `settings` without network or database calls.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Recomputes the MFA-disable assessment offline from the stored inputs under `mfa_settings`
    /// without network or database calls.
    pub fn replay_mfa(&self, mfa_settings: &Settings) -> MfaAssessment {
        assess_mfa(&self.inputs, mfa_settings)
    }

    /// Replays using the parameters recorded on the receipt, supporting both `@2` and historical
    /// `@1` receipts. Returns `None` if `rule_version` is not recognized by this release.
    pub fn replay_recorded(&self) -> Option<Outcome> {
        if self.rule_version == RULE_VERSION {
            Some(assess_parameters(&self.inputs, &self.parameters).outcome)
        } else if self.rule_version == RULE_VERSION_V1 {
            Some(assess_parameters_v1_outcome(&self.inputs, &self.parameters))
        } else {
            None
        }
    }
}
