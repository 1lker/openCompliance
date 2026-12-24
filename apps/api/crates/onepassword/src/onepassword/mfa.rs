//! 1Password active-account MFA-disable event rule (`onepassword-mfa-not-disabled@1`) as pure
//! functions of what one run read.
//!
//! Reads deduplicated 1Password users and 120-day Events API v3 MFA audit events
//! (`user.mfa.disable`, `account.mfa.disable`, `user.mfa.create`) without requiring an HR people
//! roster, never reading or storing vault item contents or secrets. Tenants that enforce Unlock
//! with SSO (`sso_enforced = true`) report `NotApplicable` so MFA is verified on the identity
//! provider connector instead. The `sso_enforced` setting starts unset.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::rules::{
    COLLECTOR_VERSION, Inputs, LOOKBACK_DAYS, Outcome, SCOPES, SOURCE, SourceError, VaultState,
    coverage_reason, events_error_detail, latest_by_id, users_error_detail,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when, leavers,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

pub const MFA_RULE_ID: &str = "onepassword-mfa-not-disabled";
pub const MFA_RULE_VERSION: &str = "onepassword-mfa-not-disabled@1";

/// CamelCase parameter name reported in `missing_parameters` and observations.
pub const SSO_ENFORCED_PARAMETER: &str = "ssoEnforced";

pub const MFA_RULE: RuleIdentity = RuleIdentity {
    id: MFA_RULE_ID,
    version: MFA_RULE_VERSION,
    provider: Provider::Onepassword,
    permissions: &SCOPES,
    check_prefix: "onepassword-mfa-not-disabled",
    record_addressed: true,
    title: "1Password active accounts have no unremediated MFA disable events",
    statement: "Within the 120-day Events API lookback, no active 1Password account may have an MFA-disable event (user.mfa.disable or account.mfa.disable) without a later user.mfa.create event, unless the tenant enforces Unlock with SSO.",
};

pub const CATALOG_MFA: CatalogRule = CatalogRule {
    rule: MFA_RULE,
    resource_scope: "Every active user account and 120-day MFA audit event stream of one 1Password Business or Enterprise account.",
    how_to_fix: "Re-enrol MFA on every active 1Password account whose MFA was disabled (creating a later user.mfa.create event), or suspend inactive accounts. When the account enforces Unlock with SSO through an identity provider, set Unlock with SSO enforced to true in this test's Settings section and verify MFA enforcement on the identity provider connector. When evidence is insufficient, grant the OAuth app users.view and audit-events.view, configure Unlock with SSO enforced (true or false) in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: MFA_RULE_VERSION,
        checks: "Checks 120-day MFA audit events for active 1Password accounts whose MFA was disabled and not set up again. Reads active and suspended users from GET /v1/accounts/{account}/users and 120-day MFA audit events (user.mfa.disable, account.mfa.disable, user.mfa.create) from GET /v3/accounts/{account}/audit-events without reading or storing vault item contents or secrets, and reports not applicable when Unlock with SSO is enforced.",
        passes_when: "Both the 1Password user listing (non-empty) and 120-day audit events were read in full, Unlock with SSO enforced is set to false, at least one ACTIVE account was evaluated, no ACTIVE account has an unremediated MFA-disable event, and no account or unattributed disable event is undecided.",
        fails_when: "Both 1Password endpoints were read in full, Unlock with SSO enforced is set to false, and at least one ACTIVE 1Password account has a user.mfa.disable or account.mfa.disable event in the 120-day lookback without a strictly later successful user.mfa.create event.",
        insufficient_when: "The 1Password OAuth app lacks users.view or audit-events.view, the account uses SCIM automated provisioning where the Users API is unsupported, authentication or pagination fails, 1Password returns zero users, Unlock with SSO enforced is unset, there are zero ACTIVE accounts (when SSO is not enforced), an account has an unknown state, missing event timestamps prevent ordering disable and create events, or a user.mfa.disable event cannot be attributed to any user.",
        ..RuleVersion::BASE
    }],
};

/// Whether the 1Password account enforces Unlock with SSO through an external identity provider.
/// Starts unset.
pub const SSO_ENFORCED: Parameter = Parameter {
    key: "sso_enforced",
    label: "Unlock with SSO enforced",
    description: "Whether this 1Password account enforces Unlock with SSO through an external identity provider (true marks 1Password-native MFA not applicable; false judges active accounts for unremediated MFA-disable events).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

/// Operator parameters for [`MFA_RULE`].
pub const MFA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: MFA_RULE.id,
    parameters: &[SSO_ENFORCED],
};

/// Parameter input metadata for the test catalog UI.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: MFA_RULE.id,
    key: SSO_ENFORCED.key,
    input: ParameterInput {
        control: Control::Boolean,
        bounds: None,
        options: &[],
    },
}];

/// Offline replay judge for [`MFA_RULE`].
pub const MFA_JUDGE: Judge = Judge {
    rule_id: MFA_RULE.id,
    rule_version: MFA_RULE.version,
    judge: judge_mfa_not_disabled,
};

/// Operator settings resolved for [`MFA_PARAMETERS`]. Starts unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordMfaParameters)]
pub struct MfaParameters {
    /// Whether Unlock with SSO is enforced for this 1Password account; null while unset.
    #[schema(required = true)]
    pub sso_enforced: Option<bool>,
}

impl MfaParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            sso_enforced: test_settings::parse_bool_setting(settings, SSO_ENFORCED.key),
        }
    }
}

/// What [`MFA_RULE`] established for one 1Password user account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordMfaAccountStanding)]
pub enum MfaAccountStanding {
    /// Active account with no MFA-disable event in the 120-day lookback.
    NoDisableEvent,
    /// Active account whose MFA was disabled and later set up again (`user.mfa.create`).
    Reenrolled,
    /// Active account whose MFA was disabled with no later `user.mfa.create`.
    MfaDisabled,
    /// Account had both disable and create events, but missing timestamps prevent proving order.
    TimestampAmbiguous,
    /// Account has an unknown vault state, so active-account MFA status cannot be decided.
    VaultStateUnknown,
    /// Account is SUSPENDED and out of scope for active-account MFA failure.
    InactiveSuspended,
    /// Unlock with SSO is enforced, so 1Password-native MFA is delegated to the identity provider.
    SsoEnforced,
    /// Awaiting operator confirmation of `sso_enforced`.
    SsoSettingNotSet,
}

impl MfaAccountStanding {
    fn observation_priority(self) -> u8 {
        match self {
            Self::MfaDisabled => 0,
            Self::TimestampAmbiguous | Self::VaultStateUnknown | Self::SsoSettingNotSet => 1,
            Self::Reenrolled | Self::NoDisableEvent | Self::SsoEnforced => 2,
            Self::InactiveSuspended => 3,
        }
    }
}

/// Per-account MFA-disable evaluation result stored in [`MfaAssessment`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordMfaAccountResult)]
pub struct MfaAccountResult {
    pub user_id: String,
    pub email: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    pub state: VaultState,
    #[schema(required = true)]
    pub raw_state: Option<String>,
    pub standing: MfaAccountStanding,
    pub reason: String,
    pub mfa_disable_count: u64,
    #[schema(required = true)]
    pub last_mfa_disable_at: Option<DateTime<Utc>>,
    pub mfa_create_count: u64,
    #[schema(required = true)]
    pub last_mfa_create_at: Option<DateTime<Utc>>,
    pub account_mfa_disable_applied: bool,
}

/// Full assessment of [`MFA_RULE`] stored in the receipt and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordMfaAssessment)]
pub struct MfaAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// CamelCase names of unset parameters that block deciding (`["ssoEnforced"]` while unset).
    pub missing_parameters: Vec<String>,
    pub scim_unsupported: bool,
    pub lookback_days: u32,
    pub events_scanned: u64,
    pub mfa_events_total: u64,
    pub account_mfa_disabled_events: u64,
    pub unattributed_user_mfa_disable_events: u64,
    pub active_accounts: u32,
    pub suspended_accounts: u32,
    pub active_clean: u32,
    pub active_reenrolled: u32,
    pub active_mfa_disabled: u32,
    pub undecided: u32,
    pub accounts: Vec<MfaAccountResult>,
}

/// Compact judged summary attached to [`MFA_RULE`] [`CheckResult`] so portable exports always fit
/// within `portable::MAX_BYTES` (64 KiB) while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MfaJudgedInputs {
    pub judged: bool,
    pub active_clean: u32,
    pub active_reenrolled: u32,
    pub active_mfa_disabled: u32,
    pub undecided: u32,
    pub suspended_accounts: u32,
}

impl MfaJudgedInputs {
    /// Enforces structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.active_clean == 0
                && self.active_reenrolled == 0
                && self.active_mfa_disabled == 0
                && self.undecided == 0
                && self.suspended_accounts == 0;
        }
        let total = self
            .active_clean
            .checked_add(self.active_reenrolled)
            .and_then(|n| n.checked_add(self.active_mfa_disabled))
            .and_then(|n| n.checked_add(self.undecided))
            .and_then(|n| n.checked_add(self.suspended_accounts));
        total.is_some_and(|sum| sum > 0)
    }

    /// Recomputes the contract outcome strictly from recorded counts and `parameters`.
    pub fn outcome(&self, parameters: &MfaParameters) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        match parameters.sso_enforced {
            None => Some(ContractOutcome::InsufficientEvidence),
            Some(true) => Some(ContractOutcome::NotApplicable),
            Some(false) => {
                if self.active_mfa_disabled > 0 {
                    return Some(ContractOutcome::Failed);
                }
                if self.undecided > 0 {
                    return Some(ContractOutcome::InsufficientEvidence);
                }
                let active_ok = self.active_clean.checked_add(self.active_reenrolled)?;
                if active_ok > 0 {
                    Some(ContractOutcome::Passed)
                } else {
                    Some(ContractOutcome::InsufficientEvidence)
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawMfaStatus {
    Clean,
    Reenrolled,
    Disabled,
    TimestampAmbiguous,
}

fn empty_mfa_assessment(inputs: &Inputs, coverage: Coverage) -> MfaAssessment {
    MfaAssessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        scim_unsupported: inputs.users_error == Some(SourceError::ScimUnsupported),
        lookback_days: LOOKBACK_DAYS,
        events_scanned: inputs.audit_events.events_scanned,
        mfa_events_total: inputs.audit_events.mfa_events_total,
        account_mfa_disabled_events: inputs.audit_events.account_mfa_disabled_events,
        unattributed_user_mfa_disable_events: inputs
            .audit_events
            .unattributed_user_mfa_disable_events,
        active_accounts: 0,
        suspended_accounts: 0,
        active_clean: 0,
        active_reenrolled: 0,
        active_mfa_disabled: 0,
        undecided: 0,
        accounts: Vec::new(),
    }
}

/// Evaluates [`MFA_RULE`] against `inputs` under `parameters`, returning both the full assessment
/// and compact offline-replayable [`MfaJudgedInputs`].
pub fn evaluate_mfa(
    inputs: &Inputs,
    parameters: &MfaParameters,
) -> (MfaAssessment, MfaJudgedInputs) {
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
            empty_mfa_assessment(inputs, coverage),
            MfaJudgedInputs::default(),
        );
    }

    // 2. Empty 1Password user listing -> InsufficientEvidence.
    let users = latest_by_id(&inputs.users, |user| &user.id);
    if users.is_empty() {
        let coverage = Coverage::interrupted(false, CoverageReason::NotStated);
        return (
            empty_mfa_assessment(inputs, coverage),
            MfaJudgedInputs::default(),
        );
    }

    let account_disable_count = inputs.audit_events.account_mfa_disabled_events;
    let has_account_disable = account_disable_count > 0;
    let account_disable_at = inputs.audit_events.last_account_mfa_disable_at;
    let account_disable_without_time = inputs.audit_events.account_mfa_disable_without_time
        || (has_account_disable && account_disable_at.is_none());

    let mut judged = MfaJudgedInputs {
        judged: true,
        ..MfaJudgedInputs::default()
    };
    let mut active_accounts = 0u32;
    let mut suspended_accounts = 0u32;
    let mut active_clean = 0u32;
    let mut active_reenrolled = 0u32;
    let mut active_mfa_disabled = 0u32;
    let mut undecided = 0u32;
    let mut accounts = Vec::with_capacity(users.len());

    for user in &users {
        let user_mfa = inputs.audit_events.mfa_state_for_user(user);
        let has_disable = user_mfa.disable_count > 0 || has_account_disable;
        let effective_disable_at = match (user_mfa.last_disable_at, account_disable_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let effective_disable_without_time =
            user_mfa.disable_without_time || account_disable_without_time;
        let total_disable_count = user_mfa.disable_count.saturating_add(account_disable_count);

        let raw_status = if !has_disable {
            RawMfaStatus::Clean
        } else if user_mfa.create_count == 0 {
            RawMfaStatus::Disabled
        } else if effective_disable_without_time {
            RawMfaStatus::TimestampAmbiguous
        } else if let Some(disable_ts) = effective_disable_at {
            if user_mfa
                .last_create_at
                .is_some_and(|create_ts| create_ts > disable_ts)
            {
                RawMfaStatus::Reenrolled
            } else if user_mfa.create_without_time {
                RawMfaStatus::TimestampAmbiguous
            } else {
                RawMfaStatus::Disabled
            }
        } else {
            RawMfaStatus::TimestampAmbiguous
        };

        let disable_source = match (user_mfa.disable_count > 0, has_account_disable) {
            (true, true) => "user.mfa.disable and account.mfa.disable",
            (true, false) => "user.mfa.disable",
            (false, true) => "account.mfa.disable",
            (false, false) => "",
        };

        let (standing, reason) = match user.state {
            VaultState::Suspended => {
                suspended_accounts = suspended_accounts.saturating_add(1);
                judged.suspended_accounts = judged.suspended_accounts.saturating_add(1);
                (
                    MfaAccountStanding::InactiveSuspended,
                    "Account is SUSPENDED and out of scope for active-account MFA failure."
                        .to_owned(),
                )
            }
            VaultState::Active => {
                active_accounts = active_accounts.saturating_add(1);
                match raw_status {
                    RawMfaStatus::Clean => {
                        active_clean = active_clean.saturating_add(1);
                        judged.active_clean = judged.active_clean.saturating_add(1);
                    }
                    RawMfaStatus::Reenrolled => {
                        active_reenrolled = active_reenrolled.saturating_add(1);
                        judged.active_reenrolled = judged.active_reenrolled.saturating_add(1);
                    }
                    RawMfaStatus::Disabled => {
                        active_mfa_disabled = active_mfa_disabled.saturating_add(1);
                        judged.active_mfa_disabled = judged.active_mfa_disabled.saturating_add(1);
                    }
                    RawMfaStatus::TimestampAmbiguous => {
                        undecided = undecided.saturating_add(1);
                        judged.undecided = judged.undecided.saturating_add(1);
                    }
                }
                match parameters.sso_enforced {
                    Some(true) => {
                        let detail = if has_disable {
                            format!(
                                "Unlock with SSO is enforced, so 1Password-native MFA is delegated to the identity provider ({disable_source} was recorded in the last {LOOKBACK_DAYS} days)."
                            )
                        } else {
                            "Unlock with SSO is enforced, so 1Password-native MFA is delegated to the identity provider."
                                .to_owned()
                        };
                        (MfaAccountStanding::SsoEnforced, detail)
                    }
                    None => {
                        let detail = match raw_status {
                            RawMfaStatus::Disabled => format!(
                                "ACTIVE account has an unremediated {disable_source} event, waiting for Unlock with SSO enforced to be set."
                            ),
                            RawMfaStatus::TimestampAmbiguous => format!(
                                "ACTIVE account has {disable_source} and user.mfa.create events with missing timestamps, waiting for Unlock with SSO enforced to be set."
                            ),
                            RawMfaStatus::Reenrolled => format!(
                                "ACTIVE account had {disable_source} followed by a later user.mfa.create event, waiting for Unlock with SSO enforced to be set."
                            ),
                            RawMfaStatus::Clean => {
                                "Waiting for Unlock with SSO enforced to be set.".to_owned()
                            }
                        };
                        (MfaAccountStanding::SsoSettingNotSet, detail)
                    }
                    Some(false) => match raw_status {
                        RawMfaStatus::Clean => (
                            MfaAccountStanding::NoDisableEvent,
                            format!(
                                "ACTIVE account has no MFA-disable event in the last {LOOKBACK_DAYS} days."
                            ),
                        ),
                        RawMfaStatus::Reenrolled => (
                            MfaAccountStanding::Reenrolled,
                            format!(
                                "ACTIVE account had {disable_source} ({}) followed by a later user.mfa.create ({}).",
                                format_when(effective_disable_at, "none in last 120 days"),
                                format_when(user_mfa.last_create_at, "none in last 120 days"),
                            ),
                        ),
                        RawMfaStatus::Disabled => (
                            MfaAccountStanding::MfaDisabled,
                            format!(
                                "ACTIVE account had {disable_source} ({}) with no later user.mfa.create in the last {LOOKBACK_DAYS} days.",
                                format_when(effective_disable_at, "none in last 120 days"),
                            ),
                        ),
                        RawMfaStatus::TimestampAmbiguous => (
                            MfaAccountStanding::TimestampAmbiguous,
                            format!(
                                "ACTIVE account has both {disable_source} and user.mfa.create events, but missing timestamps prevent proving re-enrolment followed the disable."
                            ),
                        ),
                    },
                }
            }
            VaultState::Unknown => {
                undecided = undecided.saturating_add(1);
                judged.undecided = judged.undecided.saturating_add(1);
                let raw = user.raw_state.as_deref().unwrap_or("unspecified");
                match parameters.sso_enforced {
                    Some(true) => (
                        MfaAccountStanding::SsoEnforced,
                        format!(
                            "Unlock with SSO is enforced, so 1Password-native MFA is delegated to the identity provider (account state: {raw})."
                        ),
                    ),
                    None => (
                        MfaAccountStanding::SsoSettingNotSet,
                        format!(
                            "Account state ({raw}) is unknown and Unlock with SSO enforced is not set."
                        ),
                    ),
                    Some(false) => (
                        MfaAccountStanding::VaultStateUnknown,
                        format!(
                            "1Password account state ({raw}) is unknown, so active-account MFA status cannot be decided."
                        ),
                    ),
                }
            }
        };

        accounts.push(MfaAccountResult {
            user_id: user.id.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            state: user.state,
            raw_state: user.raw_state.clone(),
            standing,
            reason,
            mfa_disable_count: total_disable_count,
            last_mfa_disable_at: effective_disable_at,
            mfa_create_count: user_mfa.create_count,
            last_mfa_create_at: user_mfa.last_create_at,
            account_mfa_disable_applied: has_account_disable,
        });
    }

    if inputs.audit_events.unattributed_user_mfa_disable_events > 0 {
        undecided = undecided.saturating_add(1);
        judged.undecided = judged.undecided.saturating_add(1);
    }

    accounts.sort_by(|a, b| {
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

    let outcome = Outcome::from_contract(
        judged
            .outcome(parameters)
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    );

    let mut coverage = Coverage::complete();
    let mut missing_parameters = Vec::new();
    if outcome == Outcome::InsufficientEvidence && parameters.sso_enforced.is_none() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        missing_parameters.push(SSO_ENFORCED_PARAMETER.to_owned());
    }

    (
        MfaAssessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            scim_unsupported: false,
            lookback_days: LOOKBACK_DAYS,
            events_scanned: inputs.audit_events.events_scanned,
            mfa_events_total: inputs.audit_events.mfa_events_total,
            account_mfa_disabled_events: inputs.audit_events.account_mfa_disabled_events,
            unattributed_user_mfa_disable_events: inputs
                .audit_events
                .unattributed_user_mfa_disable_events,
            active_accounts,
            suspended_accounts,
            active_clean,
            active_reenrolled,
            active_mfa_disabled,
            undecided,
            accounts,
        },
        judged,
    )
}

/// Evaluates [`MFA_RULE`] under `settings`.
pub fn assess_mfa(inputs: &Inputs, settings: &Settings) -> MfaAssessment {
    let parameters = MfaParameters::from_settings(settings);
    evaluate_mfa(inputs, &parameters).0
}

pub(crate) fn assess_mfa_parameters(inputs: &Inputs, parameters: &MfaParameters) -> MfaAssessment {
    evaluate_mfa(inputs, parameters).0
}

fn judge_mfa_not_disabled(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(MFA_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<MfaJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(MfaJudgedInputs::consistent)?;
    let parameters = MfaParameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

fn mfa_account_observation(account: &MfaAccountResult, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("account-{}", account.user_id.trim()),
        label: format!("1Password account {}", account.email),
        detail: format!(
            "1Password user {} ({}) has state {}. {} 120-day MFA events: {} disable (last: {}), {} create (last: {}).",
            account.user_id,
            account.display_name.as_deref().unwrap_or("no display name"),
            account.state.label(),
            account.reason,
            account.mfa_disable_count,
            format_when(account.last_mfa_disable_at, "none in last 120 days"),
            account.mfa_create_count,
            format_when(account.last_mfa_create_at, "none in last 120 days"),
        ),
        source: format!("{SOURCE}, user {}", account.user_id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for [`MFA_RULE`], attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs and binary-searching listed observations so the export always
/// fits within `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn mfa_result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &MfaAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = MfaParameters::from_settings(settings);
    let (_, judged_inputs) = evaluate_mfa(inputs, &parameters);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let blocking_settings: Vec<&'static str> = if assessment.outcome
        == Outcome::InsufficientEvidence
        && assessment
            .missing_parameters
            .iter()
            .any(|name| name == SSO_ENFORCED_PARAMETER)
    {
        vec![SSO_ENFORCED.key]
    } else {
        Vec::new()
    };

    let summary_detail = if let Some(error) = inputs.users_error {
        users_error_detail(error).to_owned()
    } else if let Some(error) = inputs.audit_events_error {
        events_error_detail(error).to_owned()
    } else if inputs.users.is_empty() {
        "1Password returned zero users (empty listing). Confirm the Account ID and check whether SCIM automated provisioning is active on the account."
            .to_owned()
    } else if parameters.sso_enforced == Some(true) {
        format!(
            "Unlock with SSO is enforced for this 1Password account, so 1Password-native MFA is delegated to the identity provider ({} active accounts, {} suspended accounts, {} account-level MFA-disable events in the last {LOOKBACK_DAYS} days). Verify MFA enforcement on the identity provider connector.",
            assessment.active_accounts,
            assessment.suspended_accounts,
            assessment.account_mfa_disabled_events,
        )
    } else if parameters.sso_enforced.is_none() {
        format!(
            "Unlock with SSO enforced is not set. Observed {} active accounts ({} with unremediated MFA-disable events, {} re-enrolled, {} clean), {} suspended accounts, and {} account-level MFA-disable events over the last {LOOKBACK_DAYS} days.",
            assessment.active_accounts,
            assessment.active_mfa_disabled,
            assessment.active_reenrolled,
            assessment.active_clean,
            assessment.suspended_accounts,
            assessment.account_mfa_disabled_events,
        )
    } else if assessment.active_accounts == 0 && assessment.undecided == 0 {
        format!(
            "Zero ACTIVE 1Password accounts were found ({} suspended accounts), so active-account MFA status cannot be confirmed.",
            assessment.suspended_accounts,
        )
    } else {
        format!(
            "{} active accounts evaluated over the last {LOOKBACK_DAYS} days: {} clean, {} re-enrolled after disable, {} with unremediated MFA-disable events; {} suspended accounts out of scope; {} undecided.",
            assessment.active_accounts,
            assessment.active_clean,
            assessment.active_reenrolled,
            assessment.active_mfa_disabled,
            assessment.suspended_accounts,
            assessment.undecided,
        )
    };

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Active-account MFA disable events".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if inputs.users_error == Some(SourceError::ScimUnsupported) {
        facts.push(Observation {
            key: "evidence-gap-scim".to_owned(),
            label: "SCIM automated provisioning unsupported".to_owned(),
            detail: "Automated provisioning (SCIM) is active on this 1Password account. 1Password does not support the Users API on SCIM-provisioned accounts, so active accounts cannot be listed."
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
            label: "120-day MFA audit events".to_owned(),
            detail: format!(
                "Scanned {} audit events over the last {LOOKBACK_DAYS} days: {} MFA events ({} account.mfa.disable events). No vault item contents or secrets were read or stored.",
                assessment.events_scanned,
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

    if inputs.users_error.is_none()
        && inputs.audit_events_error.is_none()
        && !inputs.users.is_empty()
        && assessment.unattributed_user_mfa_disable_events > 0
    {
        facts.push(Observation {
            key: "unattributed-mfa-disable".to_owned(),
            label: "Unattributed user MFA-disable events".to_owned(),
            detail: format!(
                "{} user.mfa.disable event(s) had neither a user ID nor an email address, so affected accounts cannot be verified.",
                assessment.unattributed_user_mfa_disable_events,
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if parameters.sso_enforced == Some(true)
        && inputs.users_error.is_none()
        && inputs.audit_events_error.is_none()
        && !inputs.users.is_empty()
    {
        facts.push(Observation {
            key: "sso-enforced".to_owned(),
            label: "Unlock with SSO enforced".to_owned(),
            detail: "Operator confirmed Unlock with SSO is enforced on this 1Password account; 1Password-native MFA is not applicable and MFA enforcement must be verified on the identity provider connector."
                .to_owned(),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    if !blocking_settings.is_empty() {
        facts.push(Observation {
            key: format!("parameter-{SSO_ENFORCED_PARAMETER}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {SSO_ENFORCED_PARAMETER} ({}) is not set on this test's Settings page, so whether 1Password-native MFA applies cannot be decided.",
                SSO_ENFORCED.label,
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let mut variable_observations: Vec<(u8, Observation)> = assessment
        .accounts
        .iter()
        .map(|account| {
            (
                account.standing.observation_priority(),
                mfa_account_observation(account, finished_at),
            )
        })
        .collect();
    variable_observations.sort_by(|(pa, oa), (pb, ob)| (pa, &oa.key).cmp(&(pb, &ob.key)));
    let listed: Vec<Observation> = variable_observations
        .into_iter()
        .map(|(_, obs)| obs)
        .collect();

    let description = if inputs.users_error.is_some()
        || inputs.audit_events_error.is_some()
        || inputs.users.is_empty()
    {
        "1Password active-account MFA-disable check could not be judged because the 1Password user listing or 120-day audit events were incomplete."
            .to_owned()
    } else if parameters.sso_enforced == Some(true) {
        "1Password Unlock with SSO is enforced; 1Password-native MFA-disable check is not applicable."
            .to_owned()
    } else {
        format!(
            "1Password {LOOKBACK_DAYS}-day MFA-disable check across {} active accounts ({} unremediated disable events).",
            assessment.active_accounts, assessment.active_mfa_disabled,
        )
    };

    let failing = if assessment.outcome == Outcome::Failed
        && assessment.coverage == CoverageState::Complete
        && assessment.undecided == 0
    {
        super::rules::failing_users(
            assessment
                .accounts
                .iter()
                .filter(|a| a.standing == MfaAccountStanding::MfaDisabled)
                .map(|a| Some((a.user_id.as_str(), Some(a.email.as_str())))),
        )
    } else {
        None
    };
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(listed[..kept].iter().cloned());
        if kept < listed.len() {
            observations.push(Observation {
                key: "unlisted-records".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more 1Password account records are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: MFA_RULE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["audit_events".to_owned(), "users".to_owned()],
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
