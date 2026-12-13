//! Snowflake connector rules, receipt schema, and offline replay judges.
//!
//! Two rules are evaluated from one read-only Snowflake collection:
//! - [`MFA_RULE`] (`snowflake.users-mfa-or-sso@1`): checks that every active non-service Snowflake
//!   user enforces MFA (`HAS_MFA` or `EXT_AUTHN_DUO`, not actively bypassed) or SSO (`!HAS_PASSWORD`
//!   with federated authentication in `LOGIN_HISTORY`). Also reports admin role holders and
//!   per-user evidence (MFA, disabled state, last login, roles, matched HR roster entry).
//! - [`LEAVERS_RULE`] (`snowflake.leavers-disabled@1`): checks that every HR roster leaver has no
//!   enabled Snowflake user account past `leaver_grace_days` (with `max_roster_age_days` freshness
//!   verification via shared `connector_contract::leavers`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::model::{
    CollectionOutput, LoginEvent, PERMISSIONS, RoleGrant, SnowflakeUser, SnowflakeUserType,
    SourceError, is_admin_role,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        health::{HealthChange, HealthState},
        leavers::{self as shared_leavers, Standing as SharedStanding},
        portable::{Judge, Judged},
        rebuilt_coverage,
    },
    hr_roster::{self, MatchKey, Person, Recorded, Roster, Status},
    test_settings::{
        Bounds, Control, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

pub const COLLECTOR_VERSION: &str = concat!("snowflake-sql-v2/", env!("CARGO_PKG_VERSION"));

pub const MFA_RULE_ID: &str = "snowflake.users-mfa-or-sso";
pub const MFA_RULE_VERSION: &str = "snowflake.users-mfa-or-sso@1";

pub const LEAVERS_RULE_ID: &str = "snowflake.leavers-disabled";
pub const LEAVERS_RULE_VERSION: &str = "snowflake.leavers-disabled@1";

pub const MFA_RULE: RuleIdentity = RuleIdentity {
    id: MFA_RULE_ID,
    version: MFA_RULE_VERSION,
    provider: Provider::Snowflake,
    permissions: &PERMISSIONS,
    check_prefix: "snowflake-users-mfa-or-sso",
    record_addressed: true,
    title: "Every active Snowflake user has MFA or single sign-on",
    statement: "Every active human Snowflake user has MFA enabled (not bypassed) or authenticates through single sign-on without a Snowflake password, with complete read-only visibility across ACCOUNT_USAGE views.",
};

pub const LEAVERS_RULE: RuleIdentity = RuleIdentity {
    id: LEAVERS_RULE_ID,
    version: LEAVERS_RULE_VERSION,
    provider: Provider::Snowflake,
    permissions: &PERMISSIONS,
    check_prefix: "snowflake-leavers-disabled",
    record_addressed: true,
    title: "Snowflake accounts of people who left are disabled",
    statement: "Every person recorded as having left on the HR people roster has no Snowflake account, or has a disabled or deleted Snowflake account, once the operator's leaver grace days have passed.",
};

pub const RULES: [RuleIdentity; 2] = [MFA_RULE, LEAVERS_RULE];

pub const CATALOG: [CatalogRule; 2] = [
    CatalogRule {
        rule: MFA_RULE,
        resource_scope: "Every user, active role grant, and successful authentication factor record in SNOWFLAKE.ACCOUNT_USAGE for one Snowflake account.",
        how_to_fix: "Enroll MFA (or disable passwords and enforce federated SSO) for every listed Snowflake user, or disable unused accounts. When evidence is insufficient, grant the custom read-only role SNOWFLAKE.SECURITY_VIEWER, SNOWFLAKE.GOVERNANCE_VIEWER, SNOWFLAKE.OBJECT_VIEWER, and warehouse USAGE, ensure the Snowflake account edition includes the required ACCOUNT_USAGE views, and run the check again.",
        versions: &[RuleVersion {
            version: MFA_RULE_VERSION,
            checks: "Verifies IS_DATABASE_ROLE_IN_SESSION for SNOWFLAKE.SECURITY_VIEWER, SNOWFLAKE.GOVERNANCE_VIEWER, and SNOWFLAKE.OBJECT_VIEWER, then reads SNOWFLAKE.ACCOUNT_USAGE.USERS, GRANTS_TO_USERS, and LOGIN_HISTORY through the Snowflake SQL API v2 without reading any customer table data.",
            passes_when: "All three read-only database roles are active in the session, USERS, GRANTS_TO_USERS, and LOGIN_HISTORY were read in full with at least one user present, and every active non-service user has active MFA (not bypassed) or verified passwordless SSO.",
            fails_when: "All required views and roles were read in full, and at least one active non-service Snowflake user has neither active MFA nor verified passwordless SSO (or has an active MFA bypass).",
            insufficient_when: "Any required database role (SNOWFLAKE.SECURITY_VIEWER, SNOWFLAKE.GOVERNANCE_VIEWER, SNOWFLAKE.OBJECT_VIEWER) or warehouse USAGE is missing, a SQL statement fails or returns an unreadable view, the Snowflake plan/edition lacks a required view, authentication fails, or USERS returns zero rows.",
        }],
    },
    CatalogRule {
        rule: LEAVERS_RULE,
        resource_scope: "Every person recorded as having left on the workspace's HR people roster, matched by email to Snowflake ACCOUNT_USAGE.USERS.",
        how_to_fix: "Disable or drop the Snowflake user account of each listed leaver (`ALTER USER <name> SET DISABLED = TRUE;`). When evidence is insufficient, verify SNOWFLAKE.SECURITY_VIEWER, SNOWFLAKE.GOVERNANCE_VIEWER, SNOWFLAKE.OBJECT_VIEWER, and warehouse USAGE are granted, run an HR connector until its people roster is complete, set Leaver grace days and Maximum people roster age on this test's Settings section, and run again.",
        versions: &[RuleVersion {
            version: LEAVERS_RULE_VERSION,
            checks: "Verifies Snowflake database role coverage, reads SNOWFLAKE.ACCOUNT_USAGE.USERS, and matches every leaver on the latest HR people roster by email (case-insensitive) against active and disabled/deleted Snowflake accounts.",
            passes_when: "All required Snowflake database roles and USERS were read in full, a fresh complete HR people roster is present with Maximum people roster age configured, at least one leaver was evaluated, and every leaver past grace days has no Snowflake account or a disabled/deleted one.",
            fails_when: "All required Snowflake views and a fresh complete HR roster were read, and a leaver still holds an active Snowflake account after their end date plus Leaver grace days.",
            insufficient_when: "Any Snowflake database role or USERS read is incomplete or denied, the HR people roster is missing, incomplete, conflicting, or older than Maximum people roster age, Leaver grace days or Maximum people roster age is unset when required, or a leaver lacks work email, end date, or unique email match.",
        }],
    },
];

pub const LEAVER_GRACE_DAYS: Parameter = shared_leavers::grace_days_parameter(
    "The whole days after a person's end date that their Snowflake account may still be enabled. 0 means the day after the end date.",
);

pub const MAX_ROSTER_AGE_DAYS: Parameter = shared_leavers::max_roster_age_days_parameter(
    "Maximum age in days of the latest complete HR people roster accepted for Snowflake leaver checks.",
);

pub const MFA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: MFA_RULE_ID,
    parameters: &[],
};

pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_RULE_ID,
    parameters: &[LEAVER_GRACE_DAYS, MAX_ROSTER_AGE_DAYS],
};

pub const ALL_PARAMETERS: [&RuleParameters; 2] = [&MFA_PARAMETERS, &LEAVERS_PARAMETERS];

/// Explicit parameter input metadata for `snowflake.leavers-disabled` parameters whose bounds
/// extend [`ParameterInput::default_for`] (`max_roster_age_days` requires >= 1 day).
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: LEAVERS_RULE.id,
    key: MAX_ROSTER_AGE_DAYS.key,
    input: ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds {
            min: 1,
            max: Some(MAX_DAYS as u32),
        }),
        options: &[],
    },
}];

pub const MFA_JUDGE: Judge = Judge {
    rule_id: MFA_RULE_ID,
    rule_version: MFA_RULE_VERSION,
    judge: judge_mfa,
};

pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: LEAVERS_RULE_ID,
    rule_version: LEAVERS_RULE_VERSION,
    judge: judge_leavers,
};

pub const JUDGES: [Judge; 2] = [MFA_JUDGE, LEAVERS_JUDGE];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnowflakeOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub const fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
            ContractOutcome::NotApplicable => Self::NotApplicable,
        }
    }

    pub const fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
            Self::NotApplicable => ContractOutcome::NotApplicable,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSettings {
    pub leavers: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            leavers: Settings::defaults(LEAVERS_PARAMETERS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut sqlx::PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        let leavers =
            crate::test_settings::resolve(connection, workspace, &LEAVERS_PARAMETERS).await?;
        Ok(Self { leavers })
    }
}

/// Snapshot of the latest HR roster stored inside a Snowflake receipt for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RosterSnapshot {
    pub provider: Provider,
    pub roster: Roster,
}

impl RosterSnapshot {
    pub fn from_recorded(recorded: Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster,
        }
    }

    pub fn into_recorded(self) -> Recorded {
        Recorded {
            provider: self.provider,
            roster: self.roster,
        }
    }
}

/// Everything observed during one Snowflake run, stored inside `snowflake_runs.receipt` so both
/// rules replay deterministically offline. Never holds private keys or JWT tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster: Option<RosterSnapshot>,
    #[serde(default)]
    pub hr_roster_conflicts: Vec<Provider>,
    pub collection: CollectionOutput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnowflakeUserMfaStanding)]
pub enum UserMfaStanding {
    MfaOn,
    SsoVerified,
    MfaAndSsoOff,
    MfaBypassed,
    ServiceAccount,
    DisabledOrDeleted,
}

impl UserMfaStanding {
    pub fn priority(self) -> u8 {
        match self {
            Self::MfaAndSsoOff | Self::MfaBypassed => 0,
            Self::MfaOn | Self::SsoVerified => 1,
            Self::ServiceAccount => 2,
            Self::DisabledOrDeleted => 3,
        }
    }

    pub fn is_failing(self) -> bool {
        matches!(self, Self::MfaAndSsoOff | Self::MfaBypassed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnowflakeEvaluatedUser)]
pub struct EvaluatedUser {
    pub user_id: String,
    pub name: String,
    pub login_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub user_type: SnowflakeUserType,
    pub active: bool,
    pub has_mfa: bool,
    pub ext_authn_duo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_mfa_until: Option<DateTime<Utc>>,
    pub has_password: bool,
    pub has_sso_login: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<DateTime<Utc>>,
    pub roles: Vec<String>,
    pub admin_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_roster_person_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_roster_status: Option<String>,
    pub standing: UserMfaStanding,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnowflakeAdminHolder)]
pub struct AdminHolder {
    pub user_name: String,
    pub active: bool,
    pub admin_roles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MfaAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub total_users: usize,
    pub active_human_users: usize,
    pub mfa_or_sso_users: usize,
    pub failing_users: usize,
    pub service_users: usize,
    pub disabled_users: usize,
    pub admin_holders: Vec<AdminHolder>,
    pub evaluated_users: Vec<EvaluatedUser>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MfaJudgedInputs {
    pub complete_coverage: bool,
    pub total_users: usize,
    pub active_human_users: usize,
    pub failing_users: usize,
}

impl MfaJudgedInputs {
    fn outcome(&self) -> ContractOutcome {
        if !self.complete_coverage || self.total_users == 0 {
            ContractOutcome::InsufficientEvidence
        } else if self.failing_users > 0 {
            ContractOutcome::Failed
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_mfa(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(MFA_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<MfaJudgedInputs>(judged.judged.clone()).ok()?;
    let coverage = judged.coverage_state();
    if inputs.complete_coverage {
        if coverage != Some(CoverageState::Complete) {
            return None;
        }
        Some(inputs.outcome())
    } else {
        if coverage == Some(CoverageState::Complete) {
            return None;
        }
        Some(ContractOutcome::InsufficientEvidence)
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<ContractOutcome> {
    shared_leavers::judge_leavers_v2(judged, LEAVERS_PARAMETERS.parameters)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaversAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub blocking_settings: Vec<String>,
    pub leavers_total: usize,
    pub leavers_active_past_grace: usize,
    pub leavers_inactive_or_absent: usize,
    pub leavers_within_grace: usize,
    pub leavers_undecided: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub mfa_rule_version: String,
    pub leavers_rule_version: String,
    pub account: String,
    pub inputs: Inputs,
    pub mfa_assessment: MfaAssessment,
    pub leavers_assessment: LeaversAssessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_check_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leavers_check_id: Option<String>,
}

impl Receipt {
    pub fn new(account: &str, inputs: Inputs, settings: &RuleSettings) -> Self {
        let (mfa_assessment, _) = assess_mfa(&inputs);
        let (leavers_assessment, _) = assess_leavers(&inputs, &settings.leavers);
        Self {
            mfa_rule_version: MFA_RULE_VERSION.to_owned(),
            leavers_rule_version: LEAVERS_RULE_VERSION.to_owned(),
            account: account.to_owned(),
            inputs,
            mfa_assessment,
            leavers_assessment,
            mfa_check_id: None,
            leavers_check_id: None,
        }
    }

    pub fn replay_mfa(&self) -> MfaAssessment {
        assess_mfa(&self.inputs).0
    }

    pub fn replay_leavers(&self, settings: &Settings) -> LeaversAssessment {
        assess_leavers(&self.inputs, settings).0
    }

    pub fn overall_outcome(&self) -> Outcome {
        match (self.mfa_assessment.outcome, self.leavers_assessment.outcome) {
            (Outcome::Failed, _) | (_, Outcome::Failed) => Outcome::Failed,
            (Outcome::InsufficientEvidence, _) | (_, Outcome::InsufficientEvidence) => {
                Outcome::InsufficientEvidence
            }
            (Outcome::Passed, _) | (_, Outcome::Passed) => Outcome::Passed,
            (Outcome::NotApplicable, Outcome::NotApplicable) => Outcome::NotApplicable,
        }
    }
}

pub(crate) fn coverage_reason(err: SourceError) -> CoverageReason {
    match err {
        SourceError::Authentication | SourceError::MissingPermission => {
            CoverageReason::MissingPermission
        }
        SourceError::OutOfLicence => CoverageReason::OutOfLicence,
        SourceError::RateLimit => CoverageReason::RateLimit,
        SourceError::PageLimit => CoverageReason::PaginationGap,
        SourceError::ResponseTooLarge | SourceError::SourceUnavailable => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Computes the connection health transition for one Snowflake run.
pub fn run_health(collection: &CollectionOutput) -> HealthChange {
    let errors = [
        collection.role_check_error,
        collection.users_error,
        collection.grants_error,
        collection.login_history_error,
    ];
    if errors.contains(&Some(SourceError::Authentication)) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if let Some(err) = errors.into_iter().flatten().next() {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(err)),
        };
    }
    if collection.role_check.missing_any_required() || !collection.role_check.has_all_required() {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if collection.users.is_empty() {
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

fn mfa_coverage(c: &CollectionOutput) -> Coverage {
    let observed_any = !c.users.is_empty() || !c.grants.is_empty() || !c.login_history.is_empty();
    let mut coverage = Coverage::complete();
    if let Some(err) = c.role_check_error {
        coverage = coverage.and(observed_any, coverage_reason(err));
    } else if c.role_check.missing_any_required() || !c.role_check.has_all_required() {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    if let Some(err) = c.users_error {
        coverage = coverage.and(observed_any, coverage_reason(err));
    }
    if let Some(err) = c.grants_error {
        coverage = coverage.and(observed_any, coverage_reason(err));
    }
    if let Some(err) = c.login_history_error {
        coverage = coverage.and(observed_any, coverage_reason(err));
    }
    if c.users_error.is_none() && c.users.is_empty() {
        coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
    }
    coverage
}

fn is_sso_factor(factor: Option<&str>) -> bool {
    let Some(raw) = factor else {
        return false;
    };
    let upper = raw.trim().to_ascii_uppercase();
    upper == "SAML2"
        || upper == "SAML2_ASSERTION"
        || upper == "OAUTH_ACCESS_TOKEN"
        || upper == "FEDERATED_AUTHENTICATION"
        || upper.contains("SSO")
}

/// Separates live (`DELETED_ON IS NULL`) rows from Snowflake's 365-day retained soft-deleted rows.
/// Never allows a historical deleted row to overwrite a non-deleted row; preserves distinct
/// non-deleted rows by `user_id` so an active failing account cannot be dropped, and collapses
/// purely historical deleted duplicates deterministically by `(deleted_on, user_id)`.
fn select_mfa_users(users: &[SnowflakeUser]) -> Vec<(String, &SnowflakeUser)> {
    let mut by_name: BTreeMap<String, Vec<&SnowflakeUser>> = BTreeMap::new();
    for u in users {
        by_name
            .entry(u.name.trim().to_ascii_uppercase())
            .or_default()
            .push(u);
    }
    let mut selected = Vec::new();
    for (upper_name, group) in by_name {
        let mut live_by_id: BTreeMap<&str, &SnowflakeUser> = BTreeMap::new();
        for u in group.iter().copied().filter(|u| u.deleted_on.is_none()) {
            live_by_id
                .entry(u.user_id.as_str())
                .and_modify(|existing| {
                    if u.is_active() && !existing.is_active() {
                        *existing = u;
                    }
                })
                .or_insert(u);
        }
        if !live_by_id.is_empty() {
            for u in live_by_id.into_values() {
                selected.push((upper_name.clone(), u));
            }
        } else if let Some(latest_deleted) = group
            .into_iter()
            .max_by(|a, b| (a.deleted_on, &a.user_id).cmp(&(b.deleted_on, &b.user_id)))
        {
            selected.push((upper_name, latest_deleted));
        }
    }
    selected
}

/// Drops historical soft-deleted (`DELETED_ON IS NOT NULL`) rows whenever a non-deleted row exists
/// for the same normalized email and collapses purely historical deleted duplicates per email,
/// while preserving distinct non-deleted accounts sharing an email as ambiguous.
fn select_leaver_accounts(users: &[SnowflakeUser]) -> Vec<SnowflakeAccount<'_>> {
    let mut by_email: BTreeMap<String, Vec<&SnowflakeUser>> = BTreeMap::new();
    let mut without_email: Vec<&SnowflakeUser> = Vec::new();
    for u in users {
        match u
            .email
            .as_deref()
            .map(shared_leavers::normalize_email)
            .filter(|em| !em.is_empty())
        {
            Some(email) => by_email.entry(email).or_default().push(u),
            None => without_email.push(u),
        }
    }

    let mut accounts = Vec::new();
    for (_email, group) in by_email {
        let mut live_by_id: BTreeMap<&str, &SnowflakeUser> = BTreeMap::new();
        for u in group.iter().copied().filter(|u| u.deleted_on.is_none()) {
            live_by_id
                .entry(u.user_id.as_str())
                .and_modify(|existing| {
                    if u.is_active() && !existing.is_active() {
                        *existing = u;
                    }
                })
                .or_insert(u);
        }
        if !live_by_id.is_empty() {
            accounts.extend(live_by_id.into_values().map(SnowflakeAccount));
        } else if let Some(latest_deleted) = group
            .into_iter()
            .max_by(|a, b| (a.deleted_on, &a.user_id).cmp(&(b.deleted_on, &b.user_id)))
        {
            accounts.push(SnowflakeAccount(latest_deleted));
        }
    }

    if !without_email.is_empty() {
        let mut no_email_by_name: BTreeMap<String, Vec<&SnowflakeUser>> = BTreeMap::new();
        for u in without_email {
            no_email_by_name
                .entry(u.name.trim().to_ascii_uppercase())
                .or_default()
                .push(u);
        }
        for (_name, group) in no_email_by_name {
            let mut live_by_id: BTreeMap<&str, &SnowflakeUser> = BTreeMap::new();
            for u in group.iter().copied().filter(|u| u.deleted_on.is_none()) {
                live_by_id.entry(u.user_id.as_str()).or_insert(u);
            }
            if !live_by_id.is_empty() {
                accounts.extend(live_by_id.into_values().map(SnowflakeAccount));
            } else if let Some(latest_deleted) = group
                .into_iter()
                .max_by(|a, b| (a.deleted_on, &a.user_id).cmp(&(b.deleted_on, &b.user_id)))
            {
                accounts.push(SnowflakeAccount(latest_deleted));
            }
        }
    }

    accounts
}

fn index_grants(grants: &[RoleGrant]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in grants {
        if !g.granted_to.eq_ignore_ascii_case("USER") {
            continue;
        }
        map.entry(g.grantee_name.trim().to_ascii_uppercase())
            .or_default()
            .insert(g.role.trim().to_ascii_uppercase());
    }
    map.into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

fn index_logins(events: &[LoginEvent]) -> BTreeMap<String, (Option<DateTime<Utc>>, bool)> {
    let mut map: BTreeMap<String, (Option<DateTime<Utc>>, bool)> = BTreeMap::new();
    for ev in events {
        let key = ev.user_name.trim().to_ascii_uppercase();
        let entry = map.entry(key).or_insert((None, false));
        entry.0 = Some(match entry.0 {
            Some(prev) => prev.max(ev.event_timestamp),
            None => ev.event_timestamp,
        });
        if is_sso_factor(ev.first_authentication_factor.as_deref()) {
            entry.1 = true;
        }
    }
    map
}

fn index_roster_by_email(snapshot: Option<&RosterSnapshot>) -> BTreeMap<String, &Person> {
    let mut map = BTreeMap::new();
    let Some(snap) = snapshot else {
        return map;
    };
    for person in &snap.roster.people {
        if let Some(email) = person.key(MatchKey::WorkEmail) {
            map.insert(email, person);
        }
    }
    map
}

pub(crate) fn assess_mfa(inputs: &Inputs) -> (MfaAssessment, MfaJudgedInputs) {
    let coverage = mfa_coverage(&inputs.collection);
    if coverage.state() != CoverageState::Complete {
        return (
            MfaAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                total_users: inputs.collection.users.len(),
                active_human_users: 0,
                mfa_or_sso_users: 0,
                failing_users: 0,
                service_users: 0,
                disabled_users: 0,
                admin_holders: Vec::new(),
                evaluated_users: Vec::new(),
            },
            MfaJudgedInputs {
                complete_coverage: false,
                total_users: inputs.collection.users.len(),
                active_human_users: 0,
                failing_users: 0,
            },
        );
    }

    let grants_by_user = index_grants(&inputs.collection.grants);
    let logins_by_user = index_logins(&inputs.collection.login_history);
    let roster_by_email = index_roster_by_email(inputs.roster.as_ref());

    let selected = select_mfa_users(&inputs.collection.users);

    let mut evaluated_users = Vec::with_capacity(selected.len());
    let mut admin_holders = Vec::new();
    let mut active_human_users = 0usize;
    let mut mfa_or_sso_users = 0usize;
    let mut failing_users = 0usize;
    let mut service_users = 0usize;
    let mut disabled_users = 0usize;

    for (upper_name, u) in selected {
        let roles = grants_by_user.get(&upper_name).cloned().unwrap_or_default();
        let admin_roles: Vec<String> = roles.iter().filter(|r| is_admin_role(r)).cloned().collect();
        if !admin_roles.is_empty() {
            admin_holders.push(AdminHolder {
                user_name: u.name.clone(),
                active: u.is_active(),
                admin_roles: admin_roles.clone(),
            });
        }

        let (login_ts, has_sso_login) = logins_by_user
            .get(&upper_name)
            .copied()
            .unwrap_or((None, false));
        let last_login_at = match (u.last_success_login, login_ts) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };

        let matched_person = u
            .email
            .as_deref()
            .map(shared_leavers::normalize_email)
            .and_then(|em| roster_by_email.get(&em).copied());
        let matched_roster_person_id = matched_person.map(|p| p.id.clone());
        let matched_roster_status = matched_person.map(|p| match p.status {
            Status::Active => "active".to_owned(),
            Status::Leaver => "leaver".to_owned(),
            Status::NotStarted => "not_started".to_owned(),
            Status::Other => "other".to_owned(),
        });

        let standing = if !u.is_active() {
            disabled_users += 1;
            UserMfaStanding::DisabledOrDeleted
        } else if u.user_type.is_service() {
            service_users += 1;
            UserMfaStanding::ServiceAccount
        } else {
            active_human_users += 1;
            if u.mfa_active_at(inputs.observed_at) {
                mfa_or_sso_users += 1;
                UserMfaStanding::MfaOn
            } else if !u.has_password && has_sso_login {
                mfa_or_sso_users += 1;
                UserMfaStanding::SsoVerified
            } else if u
                .bypass_mfa_until
                .is_some_and(|until| until > inputs.observed_at)
            {
                failing_users += 1;
                UserMfaStanding::MfaBypassed
            } else {
                failing_users += 1;
                UserMfaStanding::MfaAndSsoOff
            }
        };

        evaluated_users.push(EvaluatedUser {
            user_id: u.user_id.clone(),
            name: u.name.clone(),
            login_name: u.login_name.clone(),
            email: u.email.clone(),
            user_type: u.user_type.clone(),
            active: u.is_active(),
            has_mfa: u.has_mfa,
            ext_authn_duo: u.ext_authn_duo,
            bypass_mfa_until: u.bypass_mfa_until,
            has_password: u.has_password,
            has_sso_login,
            last_login_at,
            roles,
            admin_roles,
            matched_roster_person_id,
            matched_roster_status,
            standing,
        });
    }

    evaluated_users.sort_by(|a, b| {
        (a.standing.priority(), &a.name, &a.user_id).cmp(&(
            b.standing.priority(),
            &b.name,
            &b.user_id,
        ))
    });
    let total_users = evaluated_users.len();
    let judged = MfaJudgedInputs {
        complete_coverage: true,
        total_users,
        active_human_users,
        failing_users,
    };
    let outcome = Outcome::from_contract(judged.outcome());
    (
        MfaAssessment {
            outcome,
            coverage: CoverageState::Complete,
            coverage_reasons: Vec::new(),
            total_users,
            active_human_users,
            mfa_or_sso_users,
            failing_users,
            service_users,
            disabled_users,
            admin_holders,
            evaluated_users,
        },
        judged,
    )
}

pub fn mfa_result(
    workspace: &str,
    account: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &MfaAssessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = inputs.observed_at;
    let collection_coverage = mfa_coverage(&inputs.collection);
    let collection = Collection {
        rule: MFA_RULE,
        target: Target {
            id: account.to_owned(),
            name: target_name.to_owned(),
        },
        run: CollectionRun {
            requested_scope: PERMISSIONS.iter().map(|s| (*s).to_owned()).collect(),
            window_from: None,
            as_of: observed_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at: observed_at,
        },
        coverage: rebuilt_coverage(collection_coverage.state(), collection_coverage.reasons()),
    };

    let judged = serde_json::to_value(MfaJudgedInputs {
        complete_coverage: collection_coverage.state() == CoverageState::Complete,
        total_users: assessment.total_users,
        active_human_users: assessment.active_human_users,
        failing_users: assessment.failing_users,
    })
    .unwrap_or_default();

    let mut base_observations = Vec::new();
    let role_status = |val: Option<bool>| match val {
        Some(true) => "held",
        Some(false) => "missing",
        None => "unchecked",
    };
    base_observations.push(Observation {
        key: "roles".to_owned(),
        label: "Snowflake database roles".to_owned(),
        detail: format!(
            "SECURITY_VIEWER: {}; GOVERNANCE_VIEWER: {}; OBJECT_VIEWER: {}.",
            role_status(inputs.collection.role_check.security_viewer),
            role_status(inputs.collection.role_check.governance_viewer),
            role_status(inputs.collection.role_check.object_viewer),
        ),
        source: "Snowflake SQL API IS_DATABASE_ROLE_IN_SESSION".to_owned(),
        observed_at,
    });

    if !inputs.collection.missing_roles.is_empty()
        || !inputs.collection.unreadable_views.is_empty()
        || !inputs.collection.plan_limited_views.is_empty()
        || collection_coverage.state() != CoverageState::Complete
    {
        let mut parts = Vec::new();
        if !inputs.collection.missing_roles.is_empty() {
            parts.push(format!(
                "missing roles: {}",
                inputs.collection.missing_roles.join(", ")
            ));
        }
        if !inputs.collection.unreadable_views.is_empty() {
            parts.push(format!(
                "unreadable views: {}",
                inputs.collection.unreadable_views.join(", ")
            ));
        }
        if !inputs.collection.plan_limited_views.is_empty() {
            parts.push(format!(
                "plan lacks views: {}",
                inputs.collection.plan_limited_views.join(", ")
            ));
        }
        if parts.is_empty() {
            parts.push("Snowflake SQL API returned incomplete metadata".to_owned());
        }
        base_observations.push(Observation {
            key: "evidence-gap".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: parts.join("; "),
            source: "Snowflake SQL API".to_owned(),
            observed_at,
        });
    }

    if collection_coverage.state() == CoverageState::Complete {
        let admin_detail = if assessment.admin_holders.is_empty() {
            "No user holds ACCOUNTADMIN, SECURITYADMIN, USERADMIN, SYSADMIN, or ORGADMIN."
                .to_owned()
        } else {
            assessment
                .admin_holders
                .iter()
                .map(|h| {
                    let state = if h.active { "active" } else { "disabled" };
                    format!("{} ({state}: {})", h.user_name, h.admin_roles.join(", "))
                })
                .collect::<Vec<_>>()
                .join("; ")
        };
        base_observations.push(Observation {
            key: "admin-roles".to_owned(),
            label: "Admin role holders".to_owned(),
            detail: admin_detail,
            source: "SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS".to_owned(),
            observed_at,
        });
        base_observations.push(Observation {
            key: "summary".to_owned(),
            label: "Snowflake users".to_owned(),
            detail: format!(
                "{} total users ({} active human with MFA/SSO, {} failing MFA/SSO, {} service, {} disabled/deleted).",
                assessment.total_users,
                assessment.mfa_or_sso_users,
                assessment.failing_users,
                assessment.service_users,
                assessment.disabled_users,
            ),
            source: "SNOWFLAKE.ACCOUNT_USAGE.USERS".to_owned(),
            observed_at,
        });
    }

    let description = match assessment.outcome {
        Outcome::Passed => format!(
            "All {} active human Snowflake users in {target_name} enforce MFA or passwordless SSO.",
            assessment.active_human_users
        ),
        Outcome::Failed => format!(
            "{} active human Snowflake user(s) in {target_name} lack active MFA or passwordless SSO.",
            assessment.failing_users
        ),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            format!("Snowflake MFA/SSO check in {target_name} has insufficient evidence.")
        }
    };

    let mut name_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for user in &assessment.evaluated_users {
        *name_counts.entry(user.name.as_str()).or_default() += 1;
    }

    let build_with_users = |keep: usize| {
        let mut observations = base_observations.clone();
        for user in &assessment.evaluated_users[..keep] {
            let state = if user.active { "active" } else { "disabled" };
            let auth = match user.standing {
                UserMfaStanding::MfaOn => "MFA on",
                UserMfaStanding::SsoVerified => "SSO verified (no password)",
                UserMfaStanding::MfaBypassed => "MFA bypassed (failing)",
                UserMfaStanding::MfaAndSsoOff => "MFA off and no SSO (failing)",
                UserMfaStanding::ServiceAccount => "service account",
                UserMfaStanding::DisabledOrDeleted => "disabled/deleted",
            };
            let roles_text = if user.roles.is_empty() {
                "none".to_owned()
            } else {
                user.roles.join(", ")
            };
            let roster_text = match (&user.matched_roster_person_id, &user.matched_roster_status) {
                (Some(id), Some(st)) => format!("; roster: {id} ({st})"),
                _ => String::new(),
            };
            let key = if name_counts.get(user.name.as_str()).copied().unwrap_or(0) > 1 {
                format!(
                    "user-{}-{}-{}",
                    user.standing.priority(),
                    user.name,
                    user.user_id
                )
            } else {
                format!("user-{}-{}", user.standing.priority(), user.name)
            };
            observations.push(Observation {
                key,
                label: format!("User {}", user.name),
                detail: format!(
                    "type: {}; state: {state}; auth: {auth}; last login: {}; roles: {roles_text}{roster_text}.",
                    user.user_type.label(),
                    format_when(user.last_login_at, "never"),
                ),
                source: "SNOWFLAKE.ACCOUNT_USAGE.USERS".to_owned(),
                observed_at,
            });
        }
        if keep < assessment.evaluated_users.len() {
            let omitted = assessment.evaluated_users.len() - keep;
            observations.push(Observation {
                key: "unlisted-users".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!("{omitted} more Snowflake users are counted in the summary and omitted to keep the export bounded."),
                source: "SNOWFLAKE.ACCOUNT_USAGE.USERS".to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection.clone(),
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
    };

    shared_leavers::fit_within_export(
        workspace,
        assessment.evaluated_users.len(),
        build_with_users,
    )
}

#[derive(Clone, Debug)]
struct SnowflakeAccount<'a>(&'a SnowflakeUser);

impl shared_leavers::Account for SnowflakeAccount<'_> {
    type Inactive = &'static str;

    fn id(&self) -> &str {
        &self.0.user_id
    }

    fn emails(&self) -> impl Iterator<Item = &str> {
        self.0.email.as_deref().into_iter()
    }

    fn inactive(&self) -> Option<&'static str> {
        self.0.inactive_reason()
    }
}

fn leaver_snowflake_coverage(c: &CollectionOutput) -> Coverage {
    let observed_any = !c.users.is_empty();
    let mut coverage = Coverage::complete();
    if let Some(err) = c.role_check_error {
        coverage = coverage.and(observed_any, coverage_reason(err));
    } else if c.role_check.missing_any_required() || !c.role_check.has_all_required() {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    if let Some(err) = c.users_error {
        coverage = coverage.and(observed_any, coverage_reason(err));
    } else if c.users.is_empty() {
        coverage = coverage.and(false, CoverageReason::SourceUnavailable);
    }
    coverage
}

pub(crate) fn assess_leavers(
    inputs: &Inputs,
    settings: &Settings,
) -> (LeaversAssessment, shared_leavers::LeaverInputs) {
    let coverage = leaver_snowflake_coverage(&inputs.collection);
    if coverage.state() != CoverageState::Complete {
        return (
            LeaversAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                blocking_settings: Vec::new(),
                leavers_total: 0,
                leavers_active_past_grace: 0,
                leavers_inactive_or_absent: 0,
                leavers_within_grace: 0,
                leavers_undecided: 0,
            },
            shared_leavers::LeaverInputs::unevaluated(None),
        );
    }
    if !inputs.hr_roster_conflicts.is_empty() {
        let cov = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            LeaversAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: cov.state(),
                coverage_reasons: cov.reasons().to_vec(),
                blocking_settings: Vec::new(),
                leavers_total: 0,
                leavers_active_past_grace: 0,
                leavers_inactive_or_absent: 0,
                leavers_within_grace: 0,
                leavers_undecided: 0,
            },
            shared_leavers::LeaverInputs::unevaluated(None),
        );
    }
    let Some(snap) = inputs.roster.as_ref().filter(|s| s.roster.complete) else {
        let cov = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            LeaversAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: cov.state(),
                coverage_reasons: cov.reasons().to_vec(),
                blocking_settings: Vec::new(),
                leavers_total: 0,
                leavers_active_past_grace: 0,
                leavers_inactive_or_absent: 0,
                leavers_within_grace: 0,
                leavers_undecided: 0,
            },
            shared_leavers::LeaverInputs::unevaluated(None),
        );
    };
    if shared_leavers::roster_is_in_future(snap.roster.as_of, inputs.observed_at) {
        let cov = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            LeaversAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: cov.state(),
                coverage_reasons: cov.reasons().to_vec(),
                blocking_settings: Vec::new(),
                leavers_total: 0,
                leavers_active_past_grace: 0,
                leavers_inactive_or_absent: 0,
                leavers_within_grace: 0,
                leavers_undecided: 0,
            },
            shared_leavers::LeaverInputs::unevaluated(None),
        );
    }
    let max_age_days = shared_leavers::max_roster_age_days(settings);
    if let Some(max_days) = max_age_days
        && shared_leavers::roster_is_stale(snap.roster.as_of, inputs.observed_at, max_days)
    {
        let cov = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            LeaversAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: cov.state(),
                coverage_reasons: cov.reasons().to_vec(),
                blocking_settings: Vec::new(),
                leavers_total: 0,
                leavers_active_past_grace: 0,
                leavers_inactive_or_absent: 0,
                leavers_within_grace: 0,
                leavers_undecided: 0,
            },
            shared_leavers::LeaverInputs::unevaluated(Some(snap.roster.as_of)),
        );
    }

    let grace = shared_leavers::grace_days(settings);
    let today = inputs.observed_at.date_naive();
    let accounts = select_leaver_accounts(&inputs.collection.users);
    let evaluation = shared_leavers::evaluate_with_conflicts(
        &accounts,
        &snap.roster.people,
        &snap.roster.conflicts,
        grace,
        today,
    );
    let leavers_total = evaluation.leavers.len();
    let leavers_active_past_grace =
        evaluation.count(|s| matches!(s, SharedStanding::ActiveAfterGrace));
    let leavers_inactive_or_absent = evaluation.count(SharedStanding::passes);
    let leavers_within_grace = evaluation.count(|s| matches!(s, SharedStanding::NotDue));
    let leavers_undecided = evaluation.count(SharedStanding::undecided);
    let waiting_grace = evaluation.count(|s| matches!(s, SharedStanding::GraceNotSet));

    let mut blocking_settings = Vec::new();
    if waiting_grace > 0 {
        blocking_settings.push(LEAVER_GRACE_DAYS.key.to_owned());
    }
    if max_age_days.is_none() {
        blocking_settings.push(MAX_ROSTER_AGE_DAYS.key.to_owned());
    }
    let conflicts = snap.roster.conflicts.len();
    let outcome = if max_age_days.is_none()
        || (evaluation.outcome != ContractOutcome::Failed && conflicts > 0)
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::from_contract(evaluation.outcome)
    };
    let cov = if !blocking_settings.is_empty() && outcome == Outcome::InsufficientEvidence {
        Coverage::complete().and(true, CoverageReason::SettingNotSet)
    } else {
        Coverage::complete()
    };
    let judged_inputs =
        shared_leavers::LeaverInputs::evaluated_v2(&evaluation, snap.roster.as_of, conflicts);

    (
        LeaversAssessment {
            outcome,
            coverage: cov.state(),
            coverage_reasons: cov.reasons().to_vec(),
            blocking_settings,
            leavers_total,
            leavers_active_past_grace,
            leavers_inactive_or_absent,
            leavers_within_grace,
            leavers_undecided,
        },
        judged_inputs,
    )
}

pub fn leavers_result(
    workspace: &str,
    account: &str,
    target_name: &str,
    inputs: &Inputs,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = inputs.observed_at;
    let (assessment, judged_inputs) = assess_leavers(inputs, settings);
    let collection = Collection {
        rule: LEAVERS_RULE,
        target: Target {
            id: account.to_owned(),
            name: target_name.to_owned(),
        },
        run: CollectionRun {
            requested_scope: PERMISSIONS.iter().map(|s| (*s).to_owned()).collect(),
            window_from: None,
            as_of: observed_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at: observed_at,
        },
        coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
    };
    let judged_json = serde_json::to_value(judged_inputs).unwrap_or_default();

    let mut base_facts = Vec::new();
    let sf_coverage = leaver_snowflake_coverage(&inputs.collection);
    if sf_coverage.state() != CoverageState::Complete {
        base_facts.push(Observation {
            key: "evidence-gap-snowflake".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: "Snowflake database roles or SNOWFLAKE.ACCOUNT_USAGE.USERS could not be read in full.".to_owned(),
            source: "Snowflake SQL API".to_owned(),
            observed_at,
        });
    } else if !inputs.hr_roster_conflicts.is_empty() {
        base_facts.push(shared_leavers::missing_roster_gap(
            hr_roster::LatestRef::Multiple(&inputs.hr_roster_conflicts),
            observed_at,
        ));
    } else if let Some(snap) = inputs.roster.as_ref() {
        let recorded = snap.clone().into_recorded();
        base_facts.push(shared_leavers::roster_fact(&recorded, observed_at));
        if !snap.roster.complete {
            base_facts.push(shared_leavers::missing_roster_gap(
                hr_roster::LatestRef::One(&recorded),
                observed_at,
            ));
        } else if shared_leavers::roster_is_in_future(snap.roster.as_of, observed_at) {
            base_facts.push(Observation {
                key: "evidence-gap-roster-clock".to_owned(),
                label: "Evidence gap".to_owned(),
                detail:
                    "Latest complete HR people roster is timestamped later than this run finished."
                        .to_owned(),
                source: "Open Compliance people roster".to_owned(),
                observed_at,
            });
        } else if let Some(max_days) = shared_leavers::max_roster_age_days(settings)
            && shared_leavers::roster_is_stale(snap.roster.as_of, observed_at, max_days)
        {
            base_facts.push(Observation {
                key: "evidence-gap-roster-age".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: format!("Latest complete HR people roster exceeds configured maximum age of {max_days} days."),
                source: "Open Compliance people roster".to_owned(),
                observed_at,
            });
        }
    } else {
        base_facts.push(shared_leavers::missing_roster_gap(
            hr_roster::LatestRef::None,
            observed_at,
        ));
    }

    if assessment.coverage == CoverageState::Complete || !assessment.blocking_settings.is_empty() {
        base_facts.push(Observation {
            key: "summary".to_owned(),
            label: "People who left".to_owned(),
            detail: format!(
                "{} total leavers: {} active past grace, {} disabled/deleted/no account, {} within grace, {} undecided.",
                assessment.leavers_total,
                assessment.leavers_active_past_grace,
                assessment.leavers_inactive_or_absent,
                assessment.leavers_within_grace,
                assessment.leavers_undecided,
            ),
            source: "SNOWFLAKE.ACCOUNT_USAGE.USERS and HR people roster".to_owned(),
            observed_at,
        });
    }

    let description = match assessment.outcome {
        Outcome::Passed => format!(
            "All {} HR leavers in {target_name} have no enabled Snowflake account past grace.",
            assessment.leavers_total
        ),
        Outcome::Failed => format!(
            "{} HR leaver(s) still hold an enabled Snowflake account in {target_name} past grace.",
            assessment.leavers_active_past_grace
        ),
        Outcome::NotApplicable => {
            format!("No HR leaver in {target_name} is past the leaver grace period.")
        }
        Outcome::InsufficientEvidence => {
            format!("Snowflake leaver check in {target_name} has insufficient evidence.")
        }
    };

    let grace = shared_leavers::grace_days(settings);
    let today = observed_at.date_naive();
    let accounts = select_leaver_accounts(&inputs.collection.users);
    let complete_snap = inputs.roster.as_ref().filter(|s| {
        sf_coverage.state() == CoverageState::Complete
            && inputs.hr_roster_conflicts.is_empty()
            && s.roster.complete
            && !shared_leavers::roster_is_in_future(s.roster.as_of, observed_at)
            && !shared_leavers::max_roster_age_days(settings)
                .is_some_and(|d| shared_leavers::roster_is_stale(s.roster.as_of, observed_at, d))
    });

    if let Some(snap) = complete_snap {
        let evaluation = shared_leavers::evaluate_with_conflicts(
            &accounts,
            &snap.roster.people,
            &snap.roster.conflicts,
            grace,
            today,
        );
        let source_label = snap.roster.source_label(snap.provider);
        let conflict_facts = hr_roster::conflict_observations(&snap.roster.conflicts, observed_at);
        let failing_count = evaluation
            .leavers
            .iter()
            .take_while(|l| l.standing.order() == 0)
            .count();
        let total = evaluation.leavers.len();
        let listable = total + conflict_facts.len();
        shared_leavers::fit_within_export(workspace, listable, |kept| {
            let kept_failing = kept.min(failing_count);
            let kept_conflicts = (kept - kept_failing).min(conflict_facts.len());
            let kept_rest = kept - kept_failing - kept_conflicts;
            let kept_leavers = kept_failing + kept_rest;

            let mut obs = base_facts.clone();
            obs.extend(conflict_facts[..kept_conflicts].iter().cloned());
            if kept_conflicts < conflict_facts.len() {
                obs.push(shared_leavers::unlisted_conflicts_fact(
                    conflict_facts.len() - kept_conflicts,
                    observed_at,
                ));
            }
            obs.extend(evaluation.leavers[..kept_leavers].iter().map(|leaver| {
                let email = leaver
                    .person
                    .work_email
                    .as_deref()
                    .unwrap_or("no work email");
                let acct = leaver
                    .account
                    .map_or("no Snowflake account".to_owned(), |a| {
                        format!(
                            "Snowflake user {} ({})",
                            a.0.name,
                            a.0.inactive_reason().unwrap_or("active")
                        )
                    });
                let detail = match leaver.standing {
                    SharedStanding::ActiveAfterGrace => format!(
                        "{email} left on {}; {acct} remains enabled past {} grace days.",
                        leaver
                            .person
                            .end_date
                            .map_or_else(|| "unknown".to_owned(), shared_leavers::day),
                        grace.unwrap_or(0)
                    ),
                    SharedStanding::Inactive(reason) => format!("{email} has {acct} ({reason})."),
                    SharedStanding::NoAccount => format!("{email} has no Snowflake account."),
                    SharedStanding::NotDue => format!("{email} is within the grace period."),
                    SharedStanding::GraceNotSet => {
                        format!("{email} is still active; leaver grace days unset.")
                    }
                    SharedStanding::NoEndDate => format!("{email} has no end date recorded."),
                    SharedStanding::NoWorkEmail => "Leaver has no work email on roster.".to_owned(),
                    SharedStanding::Ambiguous => {
                        format!("{email} matched multiple accounts or roster entries.")
                    }
                };
                Observation {
                    key: shared_leavers::leaver_key(leaver.standing.order(), &leaver.person.id),
                    label: if leaver.standing == SharedStanding::ActiveAfterGrace {
                        "Enabled leaver".to_owned()
                    } else if leaver.standing.passes() {
                        "Leaver cleared".to_owned()
                    } else {
                        "Undecided leaver".to_owned()
                    },
                    detail,
                    source: format!("{source_label} and SNOWFLAKE.ACCOUNT_USAGE.USERS"),
                    observed_at,
                }
            }));
            if kept_leavers < total {
                obs.push(shared_leavers::unlisted_leavers_fact(
                    total - kept_leavers,
                    &source_label,
                    observed_at,
                ));
            }
            CheckResult::new(
                collection.clone(),
                assessment.outcome.contract(),
                obs,
                description.clone(),
            )
            .with_blocking_settings(assessment.blocking_settings.iter().map(String::as_str))
            .with_judged(judged_json.clone())
            .with_settings(settings.clone())
        })
    } else {
        CheckResult::new(
            collection,
            assessment.outcome.contract(),
            base_facts,
            description,
        )
        .with_blocking_settings(assessment.blocking_settings.iter().map(String::as_str))
        .with_judged(judged_json)
        .with_settings(settings.clone())
    }
}

#[cfg(test)]
mod tests {
    use chrono::NaiveDate;

    use super::*;
    use crate::{
        connector_contract::portable, hr_roster::Roster, snowflake::model::RoleCheckState,
        test_settings::Value as SettingValue,
    };

    fn ts(date: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(date)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn base_user(name: &str, email: Option<&str>, has_mfa: bool, disabled: bool) -> SnowflakeUser {
        SnowflakeUser {
            user_id: format!("id-{name}"),
            name: name.to_owned(),
            login_name: name.to_owned(),
            display_name: Some(name.to_owned()),
            email: email.map(str::to_owned),
            user_type: SnowflakeUserType::Person,
            disabled,
            deleted_on: None,
            has_mfa,
            ext_authn_duo: false,
            bypass_mfa_until: None,
            has_password: true,
            last_success_login: Some(ts("2026-12-10T10:00:00Z")),
        }
    }

    fn full_collection(users: Vec<SnowflakeUser>) -> CollectionOutput {
        CollectionOutput {
            role_check: RoleCheckState {
                security_viewer: Some(true),
                governance_viewer: Some(true),
                object_viewer: Some(true),
            },
            users,
            grants: vec![RoleGrant {
                role: "ACCOUNTADMIN".to_owned(),
                grantee_name: "ALICE".to_owned(),
                granted_to: "USER".to_owned(),
            }],
            login_history: vec![],
            ..CollectionOutput::default()
        }
    }

    fn leaver_settings() -> Settings {
        Settings::defaults(LEAVERS_PARAMETERS.parameters)
            .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 0 })
            .with(MAX_ROSTER_AGE_DAYS.key, SettingValue::Days { days: 7 })
    }

    fn sample_roster(observed: DateTime<Utc>, status: Status, email: &str) -> RosterSnapshot {
        RosterSnapshot {
            provider: Provider::Rippling,
            roster: Roster {
                sources: vec![],
                as_of: observed - chrono::Duration::hours(2),
                complete: true,
                conflicts: vec![],
                people: vec![Person {
                    id: "p-1".to_owned(),
                    status,
                    source_status: "terminated".to_owned(),
                    start_date: None,
                    end_date: Some(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()),
                    work_email: Some(email.to_owned()),
                    manager_id: None,
                    department: None,
                    title: None,
                    sources: vec![],
                    country: None,
                    candidate_id: None,
                    screening: None,
                }],
            },
        }
    }

    #[test]
    fn mfa_on_and_sso_pass_and_report_admin_holders_and_replay_offline() {
        let now = ts("2026-12-12T12:00:00Z");
        let mut sso_user = base_user("BOB", Some("bob@example.com"), false, false);
        sso_user.has_password = false;
        let mut svc = base_user("SVC_ETL", None, false, false);
        svc.user_type = SnowflakeUserType::Service;

        let mut collection = full_collection(vec![
            base_user("ALICE", Some("alice@example.com"), true, false),
            sso_user,
            svc,
        ]);
        collection.login_history.push(LoginEvent {
            user_name: "BOB".to_owned(),
            event_timestamp: ts("2026-12-11T08:00:00Z"),
            first_authentication_factor: Some("SAML2".to_owned()),
            second_authentication_factor: None,
        });

        let inputs = Inputs {
            observed_at: now,
            roster: Some(sample_roster(now, Status::Active, "alice@example.com")),
            hr_roster_conflicts: vec![],
            collection,
        };
        let settings = RuleSettings {
            leavers: leaver_settings(),
        };
        let receipt = Receipt::new("ACME-PROD", inputs.clone(), &settings);
        assert_eq!(receipt.mfa_assessment.outcome, Outcome::Passed);
        assert_eq!(receipt.mfa_assessment.admin_holders.len(), 1);
        assert_eq!(receipt.mfa_assessment.admin_holders[0].user_name, "ALICE");
        assert_eq!(receipt.replay_mfa(), receipt.mfa_assessment);

        let check = mfa_result(
            "ws-1",
            "ACME-PROD",
            "ACME-PROD",
            &inputs,
            &receipt.mfa_assessment,
            now - chrono::Duration::seconds(5),
        );
        assert_eq!(check.outcome(), ContractOutcome::Passed);
        let bundle = portable::export("ws-1", &check).unwrap();
        let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
        assert_eq!(verified.outcome, ContractOutcome::Passed);
    }

    #[test]
    fn mfa_off_fails_and_replays_offline() {
        let now = ts("2026-12-12T12:00:00Z");
        let inputs = Inputs {
            observed_at: now,
            roster: None,
            hr_roster_conflicts: vec![],
            collection: full_collection(vec![base_user(
                "ALICE",
                Some("alice@example.com"),
                false,
                false,
            )]),
        };
        let receipt = Receipt::new("ACME-PROD", inputs.clone(), &RuleSettings::defaults());
        assert_eq!(receipt.mfa_assessment.outcome, Outcome::Failed);
        assert_eq!(receipt.mfa_assessment.failing_users, 1);
        assert_eq!(receipt.replay_mfa(), receipt.mfa_assessment);

        let check = mfa_result(
            "ws-1",
            "ACME-PROD",
            "ACME-PROD",
            &inputs,
            &receipt.mfa_assessment,
            now,
        );
        let bundle = portable::export("ws-1", &check).unwrap();
        assert_eq!(
            bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
            ContractOutcome::Failed
        );
    }

    #[test]
    fn enabled_leaver_fails_and_disabled_leaver_passes_with_offline_replay() {
        let now = ts("2026-12-12T12:00:00Z");
        let settings = RuleSettings {
            leavers: leaver_settings(),
        };

        let enabled_inputs = Inputs {
            observed_at: now,
            roster: Some(sample_roster(now, Status::Leaver, "leaver@example.com")),
            hr_roster_conflicts: vec![],
            collection: full_collection(vec![base_user(
                "LEAVER",
                Some("leaver@example.com"),
                true,
                false,
            )]),
        };
        let enabled_receipt = Receipt::new("ACME-PROD", enabled_inputs.clone(), &settings);
        assert_eq!(enabled_receipt.leavers_assessment.outcome, Outcome::Failed);
        assert_eq!(
            enabled_receipt.replay_leavers(&settings.leavers),
            enabled_receipt.leavers_assessment
        );

        let enabled_check = leavers_result(
            "ws-1",
            "ACME-PROD",
            "ACME-PROD",
            &enabled_inputs,
            &settings.leavers,
            now,
        );
        let bundle = portable::export("ws-1", &enabled_check).unwrap();
        assert_eq!(
            bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
            ContractOutcome::Failed
        );

        let disabled_inputs = Inputs {
            observed_at: now,
            roster: Some(sample_roster(now, Status::Leaver, "leaver@example.com")),
            hr_roster_conflicts: vec![],
            collection: full_collection(vec![base_user(
                "LEAVER",
                Some("leaver@example.com"),
                true,
                true,
            )]),
        };
        let disabled_receipt = Receipt::new("ACME-PROD", disabled_inputs.clone(), &settings);
        assert_eq!(disabled_receipt.leavers_assessment.outcome, Outcome::Passed);
        let disabled_check = leavers_result(
            "ws-1",
            "ACME-PROD",
            "ACME-PROD",
            &disabled_inputs,
            &settings.leavers,
            now,
        );
        let bundle2 = portable::export("ws-1", &disabled_check).unwrap();
        assert_eq!(
            bundle2.replay_judged(RULES, &JUDGES).unwrap().outcome,
            ContractOutcome::Passed
        );
    }

    #[test]
    fn missing_role_unreadable_view_and_plan_gap_give_insufficient_evidence() {
        let now = ts("2026-12-12T12:00:00Z");
        let settings = RuleSettings {
            leavers: leaver_settings(),
        };

        // 1. Missing database role.
        let mut missing_role = full_collection(vec![base_user(
            "ALICE",
            Some("alice@example.com"),
            false,
            false,
        )]);
        missing_role.role_check.governance_viewer = Some(false);
        missing_role.missing_roles = vec!["SNOWFLAKE.GOVERNANCE_VIEWER".to_owned()];
        let r1 = Receipt::new(
            "ACME-PROD",
            Inputs {
                observed_at: now,
                roster: Some(sample_roster(now, Status::Leaver, "alice@example.com")),
                hr_roster_conflicts: vec![],
                collection: missing_role,
            },
            &settings,
        );
        assert_eq!(r1.mfa_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(r1.leavers_assessment.outcome, Outcome::InsufficientEvidence);

        // 2. Unreadable view / failed statement.
        let mut unreadable = full_collection(vec![]);
        unreadable.users_error = Some(SourceError::SourceUnavailable);
        unreadable.unreadable_views = vec!["SNOWFLAKE.ACCOUNT_USAGE.USERS".to_owned()];
        let r2 = Receipt::new(
            "ACME-PROD",
            Inputs {
                observed_at: now,
                roster: Some(sample_roster(now, Status::Leaver, "alice@example.com")),
                hr_roster_conflicts: vec![],
                collection: unreadable,
            },
            &settings,
        );
        assert_eq!(r2.mfa_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(r2.leavers_assessment.outcome, Outcome::InsufficientEvidence);

        // 3. Plan lacks view.
        let mut plan_gap = full_collection(vec![base_user(
            "ALICE",
            Some("alice@example.com"),
            true,
            false,
        )]);
        plan_gap.grants_error = Some(SourceError::OutOfLicence);
        plan_gap.plan_limited_views = vec!["SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS".to_owned()];
        let r3 = Receipt::new(
            "ACME-PROD",
            Inputs {
                observed_at: now,
                roster: Some(sample_roster(now, Status::Leaver, "alice@example.com")),
                hr_roster_conflicts: vec![],
                collection: plan_gap,
            },
            &settings,
        );
        assert_eq!(r3.mfa_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            r3.mfa_assessment.coverage_reasons,
            vec![CoverageReason::OutOfLicence]
        );
    }

    #[test]
    fn passwordless_saml2_assertion_sso_passes_mfa_rule() {
        let now = ts("2026-12-12T12:00:00Z");
        let mut sso_user = base_user("BOB", Some("bob@example.com"), false, false);
        sso_user.has_password = false;

        let mut collection = full_collection(vec![sso_user]);
        collection.login_history.push(LoginEvent {
            user_name: "BOB".to_owned(),
            event_timestamp: ts("2026-12-11T08:00:00Z"),
            first_authentication_factor: Some("SAML2_ASSERTION".to_owned()),
            second_authentication_factor: None,
        });

        let inputs = Inputs {
            observed_at: now,
            roster: None,
            hr_roster_conflicts: vec![],
            collection,
        };
        let receipt = Receipt::new("ACME-PROD", inputs.clone(), &RuleSettings::defaults());
        assert_eq!(receipt.mfa_assessment.outcome, Outcome::Passed);
        assert_eq!(receipt.mfa_assessment.evaluated_users.len(), 1);
        assert_eq!(
            receipt.mfa_assessment.evaluated_users[0].standing,
            UserMfaStanding::SsoVerified
        );

        let check = mfa_result(
            "ws-1",
            "ACME-PROD",
            "ACME-PROD",
            &inputs,
            &receipt.mfa_assessment,
            now,
        );
        let bundle = portable::export("ws-1", &check).unwrap();
        assert_eq!(
            bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
            ContractOutcome::Passed
        );
    }

    #[test]
    fn mfa_rule_preserves_live_user_over_historical_deleted_row_in_both_orders() {
        let now = ts("2026-12-12T12:00:00Z");
        let mut deleted = base_user("ALICE", Some("alice@example.com"), true, false);
        deleted.user_id = "100".to_owned();
        deleted.deleted_on = Some(ts("2026-06-01T00:00:00Z"));

        let mut live_mfa_off = base_user("ALICE", Some("alice@example.com"), false, false);
        live_mfa_off.user_id = "200".to_owned();

        for rows in [
            vec![live_mfa_off.clone(), deleted.clone()],
            vec![deleted.clone(), live_mfa_off.clone()],
        ] {
            let receipt = Receipt::new(
                "ACME-PROD",
                Inputs {
                    observed_at: now,
                    roster: None,
                    hr_roster_conflicts: vec![],
                    collection: full_collection(rows),
                },
                &RuleSettings::defaults(),
            );
            assert_eq!(receipt.mfa_assessment.outcome, Outcome::Failed);
            assert_eq!(receipt.mfa_assessment.active_human_users, 1);
            assert_eq!(receipt.mfa_assessment.failing_users, 1);
            assert_eq!(receipt.mfa_assessment.evaluated_users.len(), 1);
            assert_eq!(receipt.mfa_assessment.evaluated_users[0].user_id, "200");
        }

        // Two distinct live rows with the same name must both be evaluated so a failing row
        // cannot be dropped.
        let mut live_mfa_on = base_user("ALICE", Some("alice@example.com"), true, false);
        live_mfa_on.user_id = "201".to_owned();
        let receipt = Receipt::new(
            "ACME-PROD",
            Inputs {
                observed_at: now,
                roster: None,
                hr_roster_conflicts: vec![],
                collection: full_collection(vec![live_mfa_off, live_mfa_on]),
            },
            &RuleSettings::defaults(),
        );
        assert_eq!(receipt.mfa_assessment.outcome, Outcome::Failed);
        assert_eq!(receipt.mfa_assessment.evaluated_users.len(), 2);
        assert_eq!(receipt.mfa_assessment.failing_users, 1);
    }

    #[test]
    fn leavers_rule_ignores_historical_deleted_rows_in_both_orders_and_keeps_live_duplicates_ambiguous()
    {
        let now = ts("2026-12-12T12:00:00Z");
        let settings = RuleSettings {
            leavers: leaver_settings(),
        };

        // 1. Historical deleted row + currently active account past grace -> Failed in both orders.
        let mut deleted_bob = base_user("BOB_OLD", Some("bob@example.com"), true, false);
        deleted_bob.user_id = "100".to_owned();
        deleted_bob.deleted_on = Some(ts("2026-02-01T00:00:00Z"));
        let mut active_bob = base_user("BOB", Some("bob@example.com"), true, false);
        active_bob.user_id = "200".to_owned();

        for rows in [
            vec![active_bob.clone(), deleted_bob.clone()],
            vec![deleted_bob.clone(), active_bob.clone()],
        ] {
            let inputs = Inputs {
                observed_at: now,
                roster: Some(sample_roster(now, Status::Leaver, "bob@example.com")),
                hr_roster_conflicts: vec![],
                collection: full_collection(rows),
            };
            let receipt = Receipt::new("ACME-PROD", inputs.clone(), &settings);
            assert_eq!(receipt.leavers_assessment.outcome, Outcome::Failed);
            assert_eq!(receipt.leavers_assessment.leavers_active_past_grace, 1);
            assert_eq!(receipt.leavers_assessment.leavers_undecided, 0);
            let check = leavers_result(
                "ws-1",
                "ACME-PROD",
                "ACME-PROD",
                &inputs,
                &settings.leavers,
                now,
            );
            assert_eq!(check.outcome(), ContractOutcome::Failed);
            let bundle = portable::export("ws-1", &check).unwrap();
            assert_eq!(
                bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
                ContractOutcome::Failed
            );
        }

        // 2. Two historical deleted rows for the same leaver (zero live rows) -> Passed in both orders.
        let mut deleted_carol_1 = base_user("CAROL_1", Some("carol@example.com"), true, false);
        deleted_carol_1.user_id = "300".to_owned();
        deleted_carol_1.deleted_on = Some(ts("2026-02-01T00:00:00Z"));
        let mut deleted_carol_2 = base_user("CAROL_2", Some("carol@example.com"), true, false);
        deleted_carol_2.user_id = "301".to_owned();
        deleted_carol_2.deleted_on = Some(ts("2026-06-01T00:00:00Z"));

        for rows in [
            vec![deleted_carol_1.clone(), deleted_carol_2.clone()],
            vec![deleted_carol_2.clone(), deleted_carol_1.clone()],
        ] {
            let inputs = Inputs {
                observed_at: now,
                roster: Some(sample_roster(now, Status::Leaver, "carol@example.com")),
                hr_roster_conflicts: vec![],
                collection: full_collection(rows),
            };
            let receipt = Receipt::new("ACME-PROD", inputs.clone(), &settings);
            assert_eq!(receipt.leavers_assessment.outcome, Outcome::Passed);
            assert_eq!(receipt.leavers_assessment.leavers_inactive_or_absent, 1);
            assert_eq!(receipt.leavers_assessment.leavers_undecided, 0);
            let check = leavers_result(
                "ws-1",
                "ACME-PROD",
                "ACME-PROD",
                &inputs,
                &settings.leavers,
                now,
            );
            assert_eq!(check.outcome(), ContractOutcome::Passed);
        }

        // 3. Two genuine non-deleted accounts sharing a leaver's email remain Ambiguous.
        let mut live_dave_1 = base_user("DAVE_1", Some("dave@example.com"), true, false);
        live_dave_1.user_id = "400".to_owned();
        let mut live_dave_2 = base_user("DAVE_2", Some("dave@example.com"), true, false);
        live_dave_2.user_id = "401".to_owned();
        let inputs = Inputs {
            observed_at: now,
            roster: Some(sample_roster(now, Status::Leaver, "dave@example.com")),
            hr_roster_conflicts: vec![],
            collection: full_collection(vec![live_dave_1, live_dave_2]),
        };
        let receipt = Receipt::new("ACME-PROD", inputs, &settings);
        assert_eq!(
            receipt.leavers_assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(receipt.leavers_assessment.leavers_undecided, 1);
    }
}
