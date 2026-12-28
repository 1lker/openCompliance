//! The administrator multi-factor rule over the operator-confirmed roster, as a pure function
//! of what one collection observed. A stored receipt carries every input, so [`assess`] replays
//! it offline to the outcome the run recorded.
//!
//! Enrollment and enforcement are separate parts and never merged: an account with a strong
//! factor enrolled whose Admin Console policy still admits one factor is enrolled, not enforced.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    admin_roster,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        identity_evidence::{
            AccountObservation, AccountOutcome, AccountStanding, IdentityEvidence, IdentityReceipt,
        },
        rebuilt_coverage,
    },
};

pub use crate::connector_contract::identity_evidence::{
    Difference, DifferenceKind, Enforcement, Enrollment, Outcome, Part,
};

/// Lists users and their factors, authenticator enrollments and groups.
pub const USERS_SCOPE: &str = "okta.users.read";
/// Lists the users who hold an admin role, and the roles of users and groups.
pub(crate) const ROLES_SCOPE: &str = "okta.roles.read";
/// Lists groups and their members, for roles held through a group.
pub(crate) const GROUPS_SCOPE: &str = "okta.groups.read";
/// Reads the Admin Console authentication policy and its rules.
pub(crate) const POLICIES_SCOPE: &str = "okta.policies.read";
/// Every scope the token request asks for; each is read-only.
pub const SCOPES: [&str; 4] = [USERS_SCOPE, ROLES_SCOPE, GROUPS_SCOPE, POLICIES_SCOPE];

pub const RULE_VERSION: &str = "okta.admin-mfa@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "okta.admin-mfa",
    version: RULE_VERSION,
    provider: Provider::Okta,
    permissions: &SCOPES,
    check_prefix: "okta-admin-mfa",
    record_addressed: true,
    title: "Administrator multi-factor authentication",
    statement: "Every account in the confirmed Okta administrator roster must have an active factor that proves possession of a device or key, such as Okta Verify, a security key, a one-time code app, SMS or a voice call, never only a password, security question or email, and the Admin Console authentication policy must require two factors for it. An account whose only factors are SMS or voice calls passes and is marked as such. Deactivated, suspended and excluded administrators are listed separately.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The administrators of one Okta org: every user who holds an admin role directly or through a group.",
    how_to_fix: "Enrol every administrator in a factor that proves possession of a device or key, preferably Okta Verify or a security key rather than SMS or a voice call, set every rule of the Okta Admin Console authentication policy that allows access to require two factors, and remove admin roles from accounts that are not on the roster.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Finds every administrator from role assignments, direct and through groups, compares them with the confirmed roster, and for each roster account reads its status, enrolled factors and the Admin Console policy rules that apply to it.",
        passes_when: "Every active account in the roster has an active factor that proves possession of a device or key, SMS and voice calls included, and every Admin Console rule that admits it requires two factors, and no administrator is outside the roster or an unexpired exclusion.",
        fails_when: "An active account in the roster has no such factor, or an Admin Console rule that admits it allows one factor.",
        insufficient_when: "The roster is empty, a role, group, user, factor or policy listing could not be read in full, a scope was not granted, an administrator is outside the roster, a roster account no longer holds a role, or a rule's verification cannot be decided.",
        ..RuleVersion::BASE
    }],
};

const SOURCE: &str = "Okta Management API";
const COLLECTOR_VERSION: &str = "okta-admin-collector@1";
/// Okta user status of a deactivated account.
pub(crate) const DEACTIVATED: &str = "DEPROVISIONED";
/// Okta user status of a suspended account.
pub(crate) const SUSPENDED: &str = "SUSPENDED";
/// Factor and policy rule status of one in force.
const ACTIVE: &str = "ACTIVE";
/// The factor types that prove possession of a device or key. Okta's other factor types do not
/// count: a security question (`question`), email, and any type Okta adds that is not listed here.
pub(crate) const POSSESSION_FACTOR_TYPES: [&str; 9] = [
    "push",
    "signed_nonce",
    "token:software:totp",
    "token:hotp",
    "token:hardware",
    "token",
    "webauthn",
    "u2f",
    "web",
];
/// The factor types that reach the person over the telephone network, SMS and voice call. They
/// count as enrolled; an account whose only counted factors are these reads `SMS or voice only`.
pub(crate) const TELEPHONE_FACTOR_TYPES: [&str; 2] = ["sms", "call"];
/// The authenticator type of a phone, which Okta Identity Engine uses for SMS and voice call.
const PHONE_AUTHENTICATOR_TYPE: &str = "phone";
/// Authenticator types whose enrollment never counts: a password, a security question and email.
const WEAK_AUTHENTICATOR_TYPES: [&str; 3] = ["password", "security_question", "email"];
const ALLOW: &str = "ALLOW";
const ASSURANCE: &str = "ASSURANCE";
const SINGLE_FACTOR: &str = "1FA";
const TWO_FACTORS: &str = "2FA";

/// Why a part of the collection did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaSourceError)]
pub enum SourceError {
    /// The org refused the service app's key or token.
    Authentication,
    /// A scope or the app's admin role does not allow the read.
    ScopeDenied,
    RateLimited,
    /// A later page of a listing failed after earlier pages were read.
    PaginationGap,
    Unavailable,
    InvalidResponse,
    /// An Okta response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// One admin role an administrator holds and how.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaRoleGrant)]
pub struct RoleGrant {
    /// The Okta role type, such as `SUPER_ADMIN` or `CUSTOM`.
    pub role_type: String,
    #[schema(required = true)]
    pub label: Option<String>,
    /// The group the role is held through; null when it is assigned to the user directly.
    #[schema(required = true)]
    pub group_id: Option<String>,
    /// Whether Okta says that the assignment itself is not active; left out when it is.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inactive: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// One administrator as role assignments name them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAdministrator)]
pub struct Administrator {
    pub user_id: String,
    pub roles: Vec<RoleGrant>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaFactor)]
pub struct Factor {
    pub factor_type: String,
    pub status: String,
}

impl Factor {
    /// An active factor that proves possession of a device or key, or reaches the person by SMS
    /// or voice call: it counts as enrolled.
    pub fn counts(&self) -> bool {
        self.status == ACTIVE && counted_type(&self.factor_type)
    }

    fn by_telephone(&self) -> bool {
        TELEPHONE_FACTOR_TYPES.contains(&self.factor_type.as_str())
    }
}

/// A factor type that counts as enrolled while it is active.
fn counted_type(factor_type: &str) -> bool {
    POSSESSION_FACTOR_TYPES.contains(&factor_type) || TELEPHONE_FACTOR_TYPES.contains(&factor_type)
}

/// One authenticator enrollment, as Okta Identity Engine lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAuthenticatorEnrollment)]
pub struct AuthenticatorEnrollment {
    /// The authenticator type, such as `app`, `security_key`, `phone` or `password`.
    pub authenticator_type: String,
    /// The authenticator, such as `okta_verify` or `okta_password`.
    #[schema(required = true)]
    pub key: Option<String>,
    pub status: String,
}

impl AuthenticatorEnrollment {
    /// An active phone: SMS or voice call, which counts as enrolled.
    fn is_active_phone(&self) -> bool {
        self.status == ACTIVE && self.authenticator_type == PHONE_AUTHENTICATOR_TYPE
    }

    /// An active enrollment of a type that is not weak: it may be a factor the factor list does
    /// not show.
    fn may_count(&self) -> bool {
        self.status == ACTIVE
            && !WEAK_AUTHENTICATOR_TYPES.contains(&self.authenticator_type.as_str())
    }

    /// An active enrollment beside a phone that may prove possession, such as Okta Verify or a
    /// security key.
    fn may_count_beside_phone(&self) -> bool {
        self.may_count() && self.authenticator_type != PHONE_AUTHENTICATOR_TYPE
    }
}

/// One account's facts as the run read them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAccountObservation)]
pub struct Account {
    pub user_id: String,
    #[schema(required = true)]
    pub login: Option<String>,
    /// The Okta user status, such as `ACTIVE`, `SUSPENDED` or `DEPROVISIONED`.
    pub status: String,
    pub factors: Vec<Factor>,
    /// Authenticator enrollments, read only when no factor counts and the org runs Identity
    /// Engine: the factor list shows only factors the user's enrollment policy allows.
    #[schema(required = true)]
    pub authenticator_enrollments: Option<Vec<AuthenticatorEnrollment>>,
    /// Every group the account belongs to, for the policy rules' people conditions.
    pub group_ids: Vec<String>,
}

/// One rule of the Admin Console authentication policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaPolicyRule)]
pub struct PolicyRule {
    pub id: String,
    pub name: String,
    pub status: String,
    #[schema(required = true)]
    pub priority: Option<i64>,
    /// `ALLOW` or `DENY`; absent means Okta's default, which allows.
    #[schema(required = true)]
    pub access: Option<String>,
    /// `ASSURANCE`, `AUTH_METHOD_CHAIN` or `ID_PROOFING`.
    #[schema(required = true)]
    pub verification_type: Option<String>,
    /// `1FA` or `2FA` for an `ASSURANCE` rule.
    #[schema(required = true)]
    pub factor_mode: Option<String>,
    pub users_include: Vec<String>,
    pub users_exclude: Vec<String>,
    pub groups_include: Vec<String>,
    pub groups_exclude: Vec<String>,
}

impl PolicyRule {
    /// Whether the rule's people condition admits the account. Other conditions, such as a
    /// network zone, may still keep it from applying, so every rule that admits the account
    /// counts.
    fn admits(&self, account: &Account) -> bool {
        let in_group =
            |groups: &[String]| groups.iter().any(|group| account.group_ids.contains(group));
        if self.users_exclude.contains(&account.user_id) || in_group(&self.groups_exclude) {
            return false;
        }
        (self.users_include.is_empty() && self.groups_include.is_empty())
            || self.users_include.contains(&account.user_id)
            || in_group(&self.groups_include)
    }

    fn allows_access(&self) -> bool {
        self.status == ACTIVE && self.access.as_deref().is_none_or(|access| access == ALLOW)
    }
}

/// The authentication policy of the Okta Admin Console app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAdminConsolePolicy)]
pub struct AdminConsolePolicy {
    pub policy_id: String,
    pub policy_name: String,
    pub app_id: String,
    pub rules: Vec<PolicyRule>,
}

/// An administrator the operator accepted outside the roster, until it expires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaExclusion)]
pub struct Exclusion {
    pub user_id: String,
    pub reason: String,
    /// The last day, in UTC, the exclusion covers.
    pub expires_on: NaiveDate,
}

impl Exclusion {
    pub fn in_force(&self, at: DateTime<Utc>) -> bool {
        admin_roster::is_exclusion_in_force(self.expires_on, at)
    }
}

impl admin_roster::ExclusionRecord for Exclusion {
    fn account_id(&self) -> &str {
        &self.user_id
    }

    fn reason(&self) -> &str {
        &self.reason
    }

    fn expires_on(&self) -> NaiveDate {
        self.expires_on
    }

    fn from_parts(account_id: String, reason: String, expires_on: NaiveDate) -> Self {
        Self {
            user_id: account_id,
            reason,
            expires_on,
        }
    }
}

/// The engine an org runs, as the `pipeline` of its `/.well-known/okta-organization` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaEngine)]
pub enum Engine {
    /// `idx`: authenticator enrollments are listed beside the factors.
    IdentityEngine,
    /// `v1`: the factor list is the whole record, and there is no authenticator enrollments API.
    Classic,
}

/// Everything one run observed and the roster it evaluated: the receipt's inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaObservedInputs)]
pub struct Inputs {
    pub org: String,
    /// When the run finished; exclusions are in force on this day.
    pub observed_at: DateTime<Utc>,
    /// The confirmed roster: Okta user IDs.
    pub roster_user_ids: Vec<String>,
    pub exclusions: Vec<Exclusion>,
    /// Scopes the token endpoint did not grant.
    pub missing_scopes: Vec<String>,
    /// The engine the org published before its accounts were read; null when it was not read or
    /// not recognised. On Classic no authenticator enrollments are read.
    #[schema(required = true)]
    pub engine: Option<Engine>,
    /// Administrators role assignments named; null when discovery did not finish.
    #[schema(required = true)]
    pub administrators: Option<Vec<Administrator>>,
    #[schema(required = true)]
    pub discovery_error: Option<SourceError>,
    /// Accounts read: the roster, every administrator found and every excluded account.
    pub accounts: Vec<Account>,
    #[schema(required = true)]
    pub accounts_error: Option<SourceError>,
    /// Null when the policy was not read or no Admin Console policy was found.
    #[schema(required = true)]
    pub policy: Option<AdminConsolePolicy>,
    #[schema(required = true)]
    pub policy_error: Option<SourceError>,
}

impl Inputs {
    /// When the run had read every administrator and their account, or `None` when it stopped
    /// before the end of either.
    pub fn administrators_read_at(&self) -> Option<DateTime<Utc>> {
        (self.administrators.is_some() && self.accounts_error.is_none()).then_some(self.observed_at)
    }
}

/// How many of the evaluated roster accounts satisfy one part of the rule.
#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaMfaPart)]
struct OktaMfaPartSchema {
    satisfied: usize,
    total: usize,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaOutcome)]
pub(crate) enum OktaOutcomeSchema {
    Passed,
    Failed,
    InsufficientEvidence,
}

/// Where an account stands in the evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaAccountStanding)]
pub enum Standing {
    /// In the roster and evaluated.
    Evaluated,
    /// In the roster and deactivated: listed, not part of the pass condition.
    Deactivated,
    /// In the roster and suspended: listed, not part of the pass condition.
    Suspended,
    /// Outside the roster under an exclusion in force.
    Excluded,
    /// Holds an admin role outside the roster and with no exclusion in force.
    OutsideRoster,
    /// In the roster, but Okta returned no account.
    Unread,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaEnrollment)]
enum OktaEnrollmentSchema {
    Enrolled,
    NotEnrolled,
    Undetermined,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaEnforcement)]
enum OktaEnforcementSchema {
    Enforced,
    NotEnforced,
    Undetermined,
}

/// One account's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAccountResult)]
pub struct AccountResult {
    pub user_id: String,
    #[schema(required = true)]
    pub login: Option<String>,
    #[schema(required = true)]
    pub status: Option<String>,
    pub standing: Standing,
    pub roles: Vec<RoleGrant>,
    pub factor_types: Vec<String>,
    #[schema(required = true, value_type = Option<OktaEnrollmentSchema>)]
    pub enrollment: Option<Enrollment>,
    /// Enrolled, and every factor that counts reaches the person by SMS or voice call.
    pub sms_or_voice_only: bool,
    #[schema(required = true, value_type = Option<OktaEnforcementSchema>)]
    pub enforcement: Option<Enforcement>,
    /// The Admin Console rule that decided enforcement: the first rule by priority that allows
    /// one factor, else the first that cannot be decided, else the first that admits the account.
    #[schema(required = true)]
    pub applied_rule_id: Option<String>,
    #[schema(required = true)]
    pub applied_rule_name: Option<String>,
    /// Null for an account that is not evaluated.
    #[schema(required = true, value_type = Option<OktaOutcomeSchema>)]
    pub outcome: Option<Outcome>,
    /// The exclusion in force, for an excluded account.
    #[schema(required = true)]
    pub exclusion: Option<Exclusion>,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaRosterDifferenceKind)]
enum OktaRosterDifferenceKindSchema {
    Unexpected,
    Removed,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaRosterDifference)]
struct OktaRosterDifferenceSchema {
    user_id: String,
    kind: OktaRosterDifferenceKindSchema,
}

/// What [`assess`] establishes from one run's inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAssessment)]
pub struct Assessment {
    #[schema(value_type = OktaOutcomeSchema)]
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    #[schema(value_type = OktaMfaPartSchema)]
    pub enrollment: Part,
    #[schema(value_type = OktaMfaPartSchema)]
    pub enforcement: Part,
    pub accounts: Vec<AccountResult>,
    #[schema(value_type = Vec<OktaRosterDifferenceSchema>)]
    pub differences: Vec<Difference>,
}

/// An active phone among the authenticator enrollments, which are read only when no factor counts.
fn phone_enrolled(account: &Account) -> bool {
    account
        .authenticator_enrollments
        .iter()
        .flatten()
        .any(AuthenticatorEnrollment::is_active_phone)
}

pub(super) fn enrollment(account: &Account) -> Enrollment {
    if account.factors.iter().any(Factor::counts) || phone_enrolled(account) {
        Enrollment::Enrolled
    } else if account
        .authenticator_enrollments
        .iter()
        .flatten()
        .any(AuthenticatorEnrollment::may_count)
    {
        Enrollment::Undetermined
    } else {
        Enrollment::NotEnrolled
    }
}

/// Whether the account is enrolled and every factor that counts for it reaches the person over the
/// telephone network.
fn sms_or_voice_only(account: &Account) -> bool {
    let mut counted = account
        .factors
        .iter()
        .filter(|factor| factor.counts())
        .peekable();
    if counted.peek().is_none() {
        phone_enrolled(account)
            && !account
                .authenticator_enrollments
                .iter()
                .flatten()
                .any(AuthenticatorEnrollment::may_count_beside_phone)
    } else {
        counted.all(Factor::by_telephone)
    }
}

/// The rules that admit the account, by priority.
fn admitting<'a>(policy: &'a AdminConsolePolicy, account: &Account) -> Vec<&'a PolicyRule> {
    let mut rules: Vec<&PolicyRule> = policy
        .rules
        .iter()
        .filter(|rule| rule.allows_access() && rule.admits(account))
        .collect();
    rules.sort_by_key(|rule| (rule.priority.unwrap_or(i64::MAX), rule.id.clone()));
    rules
}

/// Enforcement over the admitting rules, by priority, with the rule that decided it.
fn enforcement<'a>(rules: &[&'a PolicyRule]) -> (Enforcement, Option<&'a PolicyRule>) {
    let mode = |rule: &PolicyRule, mode: &str| {
        rule.verification_type.as_deref() == Some(ASSURANCE)
            && rule.factor_mode.as_deref() == Some(mode)
    };
    if let Some(rule) = rules.iter().find(|rule| mode(rule, SINGLE_FACTOR)) {
        (Enforcement::NotEnforced, Some(rule))
    } else if let Some(rule) = rules.iter().find(|rule| !mode(rule, TWO_FACTORS)) {
        (Enforcement::Undetermined, Some(rule))
    } else if let Some(rule) = rules.first() {
        (Enforcement::Enforced, Some(rule))
    } else {
        (Enforcement::Undetermined, None)
    }
}

/// The rule over one run's inputs. Coverage is complete only when every listing finished, every
/// scope was granted, every roster account was read and the roster has no open difference; only
/// complete coverage keeps a pass, and a failure seen in partial data stays a failure.
pub fn assess(inputs: &Inputs) -> Assessment {
    let roster: BTreeSet<&str> = inputs.roster_user_ids.iter().map(String::as_str).collect();
    let exclusions: BTreeMap<&str, &Exclusion> = inputs
        .exclusions
        .iter()
        .filter(|exclusion| exclusion.in_force(inputs.observed_at))
        .map(|exclusion| (exclusion.user_id.as_str(), exclusion))
        .collect();
    let found: BTreeMap<&str, &Administrator> = inputs
        .administrators
        .iter()
        .flatten()
        .map(|admin| (admin.user_id.as_str(), admin))
        .collect();
    let accounts: BTreeMap<&str, &Account> = inputs
        .accounts
        .iter()
        .map(|account| (account.user_id.as_str(), account))
        .collect();
    let observed_any = !inputs.accounts.is_empty() || !found.is_empty();
    let mut coverage = Coverage::complete();
    if !inputs.missing_scopes.is_empty() {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    for error in [
        inputs.discovery_error,
        inputs.accounts_error,
        inputs.policy_error,
    ]
    .into_iter()
    .flatten()
    {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    let differences = if inputs.administrators.is_some() {
        let active_excluded: BTreeSet<&str> = exclusions.keys().copied().collect();
        admin_roster::timed_differences(
            roster.iter().copied(),
            &active_excluded,
            found.keys().copied(),
            true,
        )
    } else {
        Vec::new()
    };
    if !differences.is_empty() {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
    }
    let mut enrollment_part = Part {
        satisfied: 0,
        total: 0,
    };
    let mut enforcement_part = enrollment_part;
    let mut results = Vec::new();
    let mut unread = false;
    // Every exclusion in force is listed, whether or not discovery finished.
    let mut ids: BTreeSet<&str> = roster.clone();
    ids.extend(found.keys());
    ids.extend(exclusions.keys());
    for id in ids {
        let account = accounts.get(id).copied();
        let roles = found
            .get(id)
            .map(|admin| admin.roles.clone())
            .unwrap_or_default();
        let mut result = AccountResult {
            user_id: id.to_owned(),
            login: account.and_then(|account| account.login.clone()),
            status: account.map(|account| account.status.clone()),
            standing: Standing::Evaluated,
            roles,
            factor_types: account
                .map(|account| {
                    account
                        .factors
                        .iter()
                        .filter(|factor| factor.status == ACTIVE)
                        .map(|factor| factor.factor_type.clone())
                        .collect()
                })
                .unwrap_or_default(),
            enrollment: None,
            sms_or_voice_only: false,
            enforcement: None,
            applied_rule_id: None,
            applied_rule_name: None,
            outcome: None,
            exclusion: None,
        };
        if !roster.contains(id) {
            result.standing = match exclusions.get(id) {
                Some(exclusion) => {
                    result.exclusion = Some((*exclusion).clone());
                    Standing::Excluded
                }
                None => Standing::OutsideRoster,
            };
            results.push(result);
            continue;
        }
        let Some(account) = account else {
            if inputs.accounts_error.is_none() {
                unread = true;
            }
            result.standing = Standing::Unread;
            results.push(result);
            continue;
        };
        match account.status.as_str() {
            DEACTIVATED => result.standing = Standing::Deactivated,
            SUSPENDED => result.standing = Standing::Suspended,
            _ => {}
        }
        if result.standing != Standing::Evaluated {
            results.push(result);
            continue;
        }
        let enrolled = enrollment(account);
        let (enforced, applied) = match &inputs.policy {
            Some(policy) => {
                let (enforced, rule) = enforcement(&admitting(policy, account));
                (
                    enforced,
                    rule.map(|rule| (rule.id.clone(), rule.name.clone())),
                )
            }
            None => (Enforcement::Undetermined, None),
        };
        enrollment_part.total += 1;
        enforcement_part.total += 1;
        enrollment_part.satisfied += usize::from(enrolled == Enrollment::Enrolled);
        enforcement_part.satisfied += usize::from(enforced == Enforcement::Enforced);
        result.outcome = Some(
            if enrolled == Enrollment::NotEnrolled || enforced == Enforcement::NotEnforced {
                Outcome::Failed
            } else if enrolled == Enrollment::Enrolled && enforced == Enforcement::Enforced {
                Outcome::Passed
            } else {
                Outcome::InsufficientEvidence
            },
        );
        result.enrollment = Some(enrolled);
        result.sms_or_voice_only = sms_or_voice_only(account);
        result.enforcement = Some(enforced);
        (result.applied_rule_id, result.applied_rule_name) = applied.unzip();
        results.push(result);
    }
    if unread {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    let evaluated = if results
        .iter()
        .any(|result| result.outcome == Some(Outcome::Failed))
    {
        Outcome::Failed
    } else if enrollment_part.passed() && enforcement_part.passed() {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    };
    let outcome = match (coverage.state(), evaluated) {
        (CoverageState::Complete, outcome) | (_, outcome @ Outcome::Failed) => outcome,
        _ => Outcome::InsufficientEvidence,
    };
    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        enrollment: enrollment_part,
        enforcement: enforcement_part,
        accounts: results,
        differences,
    }
}

/// A known failure can coexist with an undetermined part, even on a complete read.
/// In that case accepting the known accounts would hide the remaining uncertainty.
fn failing_resources(assessment: &Assessment) -> Option<Vec<FailingResource>> {
    if assessment.coverage != CoverageState::Complete || assessment.outcome != Outcome::Failed {
        return None;
    }
    let mut resources = Vec::new();
    for account in &assessment.accounts {
        if account.standing != Standing::Evaluated {
            continue;
        }
        if account.enrollment? == Enrollment::Undetermined
            || account.enforcement? == Enforcement::Undetermined
        {
            return None;
        }
        if account.outcome? == Outcome::Failed {
            let id = &account.user_id;
            if !super::collect::valid_okta_id(id) {
                return None;
            }
            resources.push(FailingResource::named_or_id(
                format!("okta-user/{id}"),
                account.login.as_deref(),
                id,
            ));
        }
    }
    Some(resources)
}

/// The check the connector contract records for one assessed run.
pub fn result(inputs: &Inputs, assessment: &Assessment, started_at: DateTime<Utc>) -> CheckResult {
    let finished_at = inputs.observed_at;
    let part = |key: &str, label: &str, part: Part, verb: &str| Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        detail: format!(
            "{} of {} active administrators in the roster {verb}. This part {}.",
            part.satisfied,
            part.total,
            if part.passed() {
                "passed"
            } else {
                "did not pass"
            }
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    };
    let mut facts = vec![
        part(
            "enrollment",
            "Multi-factor enrollment",
            assessment.enrollment,
            "have a factor enrolled that proves possession of a device or key",
        ),
        part(
            "enforcement",
            "Admin Console policy enforcement",
            assessment.enforcement,
            "are held to two factors by the Admin Console policy",
        ),
    ];
    if [
        inputs.discovery_error,
        inputs.accounts_error,
        inputs.policy_error,
    ]
    .contains(&Some(SourceError::ResponseTooLarge))
    {
        facts.push(Observation {
            key: "response-too-large".to_owned(),
            label: "Response exceeded size limit".to_owned(),
            detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    facts.extend(assessment.accounts.iter().map(|account| {
        Observation {
            key: format!("account-{}", account.user_id),
            label: match account.standing {
                Standing::Evaluated => "Administrator in the roster",
                Standing::Deactivated => "Deactivated administrator in the roster",
                Standing::Suspended => "Suspended administrator in the roster",
                Standing::Excluded => "Excluded administrator",
                Standing::OutsideRoster => "Administrator outside the roster",
                Standing::Unread => "Roster account Okta did not return",
            }
            .to_owned(),
            detail: account_detail(account),
            source: format!("{SOURCE}, user {}", account.user_id),
            observed_at: finished_at,
        }
    }));
    let mut requested_scope = vec![inputs.org.clone()];
    requested_scope.extend(inputs.roster_user_ids.iter().cloned());
    CheckResult::new(
        Collection {
            rule: RULE,
            target: Target {
                id: inputs.org.clone(),
                name: format!("Okta {}", inputs.org),
            },
            run: CollectionRun {
                requested_scope,
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
        },
        assessment.outcome.contract(),
        facts,
        format!(
            "Multi-factor authentication for the {} administrators in the confirmed roster of Okta {}.",
            inputs.roster_user_ids.len(),
            inputs.org
        ),
    )
    .with_failing_resources(failing_resources(assessment))
}

fn account_detail(account: &AccountResult) -> String {
    let status = account.status.as_deref().unwrap_or("unknown");
    let held = if account.roles.is_empty() {
        "holds no admin role".to_owned()
    } else {
        let roles: Vec<String> = account
            .roles
            .iter()
            .map(|role| match &role.group_id {
                Some(group) => format!("{} through group {group}", role.role_type),
                None => format!("{} directly", role.role_type),
            })
            .collect();
        format!("holds {}", roles.join(", "))
    };
    let factors = if account.factor_types.is_empty() {
        "no active factor".to_owned()
    } else {
        format!("active factors {}", account.factor_types.join(", "))
    };
    // Enrolled with no factor that counts: an active phone among the authenticator enrollments
    // decided it.
    let factors = if account.enrollment == Some(Enrollment::Enrolled)
        && !account
            .factor_types
            .iter()
            .any(|factor_type| counted_type(factor_type))
    {
        if account.factor_types.is_empty() {
            "an active phone authenticator enrollment".to_owned()
        } else {
            format!("{factors} and an active phone authenticator enrollment")
        }
    } else {
        factors
    };
    let standing = match account.standing {
        Standing::Evaluated => {
            let enrolled = match account.enrollment {
                Some(Enrollment::Enrolled) if account.sms_or_voice_only => {
                    "enrolled (SMS or voice only)"
                }
                Some(Enrollment::Enrolled) => "enrolled",
                Some(Enrollment::NotEnrolled) => "not enrolled",
                Some(Enrollment::Undetermined) | None => "not decided",
            };
            let enforced = match account.enforcement {
                Some(Enforcement::Enforced) => "enforced",
                Some(Enforcement::NotEnforced) => "not enforced",
                Some(Enforcement::Undetermined) | None => "not decided",
            };
            let rule = match &account.applied_rule_name {
                Some(rule) => format!(", decided by the Admin Console rule {rule}"),
                None => String::new(),
            };
            format!("Multi-factor enrollment is {enrolled} and enforcement is {enforced}{rule}.")
        }
        Standing::Deactivated | Standing::Suspended => {
            "Listed and not evaluated: the account is not active.".to_owned()
        }
        Standing::Excluded => match &account.exclusion {
            Some(exclusion) => format!(
                "Excluded until the end of {} UTC: {}. Not evaluated.",
                exclusion.expires_on.format("%-d %b %Y"),
                exclusion.reason
            ),
            None => "Excluded. Not evaluated.".to_owned(),
        },
        Standing::OutsideRoster => {
            "Not evaluated until an operator adds it to the roster or excludes it.".to_owned()
        }
        Standing::Unread => "Not evaluated: Okta returned no account.".to_owned(),
    };
    format!("Status {status}; {held}; {factors}. {standing}")
}

/// The stored record of one run: its inputs, what the rule established and the check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OktaAdminReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline: the outcome its inputs give under the rule version it names.
    /// `None` for a version this release does not know.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }
}

impl IdentityEvidence for Receipt {
    fn identity_receipt(&self) -> IdentityReceipt {
        let mut accounts: Vec<AccountObservation> = self
            .assessment
            .accounts
            .iter()
            .map(|account| {
                let roles: BTreeSet<String> = account
                    .roles
                    .iter()
                    .map(|role| role.role_type.clone())
                    .collect();
                let mut mfa_methods: BTreeSet<String> =
                    account.factor_types.iter().cloned().collect();
                if account.enrollment == Some(Enrollment::Enrolled)
                    && !account
                        .factor_types
                        .iter()
                        .any(|factor_type| counted_type(factor_type))
                {
                    mfa_methods.insert(PHONE_AUTHENTICATOR_TYPE.to_owned());
                }
                AccountObservation {
                    account_id: account.user_id.clone(),
                    login: account.login.clone(),
                    display_name: None,
                    active: account
                        .status
                        .as_deref()
                        .map(|status| !matches!(status, DEACTIVATED | SUSPENDED)),
                    standing: match account.standing {
                        Standing::Evaluated => AccountStanding::Evaluated,
                        Standing::Deactivated | Standing::Suspended => AccountStanding::Inactive,
                        Standing::Excluded => AccountStanding::Excluded,
                        Standing::OutsideRoster => AccountStanding::OutsideRoster,
                        Standing::Unread => AccountStanding::Unread,
                    },
                    roles: roles.into_iter().collect(),
                    mfa_methods: mfa_methods.into_iter().collect(),
                    enrollment: account.enrollment,
                    enforcement: account.enforcement,
                    outcome: AccountOutcome::from_evaluated(account.outcome),
                    observed_at: self.inputs.observed_at,
                }
            })
            .collect();
        accounts.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        let mut differences = self.assessment.differences.clone();
        admin_roster::sort_and_dedup_differences(&mut differences);
        IdentityReceipt {
            provider: Provider::Okta,
            target_id: self.inputs.org.clone(),
            rule_version: self.rule_version.clone(),
            observed_at: self.inputs.observed_at,
            outcome: self.assessment.outcome,
            coverage: self.assessment.coverage,
            coverage_reasons: self.assessment.coverage_reasons.clone(),
            enrollment: self.assessment.enrollment,
            enforcement: self.assessment.enforcement,
            accounts,
            differences,
        }
    }
}

/// The recorded outcome of a stored check, for the replay test to compare.
pub fn recorded_outcome(result: &CheckResult) -> Outcome {
    Outcome::from_contract(result.outcome())
}
