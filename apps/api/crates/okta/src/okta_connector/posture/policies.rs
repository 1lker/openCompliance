//! Password policies, session limits and multi-factor for every user, from Okta's own policies.
//!
//! Okta takes policies by priority, and the rules inside each by priority: the first rule whose
//! conditions all hold decides, and a policy none of whose rules match gives way to the next. So
//! a rule with no condition, in a policy for the Everyone group, hides every rule after it. Only
//! rules a user can still reach are judged. A condition this release does not know, and an item
//! whose priority or status Okta did not state, never hides anything. Okta always closes with a
//! default for everyone, so a listing without one is not whole and cannot pass.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;

use super::{
    super::{
        client::{AccessToken, Okta, array},
        collect::checked,
        rules::{Engine, GROUPS_SCOPE, POLICIES_SCOPE, SourceError},
    },
    PROVIDER, Readings, Run, Verdict, json, recorded,
};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, FailingResource, Outcome, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::Judged,
    },
    test_settings::{
        self, Bounds, Control, Fixed, Kind, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings, Sourced,
    },
};

/// The group filter that lists Okta's built-in groups, Everyone among them.
pub const BUILT_IN_GROUPS: &str = "type eq \"BUILT_IN\"";
/// The built-in group that holds every user of the org.
const EVERYONE: &str = "Everyone";
/// The policy type of password policies.
pub const PASSWORD_TYPE: &str = "PASSWORD";
/// The policy type of global session policies (Okta sign-on policies on Classic Engine).
pub const SESSION_TYPE: &str = "OKTA_SIGN_ON";
/// The policy type of app sign-in policies, which only Identity Engine has.
const APP_TYPE: &str = "ACCESS_POLICY";
const ACTIVE: &str = "ACTIVE";
const INACTIVE: &str = "INACTIVE";
const DENY: &str = "DENY";
const ALLOW: &str = "ALLOW";
const ASSURANCE: &str = "ASSURANCE";
const ONE_FACTOR: &str = "1FA";
const TWO_FACTORS: &str = "2FA";
/// The authentication provider of a password policy that covers every provider.
const ANY_PROVIDER: &str = "ANY";
/// The provider of accounts Okta itself keeps, the only ones whose password length it enforces.
const OKTA_PROVIDER: &str = "OKTA";
/// The providers whose accounts take their password length from the directory.
const DIRECTORY_PROVIDERS: [&str; 2] = ["ACTIVE_DIRECTORY", "LDAP"];
/// The condition of a password policy that names the source of its accounts.
const AUTH_PROVIDER: &str = "authProvider";
/// The provider recorded for a password policy that does not state one.
const UNKNOWN_PROVIDER: &str = "UNKNOWN";
const MINUTES_PER_HOUR: u64 = 60;

const POLICY_SCOPES: [&str; 2] = [POLICIES_SCOPE, GROUPS_SCOPE];

pub const USERS_MFA: RuleIdentity = RuleIdentity {
    id: "okta.users-mfa-required",
    version: "okta.users-mfa-required@1",
    provider: PROVIDER,
    permissions: &POLICY_SCOPES,
    check_prefix: "okta-users-mfa-required",
    record_addressed: true,
    title: "Multi-factor authentication required for every Okta user",
    statement: "Okta must ask every user, not only administrators, for a second factor: either every global session policy rule that lets a user in requires multi-factor authentication, or every rule of the app sign-in policies in use requires two factors.",
};

pub const USERS_MFA_CATALOG: CatalogRule = CatalogRule {
    rule: USERS_MFA,
    resource_scope: "The global session policies of one Okta org and, on Identity Engine, the app sign-in policies that have an app. On Classic Engine only the Okta sign-on policies are read, not the sign-on rules of single apps. Whether each user has enrolled a factor is not part of this test, and neither is how often Okta asks: a session rule that requires multi-factor authentication may ask only once per device.",
    how_to_fix: "In the Okta Admin Console open Security > Global Session Policy and set every rule that allows access to require multi-factor authentication, the default rule included. On Identity Engine you can instead open Security > Authentication Policies and set every rule of each policy in use to require two factors. When evidence is insufficient, grant the service app okta.policies.read and okta.groups.read and run the check again.",
    versions: &[RuleVersion {
        version: USERS_MFA.version,
        why_it_matters: Some(
            "One stolen password opens every app behind Okta when no second factor is asked for.",
        ),
        checks: "Reads the active global session policies and their rules in the order Okta applies them, leaving out rules no user can reach because an earlier rule already covers everyone. When one of them lets a user in with a single factor on Identity Engine, it also reads the app sign-in policies that have an app.",
        passes_when: "Every global session rule that allows access requires multi-factor authentication, or every rule of the app sign-in policies in use that allows access requires two factors.",
        fails_when: "A global session rule allows access without multi-factor authentication and, on Identity Engine, a rule of an app sign-in policy in use allows access with one factor. On Classic Engine the session rule alone fails the test.",
        insufficient_when: "A policy, rule, app or group listing could not be read in full, a scope was not granted, the org did not say which engine it runs when that decides the result, a rule uses a verification method this release cannot judge, or no rule that covers everyone was found where Okta always has one.",
    }],
};

pub const PASSWORD: RuleIdentity = RuleIdentity {
    id: "okta.password-policy",
    version: "okta.password-policy@2",
    provider: PROVIDER,
    permissions: &POLICY_SCOPES,
    check_prefix: "okta-password-policy",
    record_addressed: true,
    title: "Okta password policies are strong enough",
    statement: "Every Okta password policy in use must ask for at least the set password length, refuse common passwords and lock an account after no more than the set number of failed attempts.",
};

/// Judged a directory's accounts without its password length, which no setting held yet.
pub const PASSWORD_V1: RuleIdentity = RuleIdentity {
    version: "okta.password-policy@1",
    ..PASSWORD
};

pub const PASSWORD_CATALOG: CatalogRule = CatalogRule {
    rule: PASSWORD,
    resource_scope: "Every active password policy of one Okta org that can apply to a user, for each authentication provider. For accounts from Active Directory or LDAP the directory sets the password length, whatever the Okta policy says, so this test uses the length entered in its Settings.",
    how_to_fix: "In the Okta Admin Console open Security > Authenticators > Password (Security > Authentication > Password on Classic Engine). In each policy named here raise the minimum length, turn on the common password check and set the lockout. Raise the minimum length in this test's Settings to 15 when a password is the only factor. For accounts from Active Directory or LDAP, enter the shortest password your directory allows in this test's Settings and keep the directory's own password policy as evidence of it. When evidence is insufficient, grant the service app okta.policies.read and okta.groups.read and run the check again.",
    versions: &[
        RuleVersion {
            version: PASSWORD.version,
            why_it_matters: Some(
                "Short or common passwords are the first thing an attacker tries, and without a lockout they can keep trying.",
            ),
            checks: "Reads the active password policies in the order Okta applies them, leaving out a policy no user can reach because an earlier one already covers everyone, and compares the minimum length, the common password check and the lockout of each with this test's settings. For accounts from Active Directory or LDAP it compares the shortest password your directory allows, as entered in this test's Settings, because Okta does not report the directory's own policy. The record also shows the character, history and expiry settings, which do not decide the result.",
            passes_when: "Every password policy in use asks for at least the minimum length, refuses common passwords and locks the account after at most the set number of failed attempts. For accounts from a directory the length is the one entered in this workspace, which Open Compliance does not check, and the result says so.",
            fails_when: "A password policy in use allows a shorter password, does not refuse common passwords, locks the account later than the set number of failed attempts or never, or covers accounts from a directory whose entered length is shorter.",
            insufficient_when: "The policy, rule or group listing could not be read in full, a scope was not granted, no password policy that covers every Okta account was found, a policy does not state one of these settings, or a policy is for accounts from Active Directory or LDAP and the shortest password your directory allows is not set.",
        },
        RuleVersion {
            version: PASSWORD_V1.version,
            why_it_matters: Some(
                "Short or common passwords are the first thing an attacker tries, and without a lockout they can keep trying.",
            ),
            checks: "Reads the active password policies in the order Okta applies them, leaving out a policy no user can reach because an earlier one already covers everyone, and compares the minimum length, the common password check and the lockout of each with this test's settings. The record also shows the character, history and expiry settings, which do not decide the result.",
            passes_when: "Every password policy in use asks for at least the minimum length, refuses common passwords and locks the account after at most the set number of failed attempts.",
            fails_when: "A password policy in use allows a shorter password, does not refuse common passwords, or locks the account later than the set number of failed attempts or never.",
            insufficient_when: "The policy, rule or group listing could not be read in full, a scope was not granted, no password policy that covers every Okta account was found, a policy does not state one of these settings, or a policy is for accounts from Active Directory or LDAP, whose password length the directory sets.",
        },
    ],
};

pub const SESSION: RuleIdentity = RuleIdentity {
    id: "okta.session-limits",
    version: "okta.session-limits@1",
    provider: PROVIDER,
    permissions: &POLICY_SCOPES,
    check_prefix: "okta-session-limits",
    record_addressed: true,
    title: "Okta sessions end on time",
    statement: "Every global session policy rule that lets a user in must end an idle session within the set number of minutes and any session within the set number of hours.",
};

pub const SESSION_CATALOG: CatalogRule = CatalogRule {
    rule: SESSION,
    resource_scope: "Every global session policy rule (Okta sign-on policy rule on Classic Engine) of one Okta org that can apply to a user. Sessions inside the connected apps are not covered.",
    how_to_fix: "In the Okta Admin Console open Security > Global Session Policy and, in each rule named here, set the maximum idle time and the maximum session lifetime. Okta's help does not list the session lifetime among the settings you can change in the default rule, so for that rule add one above it that applies to every user. Set the limits your policy asks for in this test's Settings. When evidence is insufficient, grant the service app okta.policies.read and okta.groups.read and run the check again.",
    versions: &[RuleVersion {
        version: SESSION.version,
        why_it_matters: Some(
            "A session that never ends keeps a lost laptop or a copied cookie signed in.",
        ),
        checks: "Reads the active global session policies and their rules in the order Okta applies them, leaving out rules no user can reach because an earlier rule already covers everyone, and compares the idle time and the session lifetime of each rule that allows access with this test's settings.",
        passes_when: "Every global session rule that allows access ends an idle session and any session within the set limits.",
        fails_when: "A global session rule that allows access has a longer idle time or session lifetime than the set limit, or has no limit.",
        insufficient_when: "The policy, rule or group listing could not be read in full, a scope was not granted, no rule allows access, a rule does not state its limits, or no rule that covers everyone was found.",
    }],
};

/// NIST SP 800-63B-4: a password used only as part of multi-factor authentication has at least
/// eight characters.
const DEFAULT_MIN_LENGTH: u32 = 8;
/// PCI DSS v4.0.1 requirement 8.3.4: lock the account after not more than ten attempts.
const DEFAULT_MAX_ATTEMPTS: u32 = 10;
/// NIST SP 800-63B-4 at AAL2: an inactivity timeout of no more than one hour.
const DEFAULT_IDLE_MINUTES: u32 = 60;
/// NIST SP 800-63B-4 at AAL2: an overall timeout of no more than 24 hours.
const DEFAULT_LIFETIME_HOURS: u32 = 24;
const NIST: &str = "NIST SP 800-63B-4";

fn positive(value: &str) -> bool {
    test_settings::valid_positive_hours(value)
}

pub const MIN_LENGTH: Parameter = Parameter {
    key: "min_password_length",
    label: "Minimum password length",
    description: "The fewest characters every password policy must ask for. Use 15 when a password is the only factor.",
    kind: Kind::Count,
    default: Some(Sourced {
        value: Fixed::Count(DEFAULT_MIN_LENGTH),
        source: NIST,
        version: "section 3.1.1.2, passwords used with a second factor",
    }),
    valid_name: positive,
    name_hint: "",
    ignore_case: false,
};

pub const MAX_ATTEMPTS: Parameter = Parameter {
    key: "max_failed_attempts",
    label: "Failed attempts before lockout",
    description: "The most failed sign-in attempts a password policy may allow before Okta locks the account.",
    kind: Kind::Count,
    default: Some(Sourced {
        value: Fixed::Count(DEFAULT_MAX_ATTEMPTS),
        source: "PCI DSS",
        version: "v4.0.1 requirement 8.3.4",
    }),
    valid_name: positive,
    name_hint: "",
    ignore_case: false,
};

/// No default: Okta does not report the directory's own policy, so only the operator knows it.
pub const DIRECTORY_MIN_LENGTH: Parameter = Parameter {
    key: "directory_min_password_length",
    label: "Shortest password your directory allows",
    description: "The minimum length in your Active Directory or LDAP password policy, or the shortest if you have several. Open Compliance does not check it, so keep that policy as evidence. Needed only when Okta has a password policy for such accounts.",
    kind: Kind::Count,
    default: None,
    valid_name: positive,
    name_hint: "",
    ignore_case: false,
};

pub const MAX_IDLE_MINUTES: Parameter = Parameter {
    key: "max_idle_minutes",
    label: "Longest idle time, in minutes",
    description: "The most minutes a session may be idle before Okta ends it.",
    kind: Kind::Count,
    default: Some(Sourced {
        value: Fixed::Count(DEFAULT_IDLE_MINUTES),
        source: NIST,
        version: "AAL2 inactivity timeout",
    }),
    valid_name: positive,
    name_hint: "",
    ignore_case: false,
};

pub const MAX_LIFETIME_HOURS: Parameter = Parameter {
    key: "max_session_hours",
    label: "Longest session, in hours",
    description: "The most hours a session may last before the user signs in again.",
    kind: Kind::Label,
    default: Some(Sourced {
        value: Fixed::Hours(DEFAULT_LIFETIME_HOURS),
        source: NIST,
        version: "AAL2 overall timeout",
    }),
    valid_name: test_settings::valid_positive_hours,
    name_hint: "",
    ignore_case: false,
};

pub const PASSWORD_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: PASSWORD.id,
    parameters: &[MIN_LENGTH, MAX_ATTEMPTS, DIRECTORY_MIN_LENGTH],
};

/// The settings a [`PASSWORD_V1`] record holds.
const PASSWORD_V1_PARAMETERS: &[Parameter] = &[MIN_LENGTH, MAX_ATTEMPTS];

pub const SESSION_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SESSION.id,
    parameters: &[MAX_IDLE_MINUTES, MAX_LIFETIME_HOURS],
};

/// A whole number of at least one, as a limit is.
const fn at_least_one(
    rule_id: &'static str,
    key: &'static str,
    control: Control,
) -> RuleParameterInput {
    RuleParameterInput {
        rule_id,
        key,
        input: ParameterInput {
            control,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    }
}

pub const PASSWORD_INPUTS: [RuleParameterInput; 3] = [
    at_least_one(PASSWORD.id, MIN_LENGTH.key, Control::Count),
    at_least_one(PASSWORD.id, MAX_ATTEMPTS.key, Control::Count),
    at_least_one(PASSWORD.id, DIRECTORY_MIN_LENGTH.key, Control::Count),
];
pub const SESSION_INPUTS: [RuleParameterInput; 2] = [
    at_least_one(SESSION.id, MAX_IDLE_MINUTES.key, Control::Count),
    at_least_one(SESSION.id, MAX_LIFETIME_HOURS.key, Control::Hours),
];

#[derive(Deserialize)]
struct RawGroup {
    id: String,
    profile: Option<RawGroupProfile>,
}

#[derive(Deserialize)]
struct RawGroupProfile {
    name: Option<String>,
}

/// A policy or a rule as Okta lists it: both carry these fields.
#[derive(Clone, Deserialize)]
struct Raw {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    priority: Option<i64>,
    #[serde(default)]
    conditions: Option<Value>,
    #[serde(default)]
    settings: Option<Value>,
    #[serde(default)]
    actions: Option<Value>,
}

impl Raw {
    /// Everything but the inactive, by priority. An item whose status Okta did not state stays, so
    /// nothing in force is left out by mistake.
    fn in_force(mut listed: Vec<Self>) -> Result<Vec<Self>, SourceError> {
        let mut seen = BTreeSet::new();
        for item in &listed {
            if !seen.insert(checked(&item.id)?.to_owned()) {
                return Err(SourceError::InvalidResponse);
            }
        }
        listed.retain(|item| item.status.as_deref() != Some(INACTIVE));
        listed.sort_by_key(|item| (item.rank().unwrap_or(i64::MAX), item.id.clone()));
        Ok(listed)
    }

    /// Where Okta takes it, when Okta says that it is active and gives its priority. An item
    /// without a rank is judged, but hides nothing and is hidden by nothing.
    fn rank(&self) -> Option<i64> {
        self.priority
            .filter(|_| self.status.as_deref() == Some(ACTIVE))
    }

    /// Whether every condition holds for every user, wherever and however they sign in.
    fn unconditional(&self, everyone: &str) -> bool {
        match &self.conditions {
            None | Some(Value::Null) => true,
            Some(Value::Object(conditions)) => conditions
                .iter()
                .all(|(key, value)| neutral(key, value, everyone)),
            Some(_) => false,
        }
    }

    /// Whether the policy names the Everyone group, leaves nobody out and has no other condition
    /// that could. The caller judges the condition `apart` itself.
    fn covers_everyone(&self, everyone: &str, apart: Option<&str>) -> bool {
        self.conditions
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|conditions| {
                conditions
                    .get("people")
                    .is_some_and(|people| includes(&people["groups"], everyone))
                    && conditions.iter().all(|(key, value)| {
                        apart == Some(key.as_str()) || neutral(key, value, everyone)
                    })
            })
    }

    fn field(&self, pointer: &str) -> Option<&Value> {
        self.actions
            .as_ref()
            .or(self.settings.as_ref())
            .and_then(|value| value.pointer(pointer))
    }

    fn text(&self, pointer: &str) -> Option<String> {
        self.field(pointer)
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    fn number(&self, pointer: &str) -> Option<u64> {
        self.field(pointer).and_then(Value::as_u64)
    }

    fn flag(&self, pointer: &str) -> Option<bool> {
        self.field(pointer).and_then(Value::as_bool)
    }
}

fn includes(value: &Value, id: &str) -> bool {
    value["include"]
        .as_array()
        .is_some_and(|ids| ids.iter().any(|item| item == id))
}

fn empty(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

/// Whether one condition holds for everyone. A condition or a value this release does not know
/// does not.
fn neutral(key: &str, value: &Value, everyone: &str) -> bool {
    if value.is_null() {
        return true;
    }
    match key {
        "people" => {
            let known = value
                .as_object()
                .is_some_and(|people| people.keys().all(|key| key == "users" || key == "groups"));
            let (users, groups) = (&value["users"], &value["groups"]);
            known
                && empty(&users["include"])
                && empty(&users["exclude"])
                && empty(&groups["exclude"])
                && (empty(&groups["include"]) || includes(groups, everyone))
        }
        "network" => value["connection"] == "ANYWHERE",
        "authContext" => value["authType"] == "ANY",
        "identityProvider" => value["provider"] == "ANY",
        "riskScore" => value["level"] == "ANY",
        "risk" => empty(&value["behaviors"]),
        "userType" => empty(&value["include"]) && empty(&value["exclude"]),
        _ => false,
    }
}

/// Whether an `authProvider` condition holds for every account of its provider: it names no single
/// directory and says nothing this release does not know.
fn covers_provider(condition: &Value) -> bool {
    empty(&condition["include"])
        && condition.as_object().is_some_and(|condition| {
            condition
                .iter()
                .all(|(key, value)| key == "provider" || key == "include" || value.is_null())
        })
}

/// Whether an earlier item, which decides for everyone, keeps every user from this one.
fn hidden(rank: Option<i64>, decided: Option<i64>) -> bool {
    matches!((rank, decided), (Some(rank), Some(decided)) if rank > decided)
}

/// The rules a user can reach, and whether one of them holds for everyone.
fn reachable(mut rules: Vec<Raw>, everyone: &str) -> (Vec<Raw>, bool) {
    let decided = rules
        .iter()
        .filter(|rule| rule.unconditional(everyone))
        .filter_map(Raw::rank)
        .min();
    rules.retain(|rule| !hidden(rule.rank(), decided));
    (rules, decided.is_some())
}

/// Which accounts a password policy for any provider can still reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Only {
    Okta,
    Directory,
}

/// What one password policy asks for, as far as the check judges it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordSettings {
    /// Where the accounts under it come from, such as `OKTA` or `ACTIVE_DIRECTORY`.
    provider: String,
    /// The accounts still left to a policy for any provider, when earlier policies already decide
    /// for the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    only: Option<Only>,
    min_length: Option<u64>,
    refuses_common: Option<bool>,
    /// Failed attempts before lockout; zero means Okta never locks the account.
    max_attempts: Option<u64>,
}

/// One password policy a user can fall under.
pub struct PasswordPolicy {
    id: String,
    name: String,
    settings: PasswordSettings,
    /// The settings the record shows but does not judge.
    shown: String,
}

/// The password policies in use.
pub struct Passwords {
    policies: Vec<PasswordPolicy>,
    /// Whether a policy for everyone was found for Okta's own accounts and each other provider.
    closed: bool,
}

/// How long a session of one rule lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionLimits {
    idle_minutes: Option<u64>,
    /// Zero means the session has no limit.
    lifetime_minutes: Option<u64>,
}

/// One global session policy rule that lets a user in. Anything but a stated refusal does.
pub struct SessionRule {
    id: String,
    name: String,
    policy: String,
    requires_factor: Option<bool>,
    limits: SessionLimits,
}

/// The global session rules a user can reach.
pub struct Sessions {
    rules: Vec<SessionRule>,
    /// Whether a rule that decides for everyone was found.
    closed: bool,
}

/// One rule of an app sign-in policy in use that lets a user in.
pub struct AppRule {
    id: String,
    name: String,
    policy: String,
    factors: Factors,
}

/// The rules of the app sign-in policies in use.
pub struct Apps {
    rules: Vec<AppRule>,
    /// The policies in use without a rule that decides for everyone, by name.
    open: Vec<String>,
}

/// How many factors an app sign-in rule that allows access asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Factors {
    One,
    Two,
    /// The rule uses a method this release does not judge.
    Unknown,
}

#[derive(Deserialize)]
struct RawApp {
    #[serde(default)]
    status: Option<String>,
}

impl Okta {
    async fn policies(
        &self,
        policy_type: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<Raw>, SourceError> {
        Raw::in_force(
            self.list(
                "/api/v1/policies",
                &[("type", policy_type)],
                array,
                token,
                deadline,
            )
            .await?,
        )
    }

    async fn policy_rules(
        &self,
        policy: &Raw,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<Raw>, SourceError> {
        Raw::in_force(
            self.list(
                &format!("/api/v1/policies/{}/rules", checked(&policy.id)?),
                &[],
                array,
                token,
                deadline,
            )
            .await?,
        )
    }

    /// The ID of the org's Everyone group.
    async fn everyone(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<String, SourceError> {
        self.list::<RawGroup>(
            "/api/v1/groups",
            &[("filter", BUILT_IN_GROUPS)],
            array,
            token,
            deadline,
        )
        .await?
        .into_iter()
        .find(|group| {
            group
                .profile
                .as_ref()
                .is_some_and(|profile| profile.name.as_deref() == Some(EVERYONE))
        })
        .map(|group| group.id)
        .ok_or(SourceError::InvalidResponse)
    }

    /// Password policies, session rules and, when they decide the result, app sign-in rules.
    pub(super) async fn sign_in_policies(
        &self,
        token: &AccessToken,
        engine: Option<Engine>,
        deadline: Instant,
    ) -> Readings {
        let everyone = match self.everyone(token, deadline).await {
            Ok(everyone) => everyone,
            Err(error) => return Readings::unread(error),
        };
        let (passwords, sessions) = tokio::join!(
            self.password_policies(&everyone, token, deadline),
            self.session_rules(&everyone, token, deadline),
        );
        let more_missing = |sessions: &Sessions| {
            let asks = |rule: &SessionRule| rule.requires_factor == Some(true);
            sessions.closed && sessions.rules.iter().all(asks)
        };
        let apps = match &sessions {
            Ok(sessions) if engine == Some(Engine::IdentityEngine) && !more_missing(sessions) => {
                Some(self.app_rules(&everyone, token, deadline).await)
            }
            _ => None,
        };
        Readings {
            passwords,
            sessions,
            apps,
            engine,
            ..Readings::unread(SourceError::Unavailable)
        }
    }

    async fn password_policies(
        &self,
        everyone: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Passwords, SourceError> {
        let mut found = Vec::new();
        // The rank of the policy that decides for every account of a provider.
        let mut decided = BTreeMap::new();
        for policy in self.policies(PASSWORD_TYPE, token, deadline).await? {
            let condition = policy
                .conditions
                .as_ref()
                .map_or(&Value::Null, |conditions| &conditions[AUTH_PROVIDER]);
            let provider = condition["provider"]
                .as_str()
                .unwrap_or(UNKNOWN_PROVIDER)
                .to_owned();
            let rank = policy.rank();
            if [provider.as_str(), ANY_PROVIDER]
                .iter()
                .any(|provider| hidden(rank, decided.get(*provider).copied()))
            {
                continue;
            }
            let taken = |provider: &str| hidden(rank, decided.get(provider).copied());
            let directories = DIRECTORY_PROVIDERS.into_iter().all(taken);
            let only = match (provider == ANY_PROVIDER, taken(OKTA_PROVIDER), directories) {
                (true, true, true) => continue,
                (true, true, false) => Some(Only::Directory),
                (true, false, true) => Some(Only::Okta),
                _ => None,
            };
            let rules = self.policy_rules(&policy, token, deadline).await?;
            // Okta applies a policy only through one of its rules.
            if rules.is_empty() {
                continue;
            }
            let (_, closed) = reachable(rules, everyone);
            // A policy for single directories leaves the provider's other directories to a later one.
            if let Some(rank) = rank
                && closed
                && provider != UNKNOWN_PROVIDER
                && policy.covers_everyone(everyone, Some(AUTH_PROVIDER))
                && covers_provider(condition)
            {
                decided.entry(provider.clone()).or_insert(rank);
            }
            found.push(PasswordPolicy {
                settings: PasswordSettings {
                    provider,
                    only,
                    min_length: policy.number("/password/complexity/minLength"),
                    refuses_common: policy.flag("/password/complexity/dictionary/common/exclude"),
                    max_attempts: policy.number("/password/lockout/maxAttempts"),
                },
                shown: shown_password_settings(&policy),
                id: policy.id,
                name: policy.name,
            });
        }
        let closed = decided.contains_key(ANY_PROVIDER)
            || (decided.contains_key(OKTA_PROVIDER)
                && found
                    .iter()
                    .all(|policy| decided.contains_key(&policy.settings.provider)));
        Ok(Passwords {
            policies: found,
            closed,
        })
    }

    async fn session_rules(
        &self,
        everyone: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Sessions, SourceError> {
        let mut found = Vec::new();
        let mut decided = None;
        for policy in self.policies(SESSION_TYPE, token, deadline).await? {
            let rank = policy.rank();
            if hidden(rank, decided) {
                continue;
            }
            let rules = self.policy_rules(&policy, token, deadline).await?;
            let (rules, closed) = reachable(rules, everyone);
            found.extend(
                rules
                    .into_iter()
                    .filter(|rule| rule.text("/signon/access").as_deref() != Some(DENY))
                    .map(|rule| SessionRule {
                        requires_factor: rule.flag("/signon/requireFactor"),
                        limits: SessionLimits {
                            idle_minutes: rule.number("/signon/session/maxSessionIdleMinutes"),
                            lifetime_minutes: rule
                                .number("/signon/session/maxSessionLifetimeMinutes"),
                        },
                        id: rule.id,
                        name: rule.name,
                        policy: policy.name.clone(),
                    }),
            );
            if closed && policy.covers_everyone(everyone, None) {
                decided = decided.or(rank);
            }
        }
        Ok(Sessions {
            rules: found,
            closed: decided.is_some(),
        })
    }

    /// The allowing rules of the app sign-in policies that have an active app.
    async fn app_rules(
        &self,
        everyone: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Apps, SourceError> {
        let mut found = Apps {
            rules: Vec::new(),
            open: Vec::new(),
        };
        for policy in self.policies(APP_TYPE, token, deadline).await? {
            let rules = self.policy_rules(&policy, token, deadline).await?;
            let (rules, closed) = reachable(rules, everyone);
            let rules: Vec<AppRule> = rules
                .into_iter()
                .filter(|rule| rule.text("/appSignOn/access").as_deref() != Some(DENY))
                .map(|rule| AppRule {
                    factors: factors(&rule),
                    id: rule.id,
                    name: rule.name,
                    policy: policy.name.clone(),
                })
                .collect();
            // A policy no active app uses lets nobody in, so it is asked about only when it could
            // decide the result.
            if !closed || rules.iter().any(|rule| rule.factors != Factors::Two) {
                let apps: Vec<RawApp> = self
                    .list(
                        &format!("/api/v1/policies/{}/app", checked(&policy.id)?),
                        &[],
                        array,
                        token,
                        deadline,
                    )
                    .await?;
                if apps
                    .iter()
                    .all(|app| app.status.as_deref() == Some(INACTIVE))
                {
                    continue;
                }
            }
            if !closed {
                found.open.push(named(&policy.name, ""));
            }
            found.rules.extend(rules);
        }
        Ok(found)
    }
}

fn factors(rule: &Raw) -> Factors {
    let method = |name: &str| rule.text(&format!("/appSignOn/verificationMethod/{name}"));
    let allows = matches!(
        rule.text("/appSignOn/access").as_deref(),
        None | Some(ALLOW)
    );
    match (method("type").as_deref(), method("factorMode").as_deref()) {
        (Some(ASSURANCE), Some(TWO_FACTORS)) if allows => Factors::Two,
        (Some(ASSURANCE), Some(ONE_FACTOR)) if allows => Factors::One,
        _ => Factors::Unknown,
    }
}

/// The settings an auditor asks for that do not decide the result.
fn shown_password_settings(policy: &Raw) -> String {
    let asks = |name: &str| policy.number(&format!("/password/complexity/{name}"));
    let characters: Vec<&str> = [
        ("minLowerCase", "a lower case letter"),
        ("minUpperCase", "an upper case letter"),
        ("minNumber", "a number"),
        ("minSymbol", "a symbol"),
    ]
    .into_iter()
    .filter(|(name, _)| asks(name).is_some_and(|count| count > 0))
    .map(|(_, text)| text)
    .collect();
    let characters = if characters.is_empty() {
        "asks for no kind of character".to_owned()
    } else {
        format!("asks for {}", characters.join(", "))
    };
    let count = |name: &str, none: &str, some: &dyn Fn(u64) -> String| match policy
        .number(&format!("/password/age/{name}"))
    {
        None => format!("does not state {name}"),
        Some(0) => none.to_owned(),
        Some(value) => some(value),
    };
    format!(
        "{characters}, {} and {}",
        count("historyCount", "remembers no earlier password", &|value| {
            format!("remembers {value} earlier passwords")
        }),
        count("maxAgeDays", "never expires a password", &|value| format!(
            "expires a password after {value} days"
        )),
    )
}

/// Fails when anything fails, passes when everything passes, there is something to judge and
/// nothing is missing (`closed`). `None` stands for an item that could not be decided.
fn overall(closed: bool, items: impl IntoIterator<Item = Option<bool>>) -> Outcome {
    let (mut judged, mut undecided) = (false, !closed);
    for item in items {
        judged = true;
        match item {
            Some(false) => return Outcome::Failed,
            Some(true) => {}
            None => undecided = true,
        }
    }
    if judged && !undecided {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    }
}

/// Whether an item with several settings meets them: one that falls short decides it.
fn meets(parts: &[Option<bool>]) -> Option<bool> {
    if parts.contains(&Some(false)) {
        Some(false)
    } else {
        parts.iter().all(Option::is_some).then_some(true)
    }
}

/// Complete, unless Okta's answers left something undecided. A pass needs nothing more.
fn coverage_of(outcome: Outcome, whole: bool, observed_any: bool) -> Coverage {
    if outcome == Outcome::Passed || (outcome == Outcome::Failed && whole) {
        Coverage::complete()
    } else {
        Coverage::interrupted(observed_any, CoverageReason::SourceUnavailable)
    }
}

/// Every failed item, or `None` when something undecided stands beside them: accepting the known
/// failures would hide it.
fn failing<T>(
    whole: bool,
    items: &[T],
    judge: impl Fn(&T) -> Option<bool>,
    resource: impl Fn(&T) -> FailingResource,
) -> Option<Vec<FailingResource>> {
    whole.then(|| {
        items
            .iter()
            .filter(|item| judge(item) == Some(false))
            .map(resource)
            .collect()
    })
}

/// Failed items first, then the undecided, then the rest: the record lists as many as fit.
fn worst_first<T>(items: &[T], judge: impl Fn(&T) -> Option<bool>) -> Vec<&T> {
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_by_key(|item| match judge(item) {
        Some(false) => 0,
        None => 1,
        Some(true) => 2,
    });
    sorted
}

/// A name a person recognises, held to the length a failing resource may have.
fn named(policy: &str, rule: &str) -> String {
    const MAX_NAME_CHARS: usize = 256;
    let name = match (policy.trim(), rule.trim()) {
        ("", "") => "Unnamed".to_owned(),
        (one, "") | ("", one) => one.to_owned(),
        (policy, rule) => format!("{policy}: {rule}"),
    };
    name.chars().take(MAX_NAME_CHARS).collect()
}

/// The label of one policy or rule, saying where it stands before its details do.
fn state_label(kind: &str, meets: Option<bool>, name: &str) -> String {
    let state = match meets {
        Some(true) => "",
        Some(false) => " below the limit",
        None => " not decided",
    };
    format!("{kind}{state}: {}", named(name, ""))
}

/// What a summary adds when the default that Okta always has was not among the answers.
const NOT_CLOSED: &str =
    " Okta did not list a policy and rule that cover everyone, so others may apply.";

// ---- Password policies

/// What the password check judges: every different combination of settings in use.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PasswordInputs {
    closed: bool,
    policies: BTreeSet<PasswordSettings>,
}

impl PasswordSettings {
    /// Whether accounts from a directory fall under it, whose length Okta does not enforce.
    fn covers_directory(&self) -> bool {
        self.only != Some(Only::Okta)
            && (self.provider == ANY_PROVIDER
                || DIRECTORY_PROVIDERS.contains(&self.provider.as_str()))
    }

    fn parts(&self, limits: PasswordLimits) -> [Option<bool>; 3] {
        let okta = self.min_length.map(|length| length >= limits.length);
        let directory = limits
            .directory_length
            .map(|length| length >= limits.length);
        [
            match self.provider.as_str() {
                OKTA_PROVIDER => okta,
                ANY_PROVIDER => match self.only {
                    None => meets(&[okta, directory]),
                    Some(Only::Okta) => okta,
                    Some(Only::Directory) => directory,
                },
                _ if self.covers_directory() => directory,
                _ => None,
            },
            self.refuses_common,
            self.max_attempts
                .map(|attempts| attempts != 0 && attempts <= limits.attempts),
        ]
    }

    fn detail(&self, shown: &str, directory_length: Option<u64>) -> String {
        let mut length = self.min_length.map_or_else(
            || "does not state a minimum length".to_owned(),
            |length| format!("asks for at least {length} characters"),
        );
        if self.covers_directory() {
            length.push_str(&match directory_length {
                Some(entered) => format!(
                    " (for accounts from a directory, the directory decides the length: {entered} characters, entered in this workspace and not checked by Open Compliance)"
                ),
                None => " (for accounts from a directory, the directory decides the length, which is not set in this test's Settings)".to_owned(),
            });
        }
        let common = match self.refuses_common {
            Some(true) => "refuses common passwords",
            Some(false) => "does not refuse common passwords",
            None => "does not state whether it refuses common passwords",
        };
        let lockout = match self.max_attempts {
            None => "does not state a lockout".to_owned(),
            Some(0) => "never locks an account".to_owned(),
            Some(attempts) => format!("locks the account after {attempts} failed attempts"),
        };
        format!(
            "For {} accounts: {length}, {common} and {lockout}. It also {shown}.",
            self.provider
        )
    }
}

impl PasswordInputs {
    fn evaluate(&self, settings: &Settings) -> Outcome {
        password_limits(settings).map_or(Outcome::InsufficientEvidence, |limits| {
            overall(
                self.closed,
                self.policies
                    .iter()
                    .map(|policy| meets(&policy.parts(limits))),
            )
        })
    }
}

/// What a password policy is compared with.
#[derive(Clone, Copy, Default)]
struct PasswordLimits {
    /// The fewest characters a password may have.
    length: u64,
    /// The most failed attempts before lockout.
    attempts: u64,
    /// The shortest password the directory allows, once the operator entered it.
    directory_length: Option<u64>,
}

fn password_limits(settings: &Settings) -> Option<PasswordLimits> {
    Some(PasswordLimits {
        length: settings.count(MIN_LENGTH.key)?.into(),
        attempts: settings.count(MAX_ATTEMPTS.key)?.into(),
        directory_length: settings.count(DIRECTORY_MIN_LENGTH.key).map(u64::from),
    })
}

pub(super) fn judge_password(judged: &Judged<'_>) -> Option<Outcome> {
    judge_password_with(judged, PASSWORD_PARAMETERS.parameters)
}

pub(super) fn judge_password_v1(judged: &Judged<'_>) -> Option<Outcome> {
    judge_password_with(judged, PASSWORD_V1_PARAMETERS)
}

fn judge_password_with(judged: &Judged<'_>, parameters: &[Parameter]) -> Option<Outcome> {
    let inputs: Option<PasswordInputs> = recorded(judged, parameters)?;
    Some(inputs.map_or(Outcome::InsufficientEvidence, |inputs| {
        inputs.evaluate(&judged.settings)
    }))
}

pub(super) fn password_result(
    run: &Run<'_>,
    readings: &Readings,
    settings: &Settings,
) -> CheckResult {
    let Passwords { policies, closed } = match &readings.passwords {
        Ok(passwords) => passwords,
        Err(error) => {
            return run.unread(PASSWORD, settings, *error, "Password policies");
        }
    };
    let inputs = PasswordInputs {
        closed: *closed,
        policies: policies
            .iter()
            .map(|policy| policy.settings.clone())
            .collect(),
    };
    let outcome = inputs.evaluate(settings);
    let limits = password_limits(settings).unwrap_or_default();
    let parts = |policy: &PasswordPolicy| policy.settings.parts(limits);
    let judge = |policy: &PasswordPolicy| meets(&parts(policy));
    let whole = *closed && policies.iter().flat_map(parts).all(|part| part.is_some());
    let meeting = policies
        .iter()
        .filter(|policy| judge(policy) == Some(true))
        .count();
    let PasswordLimits {
        length,
        attempts,
        directory_length,
    } = limits;
    let directory = policies
        .iter()
        .any(|policy| policy.settings.covers_directory());
    let mut summary = format!(
        "{meeting} of {} password policies in use ask for at least {length} characters, refuse common passwords and lock the account after at most {attempts} failed attempts.",
        policies.len()
    );
    if !closed {
        summary.push_str(NOT_CLOSED);
    }
    let mut coverage = coverage_of(outcome, whole, !policies.is_empty());
    let mut blocking = Vec::new();
    let mut entered = Vec::new();
    let mut setting = None;
    match directory_length {
        Some(directory_length) if directory => {
            summary.push_str(&format!(
                " For accounts from Active Directory or LDAP this rests on the shortest password the directory allows, {directory_length} characters, which was entered in this workspace and is not checked by Open Compliance."
            ));
            entered.push(DIRECTORY_MIN_LENGTH.key);
        }
        None if directory => {
            summary.push_str(
                " Okta does not enforce the length for accounts from Active Directory or LDAP; the directory does.",
            );
            setting = Some(run.fact(
                "setting",
                "Setting needed",
                test_settings::missing_setting_detail(&DIRECTORY_MIN_LENGTH),
            ));
            if outcome == Outcome::InsufficientEvidence {
                // The length may be all that is missing: then the setting is the only reason.
                let more_missing = !*closed
                    || policies.iter().any(|policy| {
                        let assumed = PasswordLimits {
                            directory_length: Some(length),
                            ..limits
                        };
                        policy.settings.parts(assumed).contains(&None)
                    });
                coverage = if more_missing {
                    coverage.and(true, CoverageReason::SettingNotSet)
                } else {
                    Coverage::interrupted(true, CoverageReason::SettingNotSet)
                };
                blocking.push(DIRECTORY_MIN_LENGTH.key);
            }
        }
        _ => {}
    }
    let items: Vec<_> = worst_first(policies, judge)
        .into_iter()
        .map(|policy| {
            run.fact(
                format!("policy-{}", policy.id),
                state_label("Password policy", judge(policy), &policy.name),
                policy.settings.detail(&policy.shown, directory_length),
            )
        })
        .collect();
    run.record_items(
        PASSWORD,
        settings,
        Verdict {
            coverage,
            outcome,
            facts: [run.fact("summary", "Password policies", summary.clone())]
                .into_iter()
                .chain(setting)
                .collect(),
            description: format!("Okta {}: {summary}", run.org),
            judged: json(&inputs),
            failing: failing(whole, policies, judge, |policy| {
                FailingResource::new(
                    format!("okta-policy/{}", policy.id),
                    named(&policy.name, ""),
                )
            }),
            blocking,
            entered,
        },
        &items,
    )
}

// ---- Session limits

/// What the session check judges: every different pair of limits of the rules that let a user in.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionInputs {
    closed: bool,
    limits: BTreeSet<SessionLimits>,
}

impl SessionLimits {
    fn parts(self, (idle, lifetime): (u64, u64)) -> [Option<bool>; 2] {
        let within =
            |value: Option<u64>, limit: u64| value.map(|value| value != 0 && value <= limit);
        [
            within(self.idle_minutes, idle),
            within(self.lifetime_minutes, lifetime),
        ]
    }
}

impl SessionInputs {
    fn evaluate(&self, settings: &Settings) -> Outcome {
        session_limits(settings).map_or(Outcome::InsufficientEvidence, |limits| {
            overall(
                self.closed,
                self.limits.iter().map(|rule| meets(&rule.parts(limits))),
            )
        })
    }
}

/// The idle and lifetime limits, both in minutes.
fn session_limits(settings: &Settings) -> Option<(u64, u64)> {
    let hours = test_settings::parse_hours_setting(settings, MAX_LIFETIME_HOURS.key)?;
    Some((
        settings.count(MAX_IDLE_MINUTES.key)?.into(),
        u64::from(hours) * MINUTES_PER_HOUR,
    ))
}

pub(super) fn judge_session(judged: &Judged<'_>) -> Option<Outcome> {
    let inputs: Option<SessionInputs> = recorded(judged, SESSION_PARAMETERS.parameters)?;
    Some(inputs.map_or(Outcome::InsufficientEvidence, |inputs| {
        inputs.evaluate(&judged.settings)
    }))
}

fn minutes(value: Option<u64>) -> String {
    match value {
        None => "is not stated".to_owned(),
        Some(0) => "has no limit".to_owned(),
        Some(1) => "is 1 minute".to_owned(),
        Some(minutes) if minutes % MINUTES_PER_HOUR == 0 => {
            let hours = minutes / MINUTES_PER_HOUR;
            format!("is {hours} {}", if hours == 1 { "hour" } else { "hours" })
        }
        Some(minutes) => format!("is {minutes} minutes"),
    }
}

pub(super) fn session_result(
    run: &Run<'_>,
    readings: &Readings,
    settings: &Settings,
) -> CheckResult {
    let Sessions { rules, closed } = match &readings.sessions {
        Ok(sessions) => sessions,
        Err(error) => {
            return run.unread(SESSION, settings, *error, "Global session policies");
        }
    };
    let inputs = SessionInputs {
        closed: *closed,
        limits: rules.iter().map(|rule| rule.limits).collect(),
    };
    let outcome = inputs.evaluate(settings);
    let limits = session_limits(settings).unwrap_or_default();
    let parts = |rule: &SessionRule| rule.limits.parts(limits);
    let judge = |rule: &SessionRule| meets(&parts(rule));
    let whole = *closed && rules.iter().flat_map(parts).all(|part| part.is_some());
    let meeting = rules
        .iter()
        .filter(|rule| judge(rule) == Some(true))
        .count();
    let (idle, lifetime) = limits;
    let mut summary = format!(
        "{meeting} of {} global session rules that let a user in end an idle session within {idle} minutes and any session within {} hours.",
        rules.len(),
        lifetime / MINUTES_PER_HOUR
    );
    if !closed {
        summary.push_str(NOT_CLOSED);
    }
    let items: Vec<_> = worst_first(rules, judge)
        .into_iter()
        .map(|rule| {
            run.fact(
                format!("rule-{}", rule.id),
                state_label(
                    "Session rule",
                    judge(rule),
                    &named(&rule.policy, &rule.name),
                ),
                format!(
                    "The idle time {} and the session lifetime {}.",
                    minutes(rule.limits.idle_minutes),
                    minutes(rule.limits.lifetime_minutes)
                ),
            )
        })
        .collect();
    run.record_items(
        SESSION,
        settings,
        Verdict {
            coverage: coverage_of(outcome, whole, !rules.is_empty()),
            outcome,
            facts: vec![run.fact("summary", "Session limits", summary.clone())],
            description: format!("Okta {}: {summary}", run.org),
            judged: json(&inputs),
            failing: failing(whole, rules, judge, session_resource),
            blocking: Vec::new(),
            entered: Vec::new(),
        },
        &items,
    )
}

fn session_resource(rule: &SessionRule) -> FailingResource {
    FailingResource::new(
        format!("okta-policy-rule/{}", rule.id),
        named(&rule.policy, &rule.name),
    )
}

// ---- Multi-factor for every user

/// What the multi-factor check judges: every different answer among the rules that let a user in.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UsersMfa {
    engine: Option<Engine>,
    sessions_closed: bool,
    /// Whether the session rules require a second factor; null for a rule that does not say.
    sessions: BTreeSet<Option<bool>>,
    /// Null when the app sign-in rules were not read.
    apps: Option<AppInputs>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AppInputs {
    closed: bool,
    factors: BTreeSet<Factors>,
}

impl Factors {
    fn asks_two(self) -> Option<bool> {
        match self {
            Self::Two => Some(true),
            Self::One => Some(false),
            Self::Unknown => None,
        }
    }
}

impl AppInputs {
    fn asked(&self) -> impl Iterator<Item = Option<bool>> {
        self.factors.iter().map(|factors| factors.asks_two())
    }
}

impl UsersMfa {
    fn evaluate(&self) -> Outcome {
        // Whether the global session rules alone hold every user to a second factor.
        let session = overall(self.sessions_closed, self.sessions.iter().copied());
        let apps = self
            .apps
            .as_ref()
            .map_or(Outcome::InsufficientEvidence, |apps| {
                overall(apps.closed, apps.asked())
            });
        match (session, self.engine) {
            (Outcome::Passed, _) => Outcome::Passed,
            // Classic Engine asks for the second factor in its sign-on policy only.
            (session, Some(Engine::Classic)) => session,
            // Without one session rule that lets a user in, what was read is not the org's policy.
            _ if self.sessions.is_empty() => Outcome::InsufficientEvidence,
            (session, Some(Engine::IdentityEngine)) => match (session, apps) {
                (_, Outcome::Passed) => Outcome::Passed,
                (Outcome::Failed, Outcome::Failed) => Outcome::Failed,
                _ => Outcome::InsufficientEvidence,
            },
            (_, None) => Outcome::InsufficientEvidence,
        }
    }

    /// Whether nothing among the rules read is missing or undecided.
    fn whole(&self) -> bool {
        self.sessions_closed
            && !self.sessions.contains(&None)
            && self
                .apps
                .as_ref()
                .is_none_or(|apps| apps.closed && apps.asked().all(|asks| asks.is_some()))
    }
}

pub(super) fn judge_users_mfa(judged: &Judged<'_>) -> Option<Outcome> {
    let inputs: Option<UsersMfa> = recorded(judged, &[])?;
    Some(inputs.map_or(Outcome::InsufficientEvidence, |inputs| inputs.evaluate()))
}

pub(super) fn users_mfa_result(run: &Run<'_>, readings: &Readings) -> CheckResult {
    let settings = Settings::defaults(&[]);
    let what = "Sign-in policies";
    let Sessions { rules, closed } = match &readings.sessions {
        Ok(sessions) => sessions,
        Err(error) => return run.unread(USERS_MFA, &settings, *error, what),
    };
    let apps = match &readings.apps {
        Some(Err(error)) => return run.unread(USERS_MFA, &settings, *error, what),
        Some(Ok(apps)) => Some(apps),
        None => None,
    };
    let inputs = UsersMfa {
        engine: readings.engine,
        sessions_closed: *closed,
        sessions: rules.iter().map(|rule| rule.requires_factor).collect(),
        apps: apps.map(|apps| AppInputs {
            closed: apps.open.is_empty(),
            factors: apps.rules.iter().map(|rule| rule.factors).collect(),
        }),
    };
    let outcome = inputs.evaluate();
    let whole = inputs.whole();
    let asks = |rule: &SessionRule| rule.requires_factor;
    let asks_two = |rule: &AppRule| rule.factors.asks_two();
    let mut summary = format!(
        "{} of {} global session rules that let a user in require multi-factor authentication.",
        rules.iter().filter(|rule| asks(rule) == Some(true)).count(),
        rules.len()
    );
    if !closed {
        summary.push_str(NOT_CLOSED);
    }
    if let Some(Apps { rules, open }) = apps {
        summary.push_str(&format!(
            " {} of {} rules of the app sign-in policies in use require two factors.",
            rules
                .iter()
                .filter(|rule| asks_two(rule) == Some(true))
                .count(),
            rules.len()
        ));
        if !open.is_empty() {
            summary.push_str(&format!(
                " For {} of these policies Okta did not list a rule that covers everyone.",
                open.len()
            ));
        }
    } else if inputs.engine.is_none() && outcome == Outcome::InsufficientEvidence {
        summary.push_str(" The org did not say which engine it runs, so whether app sign-in policies ask for the second factor is not known.");
    }
    let mut items: Vec<_> = worst_first(rules, asks)
        .into_iter()
        .map(|rule| {
            run.fact(
                format!("rule-{}", rule.id),
                format!("Session rule: {}", named(&rule.policy, &rule.name)),
                match rule.requires_factor {
                    Some(true) => "Requires multi-factor authentication.",
                    Some(false) => "Lets a user in without multi-factor authentication.",
                    None => "Does not state whether it requires multi-factor authentication.",
                },
            )
        })
        .collect();
    if let Some(Apps { rules, open }) = apps {
        items.extend(open.iter().enumerate().map(|(index, policy)| {
            run.fact(
                format!("open-policy-{index}"),
                format!("App sign-in policy not decided: {policy}"),
                "Okta did not list a rule that covers everyone.",
            )
        }));
        items.extend(worst_first(rules, asks_two).into_iter().map(|rule| {
            run.fact(
                format!("app-rule-{}", rule.id),
                format!("App sign-in rule: {}", named(&rule.policy, &rule.name)),
                match rule.factors {
                    Factors::One => "Lets a user into its apps with one factor.",
                    Factors::Two => "Requires two factors.",
                    Factors::Unknown => "Uses a verification method this check does not judge.",
                },
            )
        }));
    }
    let failing = match apps {
        Some(apps) => failing(whole, &apps.rules, asks_two, |rule| {
            FailingResource::new(
                format!("okta-policy-rule/{}", rule.id),
                named(&rule.policy, &rule.name),
            )
        }),
        None => failing(whole, rules, asks, session_resource),
    };
    run.record_items(
        USERS_MFA,
        &settings,
        Verdict {
            coverage: coverage_of(outcome, whole, !rules.is_empty()),
            outcome,
            facts: vec![run.fact("summary", "Second factor for every user", summary.clone())],
            description: format!("Okta {}: {summary}", run.org),
            judged: json(&inputs),
            failing,
            blocking: Vec::new(),
            entered: Vec::new(),
        },
        &items,
    )
}
