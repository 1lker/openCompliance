//! Password policies, session limits and multi-factor for every user, from Okta's own policies.
//!
//! Okta takes policies by priority, and the rules inside each by priority: the first rule whose
//! conditions all hold decides, and a policy none of whose rules match gives way to the next. So
//! a rule with no condition, in a policy for the Everyone group, hides every rule after it. Only
//! rules a user can still reach are judged; a condition this release does not know never hides
//! anything, so an unread condition cannot turn into a pass.

use std::collections::BTreeSet;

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
        portable::{self, Judged},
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
const INACTIVE: &str = "INACTIVE";
const DENY: &str = "DENY";
const ALLOW: &str = "ALLOW";
const ASSURANCE: &str = "ASSURANCE";
const ONE_FACTOR: &str = "1FA";
const TWO_FACTORS: &str = "2FA";
/// The authentication provider of a password policy that covers every provider.
const ANY_PROVIDER: &str = "ANY";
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
    resource_scope: "The global session policies of one Okta org and, on Identity Engine, the app sign-in policies that have an app. On Classic Engine only the Okta sign-on policies are read, not the sign-on rules of single apps. Whether each user has enrolled a factor is not part of this test.",
    how_to_fix: "In the Okta Admin Console open Security > Global Session Policy and set every rule that allows access to require multi-factor authentication, the default rule included. On Identity Engine you can instead open Security > Authentication Policies and set every rule of each policy in use to require two factors. When evidence is insufficient, grant the service app okta.policies.read and okta.groups.read and run the check again.",
    versions: &[RuleVersion {
        version: USERS_MFA.version,
        why_it_matters: Some(
            "One stolen password opens every app behind Okta when no second factor is asked for.",
        ),
        checks: "Reads the active global session policies and their rules in the order Okta applies them, leaving out rules no user can reach because an earlier rule already covers everyone. When one of them lets a user in with a single factor on Identity Engine, it also reads the app sign-in policies that have an app.",
        passes_when: "Every global session rule that allows access requires multi-factor authentication, or every rule of the app sign-in policies in use that allows access requires two factors.",
        fails_when: "A global session rule allows access without multi-factor authentication and, on Identity Engine, a rule of an app sign-in policy in use allows access with one factor. On Classic Engine the session rule alone fails the test.",
        insufficient_when: "A policy, rule, app or group listing could not be read in full, a scope was not granted, the org did not say which engine it runs when that decides the result, or a rule uses a verification method this release cannot judge.",
    }],
};

pub const PASSWORD: RuleIdentity = RuleIdentity {
    id: "okta.password-policy",
    version: "okta.password-policy@1",
    provider: PROVIDER,
    permissions: &POLICY_SCOPES,
    check_prefix: "okta-password-policy",
    record_addressed: true,
    title: "Okta password policies are strong enough",
    statement: "Every Okta password policy in use must ask for at least the set password length, refuse common passwords and lock an account after no more than the set number of failed attempts.",
};

pub const PASSWORD_CATALOG: CatalogRule = CatalogRule {
    rule: PASSWORD,
    resource_scope: "Every active password policy of one Okta org that can apply to a user, for each authentication provider.",
    how_to_fix: "In the Okta Admin Console open Security > Authenticators > Password (Security > Authentication > Password on Classic Engine). In each policy named here raise the minimum length, turn on the common password check and set the lockout. Raise the minimum length in this test's Settings to 15 when a password is the only factor. When evidence is insufficient, grant the service app okta.policies.read and okta.groups.read and run the check again.",
    versions: &[RuleVersion {
        version: PASSWORD.version,
        why_it_matters: Some(
            "Short or common passwords are the first thing an attacker tries, and without a lockout they can keep trying.",
        ),
        checks: "Reads the active password policies in the order Okta applies them, leaving out a policy no user can reach because an earlier one already covers everyone, and compares the minimum length, the common password check and the lockout of each with this test's settings. The record also shows the character, history and expiry settings, which do not decide the result.",
        passes_when: "Every password policy in use asks for at least the minimum length, refuses common passwords and locks the account after at most the set number of failed attempts.",
        fails_when: "A password policy in use allows a shorter password, does not refuse common passwords, or locks the account later than the set number of failed attempts or never.",
        insufficient_when: "The policy, rule or group listing could not be read in full, a scope was not granted, no password policy is in use, or a policy does not state one of these settings.",
    }],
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
    how_to_fix: "In the Okta Admin Console open Security > Global Session Policy and, in each rule named here, set the maximum idle time and the maximum session lifetime, the default rule included. Set the limits your policy asks for in this test's Settings. When evidence is insufficient, grant the service app okta.policies.read and okta.groups.read and run the check again.",
    versions: &[RuleVersion {
        version: SESSION.version,
        why_it_matters: Some(
            "A session that never ends keeps a lost laptop or a copied cookie signed in.",
        ),
        checks: "Reads the active global session policies and their rules in the order Okta applies them, leaving out rules no user can reach because an earlier rule already covers everyone, and compares the idle time and the session lifetime of each rule that allows access with this test's settings.",
        passes_when: "Every global session rule that allows access ends an idle session and any session within the set limits.",
        fails_when: "A global session rule that allows access has a longer idle time or session lifetime than the set limit, or has no limit.",
        insufficient_when: "The policy, rule or group listing could not be read in full, a scope was not granted, no rule allows access, or a rule does not state its limits.",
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
    parameters: &[MIN_LENGTH, MAX_ATTEMPTS],
};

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

pub const PASSWORD_INPUTS: [RuleParameterInput; 2] = [
    at_least_one(PASSWORD.id, MIN_LENGTH.key, Control::Count),
    at_least_one(PASSWORD.id, MAX_ATTEMPTS.key, Control::Count),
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
    /// Active, by priority. A status Okta did not state counts as active, so nothing in force is
    /// left out by mistake.
    fn in_force(mut listed: Vec<Self>) -> Result<Vec<Self>, SourceError> {
        let mut seen = BTreeSet::new();
        for item in &listed {
            if !seen.insert(checked(&item.id)?.to_owned()) {
                return Err(SourceError::InvalidResponse);
            }
        }
        listed.retain(|item| item.status.as_deref() != Some(INACTIVE));
        listed.sort_by_key(|item| (item.priority.unwrap_or(i64::MAX), item.id.clone()));
        Ok(listed)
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

    /// Whether the policy names the Everyone group and leaves nobody out.
    fn covers_everyone(&self, everyone: &str) -> bool {
        self.conditions
            .as_ref()
            .and_then(|conditions| conditions.get("people"))
            .is_some_and(|people| {
                includes(&people["groups"], everyone) && neutral("people", people, everyone)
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

/// The rules up to and including the first that holds for everyone; no later rule applies.
fn until_unconditional(rules: Vec<Raw>, everyone: &str) -> (Vec<Raw>, bool) {
    match rules.iter().position(|rule| rule.unconditional(everyone)) {
        Some(last) => (rules.into_iter().take(last + 1).collect(), true),
        None => (rules, false),
    }
}

/// One password policy a user can fall under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordPolicy {
    id: String,
    name: String,
    /// Where the accounts under it come from, such as `OKTA` or `ACTIVE_DIRECTORY`.
    provider: String,
    min_length: Option<u64>,
    refuses_common: Option<bool>,
    /// Failed attempts before lockout; zero means Okta never locks the account.
    max_attempts: Option<u64>,
}

/// A password policy with the settings the record shows but does not judge.
pub type ShownPassword = (PasswordPolicy, String);

/// One global session policy rule a user can reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionRule {
    id: String,
    name: String,
    policy: String,
    /// Whether it lets a user in. Anything but a stated refusal does.
    allows: bool,
    requires_factor: Option<bool>,
    idle_minutes: Option<u64>,
    /// Zero means the session has no limit.
    lifetime_minutes: Option<u64>,
}

/// One rule of an app sign-in policy in use that does not refuse access or ask for two factors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppRule {
    id: String,
    name: String,
    policy: String,
    factors: Factors,
}

/// How many factors an app sign-in rule that allows access asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
        let asks = |rule: &SessionRule| !rule.allows || rule.requires_factor == Some(true);
        let apps = match &sessions {
            Ok(rules) if engine == Some(Engine::IdentityEngine) && !rules.iter().all(asks) => {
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
    ) -> Result<Vec<ShownPassword>, SourceError> {
        let mut found = Vec::new();
        // The providers whose every account already falls under an earlier policy.
        let mut settled = BTreeSet::new();
        for policy in self.policies(PASSWORD_TYPE, token, deadline).await? {
            let condition = policy
                .conditions
                .as_ref()
                .map_or(&Value::Null, |conditions| &conditions["authProvider"]);
            let provider = condition["provider"]
                .as_str()
                .unwrap_or("UNKNOWN")
                .to_owned();
            if settled.contains(&provider) || settled.contains(ANY_PROVIDER) {
                continue;
            }
            let rules = self.policy_rules(&policy, token, deadline).await?;
            // A policy for single directories leaves the provider's other directories to a later one.
            if policy.covers_everyone(everyone)
                && empty(&condition["include"])
                && rules.iter().any(|rule| rule.unconditional(everyone))
            {
                settled.insert(provider.clone());
            }
            let shown = shown_password_settings(&policy);
            found.push((
                PasswordPolicy {
                    min_length: policy.number("/password/complexity/minLength"),
                    refuses_common: policy.flag("/password/complexity/dictionary/common/exclude"),
                    max_attempts: policy.number("/password/lockout/maxAttempts"),
                    id: policy.id,
                    name: policy.name,
                    provider,
                },
                shown,
            ));
        }
        Ok(found)
    }

    async fn session_rules(
        &self,
        everyone: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<SessionRule>, SourceError> {
        let mut found = Vec::new();
        for policy in self.policies(SESSION_TYPE, token, deadline).await? {
            let rules = self.policy_rules(&policy, token, deadline).await?;
            let (rules, closed) = until_unconditional(rules, everyone);
            found.extend(rules.into_iter().map(|rule| SessionRule {
                allows: rule.text("/signon/access").as_deref() != Some(DENY),
                requires_factor: rule.flag("/signon/requireFactor"),
                idle_minutes: rule.number("/signon/session/maxSessionIdleMinutes"),
                lifetime_minutes: rule.number("/signon/session/maxSessionLifetimeMinutes"),
                id: rule.id,
                name: rule.name,
                policy: policy.name.clone(),
            }));
            if closed && policy.covers_everyone(everyone) {
                break;
            }
        }
        Ok(found)
    }

    /// The allowing rules of the app sign-in policies that have an active app.
    async fn app_rules(
        &self,
        everyone: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<AppRule>, SourceError> {
        let mut found = Vec::new();
        for policy in self.policies(APP_TYPE, token, deadline).await? {
            let rules = self.policy_rules(&policy, token, deadline).await?;
            let (rules, _) = until_unconditional(rules, everyone);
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
            // A policy no active app uses lets nobody in, so it is asked about only when a rule
            // of it could decide the result.
            if rules.iter().any(|rule| rule.factors != Factors::Two) {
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
            found.extend(rules);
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

/// Fails when anything fails, passes when everything passes and there is something to judge.
/// `None` stands for an item that could not be decided.
fn overall(items: impl IntoIterator<Item = Option<bool>>) -> Outcome {
    let (mut judged, mut undecided) = (false, false);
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

/// Complete, unless the answers Okta gave could not decide the check.
fn coverage_of(outcome: Outcome, observed_any: bool) -> Coverage {
    if outcome == Outcome::InsufficientEvidence {
        Coverage::interrupted(observed_any, CoverageReason::SourceUnavailable)
    } else {
        Coverage::complete()
    }
}

/// Every failed item, or `None` when an undecided one stands beside them: accepting the known
/// failures would hide it.
fn failing<'a, T: 'a>(
    items: &'a [T],
    judge: impl Fn(&T) -> Option<bool>,
    resource: impl Fn(&T) -> FailingResource,
) -> Option<Vec<FailingResource>> {
    let mut resources = Vec::new();
    for item in items {
        if !judge(item)? {
            resources.push(resource(item));
        }
    }
    Some(resources)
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

// ---- Password policies

fn password_ok(policy: &PasswordPolicy, min_length: u64, max_attempts: u64) -> Option<bool> {
    let parts = [
        policy.min_length.map(|length| length >= min_length),
        policy.refuses_common,
        policy
            .max_attempts
            .map(|attempts| attempts != 0 && attempts <= max_attempts),
    ];
    if parts.contains(&Some(false)) {
        Some(false)
    } else {
        parts.iter().all(Option::is_some).then_some(true)
    }
}

fn password_limits(settings: &Settings) -> Option<(u64, u64)> {
    Some((
        settings.count(MIN_LENGTH.key)?.into(),
        settings.count(MAX_ATTEMPTS.key)?.into(),
    ))
}

fn evaluate_password(policies: Option<&[PasswordPolicy]>, settings: &Settings) -> Outcome {
    let (Some(policies), Some((length, attempts))) = (policies, password_limits(settings)) else {
        return Outcome::InsufficientEvidence;
    };
    overall(
        policies
            .iter()
            .map(|policy| password_ok(policy, length, attempts)),
    )
}

pub(super) fn judge_password(judged: &Judged<'_>) -> Option<Outcome> {
    let policies: Option<Vec<PasswordPolicy>> = recorded(judged, PASSWORD_PARAMETERS.parameters)?;
    Some(evaluate_password(policies.as_deref(), &judged.settings))
}

fn password_detail(policy: &PasswordPolicy, shown: &str) -> String {
    let length = policy.min_length.map_or_else(
        || "does not state a minimum length".to_owned(),
        |length| format!("asks for at least {length} characters"),
    );
    let common = match policy.refuses_common {
        Some(true) => "refuses common passwords",
        Some(false) => "does not refuse common passwords",
        None => "does not state whether it refuses common passwords",
    };
    let lockout = match policy.max_attempts {
        None => "does not state a lockout".to_owned(),
        Some(0) => "never locks an account".to_owned(),
        Some(attempts) => format!("locks the account after {attempts} failed attempts"),
    };
    format!(
        "For {} accounts: {length}, {common} and {lockout}. It also {shown}.",
        policy.provider
    )
}

pub(super) fn password_result(
    run: &Run<'_>,
    readings: &Readings,
    settings: &Settings,
) -> CheckResult {
    let listed = match &readings.passwords {
        Ok(listed) => listed,
        Err(error) => {
            return run.unread(PASSWORD, settings, *error, "Password policies");
        }
    };
    let policies: Vec<PasswordPolicy> = listed.iter().map(|(policy, _)| policy.clone()).collect();
    let outcome = evaluate_password(Some(&policies), settings);
    let (length, attempts) = password_limits(settings).unwrap_or_default();
    let judge = |policy: &PasswordPolicy| password_ok(policy, length, attempts);
    let meeting = policies
        .iter()
        .filter(|policy| judge(policy) == Some(true))
        .count();
    let summary = format!(
        "{meeting} of {} password policies in use ask for at least {length} characters, refuse common passwords and lock the account after at most {attempts} failed attempts.",
        policies.len()
    );
    let mut facts = vec![run.fact("summary", "Password policies", summary.clone())];
    facts.extend(listed.iter().map(|(policy, shown)| {
        run.fact(
            format!("policy-{}", policy.id),
            state_label("Password policy", judge(policy), &policy.name),
            password_detail(policy, shown),
        )
    }));
    run.record(
        PASSWORD,
        settings,
        Verdict {
            coverage: coverage_of(outcome, !policies.is_empty()),
            outcome,
            facts,
            description: format!("Okta {}: {summary}", run.org),
            judged: json(&policies),
            failing: failing(&policies, judge, |policy| {
                FailingResource::new(
                    format!("okta-policy/{}", policy.id),
                    named(&policy.name, ""),
                )
            }),
            blocking: Vec::new(),
        },
    )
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

// ---- Session limits

fn session_ok(rule: &SessionRule, idle: u64, lifetime: u64) -> Option<bool> {
    let within = |value: Option<u64>, limit: u64| value.map(|value| value != 0 && value <= limit);
    let parts = [
        within(rule.idle_minutes, idle),
        within(rule.lifetime_minutes, lifetime),
    ];
    if parts.contains(&Some(false)) {
        Some(false)
    } else {
        parts.iter().all(Option::is_some).then_some(true)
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

fn evaluate_session(rules: Option<&[SessionRule]>, settings: &Settings) -> Outcome {
    let (Some(rules), Some((idle, lifetime))) = (rules, session_limits(settings)) else {
        return Outcome::InsufficientEvidence;
    };
    overall(
        rules
            .iter()
            .filter(|rule| rule.allows)
            .map(|rule| session_ok(rule, idle, lifetime)),
    )
}

pub(super) fn judge_session(judged: &Judged<'_>) -> Option<Outcome> {
    let rules: Option<Vec<SessionRule>> = recorded(judged, SESSION_PARAMETERS.parameters)?;
    Some(evaluate_session(rules.as_deref(), &judged.settings))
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
    let rules = match &readings.sessions {
        Ok(rules) => rules,
        Err(error) => {
            return run.unread(SESSION, settings, *error, "Global session policies");
        }
    };
    let outcome = evaluate_session(Some(rules), settings);
    let (idle, lifetime) = session_limits(settings).unwrap_or_default();
    let allowing: Vec<SessionRule> = rules.iter().filter(|rule| rule.allows).cloned().collect();
    let judge = |rule: &SessionRule| session_ok(rule, idle, lifetime);
    let meeting = allowing
        .iter()
        .filter(|rule| judge(rule) == Some(true))
        .count();
    let summary = format!(
        "{meeting} of {} global session rules that let a user in end an idle session within {idle} minutes and any session within {} hours.",
        allowing.len(),
        lifetime / MINUTES_PER_HOUR
    );
    let mut facts = vec![run.fact("summary", "Session limits", summary.clone())];
    facts.extend(allowing.iter().map(|rule| {
        run.fact(
            format!("rule-{}", rule.id),
            state_label(
                "Session rule",
                judge(rule),
                &named(&rule.policy, &rule.name),
            ),
            format!(
                "The idle time {} and the session lifetime {}.",
                minutes(rule.idle_minutes),
                minutes(rule.lifetime_minutes)
            ),
        )
    }));
    run.record(
        SESSION,
        settings,
        Verdict {
            coverage: coverage_of(outcome, !rules.is_empty()),
            outcome,
            facts,
            description: format!("Okta {}: {summary}", run.org),
            judged: json(rules),
            failing: failing(&allowing, judge, session_resource),
            blocking: Vec::new(),
        },
    )
}

fn session_resource(rule: &SessionRule) -> FailingResource {
    FailingResource::new(
        format!("okta-policy-rule/{}", rule.id),
        named(&rule.policy, &rule.name),
    )
}

// ---- Multi-factor for every user

/// What the multi-factor check judges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UsersMfa {
    engine: Option<Engine>,
    sessions: Vec<SessionRule>,
    /// Null when the app sign-in rules were not read.
    apps: Option<Vec<AppRule>>,
}

impl AppRule {
    fn asks_two(&self) -> Option<bool> {
        match self.factors {
            Factors::Two => Some(true),
            Factors::One => Some(false),
            Factors::Unknown => None,
        }
    }
}

impl UsersMfa {
    /// Whether the global session rules alone hold every user to a second factor.
    fn session(&self) -> Outcome {
        overall(
            self.sessions
                .iter()
                .filter(|rule| rule.allows)
                .map(|rule| rule.requires_factor),
        )
    }

    fn apps(&self) -> Outcome {
        overall(self.apps.iter().flatten().map(AppRule::asks_two))
    }

    fn evaluate(&self) -> Outcome {
        match (self.session(), self.engine) {
            (Outcome::Passed, _) => Outcome::Passed,
            // Classic Engine asks for the second factor in its sign-on policy only.
            (session, Some(Engine::Classic)) => session,
            // Without one session rule that lets a user in, what was read is not the org's policy.
            _ if !self.sessions.iter().any(|rule| rule.allows) => Outcome::InsufficientEvidence,
            (session, Some(Engine::IdentityEngine)) => match (session, self.apps()) {
                (_, Outcome::Passed) => Outcome::Passed,
                (Outcome::Failed, Outcome::Failed) => Outcome::Failed,
                _ => Outcome::InsufficientEvidence,
            },
            (_, None) => Outcome::InsufficientEvidence,
        }
    }
}

pub(super) fn judge_users_mfa(judged: &Judged<'_>) -> Option<Outcome> {
    let inputs: Option<UsersMfa> = recorded(judged, &[])?;
    Some(inputs.map_or(Outcome::InsufficientEvidence, |inputs| inputs.evaluate()))
}

pub(super) fn users_mfa_result(run: &Run<'_>, readings: &Readings) -> CheckResult {
    let settings = Settings::defaults(&[]);
    let what = "Sign-in policies";
    let sessions = match &readings.sessions {
        Ok(rules) => rules.clone(),
        Err(error) => return run.unread(USERS_MFA, &settings, *error, what),
    };
    let apps = match &readings.apps {
        Some(Err(error)) => return run.unread(USERS_MFA, &settings, *error, what),
        Some(Ok(rules)) => Some(rules.clone()),
        None => None,
    };
    let inputs = UsersMfa {
        engine: readings.engine,
        sessions,
        apps,
    };
    let outcome = inputs.evaluate();
    let allowing: Vec<SessionRule> = inputs
        .sessions
        .iter()
        .filter(|rule| rule.allows)
        .cloned()
        .collect();
    let asking = allowing
        .iter()
        .filter(|rule| rule.requires_factor == Some(true))
        .count();
    let mut summary = format!(
        "{asking} of {} global session rules that let a user in require multi-factor authentication.",
        allowing.len()
    );
    let two = |rules: &[AppRule]| {
        rules
            .iter()
            .filter(|rule| rule.asks_two() == Some(true))
            .count()
    };
    if let Some(rules) = &inputs.apps {
        summary.push_str(&format!(
            " {} of {} rules of the app sign-in policies in use require two factors.",
            two(rules),
            rules.len()
        ));
    } else if inputs.engine.is_none() && outcome == Outcome::InsufficientEvidence {
        summary.push_str(" The org did not say which engine it runs, so whether app sign-in policies ask for the second factor is not known.");
    }
    let mut facts = vec![run.fact("summary", "Second factor for every user", summary.clone())];
    facts.extend(allowing.iter().map(|rule| {
        run.fact(
            format!("rule-{}", rule.id),
            format!("Session rule: {}", named(&rule.policy, &rule.name)),
            match rule.requires_factor {
                Some(true) => "Requires multi-factor authentication.",
                Some(false) => "Lets a user in without multi-factor authentication.",
                None => "Does not state whether it requires multi-factor authentication.",
            },
        )
    }));
    let weak: Vec<&AppRule> = inputs
        .apps
        .iter()
        .flatten()
        .filter(|rule| rule.factors != Factors::Two)
        .collect();
    let failing = match &inputs.apps {
        Some(rules) => failing(rules, AppRule::asks_two, |rule| {
            FailingResource::new(
                format!("okta-policy-rule/{}", rule.id),
                named(&rule.policy, &rule.name),
            )
        }),
        None => failing(&allowing, |rule| rule.requires_factor, session_resource),
    };
    let judged = json(&inputs);
    portable::fit_check(run.workspace, weak.len(), |kept| {
        let mut facts = facts.clone();
        facts.extend(weak.iter().take(kept).map(|rule| {
            run.fact(
                format!("app-rule-{}", rule.id),
                format!("App sign-in rule: {}", named(&rule.policy, &rule.name)),
                match rule.factors {
                    Factors::One => "Lets a user into its apps with one factor.",
                    _ => "Uses a verification method this check does not judge.",
                },
            )
        }));
        if kept < weak.len() {
            facts.push(run.fact(
                "not-listed",
                "Not listed",
                format!(
                    "{} more app sign-in rules are left out so the record fits in one export.",
                    weak.len() - kept
                ),
            ));
        }
        run.record(
            USERS_MFA,
            &settings,
            Verdict {
                coverage: coverage_of(outcome, !inputs.sessions.is_empty()),
                outcome,
                facts,
                description: format!("Okta {}: {summary}", run.org),
                judged: judged.clone(),
                failing: failing.clone(),
                blocking: Vec::new(),
            },
        )
    })
}
