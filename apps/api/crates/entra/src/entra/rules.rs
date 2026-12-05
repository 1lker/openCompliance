//! The administrator MFA rule: every selected account that holds a privileged directory role is
//! capable of multi-factor authentication, and enforcement applies to it. Capability and
//! enforcement are separate parts, as in the Google Workspace administrator check. Rule text,
//! permissions and licences come from the audited research of 4 December 2026 and the issue's
//! connector contract.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::{
    Config,
    collect::{Held, PrincipalKind, Read, Snapshot},
    source::SourceError,
};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
    Provider, RuleIdentity, Target,
    catalog::{CatalogRule, RuleVersion},
};

const COLLECTOR_VERSION: &str = "microsoft-graph-collector@1";
const SOURCE: &str = "Microsoft Graph";

pub const ROLE_MANAGEMENT: &str = "RoleManagement.Read.Directory";
pub const ROLE_ELIGIBILITY: &str = "RoleEligibilitySchedule.Read.Directory";
pub const GROUP_MEMBERS: &str = "GroupMember.ReadBasic.All";
pub const USERS: &str = "User.Read.All";
pub const AUDIT_LOG: &str = "AuditLog.Read.All";
pub const POLICIES: &str = "Policy.Read.All";

/// The licence registration details need (the issue's connector contract; the Usage and
/// insights reports need it: authentication methods activity page).
pub const REGISTRATION_LICENCE: &str = "Microsoft Entra ID P1 or P2";
/// The licence eligible assignments through Privileged Identity Management need (Entra ID
/// licensing fundamentals).
pub const PIM_LICENCE: &str = "Microsoft Entra ID P2 or Microsoft Entra ID Governance";
/// The licence Conditional Access needs (Conditional Access overview).
pub const CONDITIONAL_ACCESS_LICENCE: &str = "Microsoft Entra ID P1";
/// "The data in the report is not updated in real-time and may reflect a latency of up to 36
/// hours." <https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity>
pub const REGISTRATION_LAG_HOURS: i32 = 36;

/// One application permission the rule reads with, the fact it unlocks and the licence that
/// fact needs.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraPermission)]
pub struct Permission {
    pub permission: &'static str,
    pub unlocks: &'static str,
    #[schema(required = true)]
    pub licence: Option<&'static str>,
}

pub const PERMISSIONS: [Permission; 6] = [
    Permission {
        permission: ROLE_MANAGEMENT,
        unlocks: "Active directory role assignments and role names",
        licence: None,
    },
    Permission {
        permission: ROLE_ELIGIBILITY,
        unlocks: "Eligible role assignments through Privileged Identity Management",
        licence: Some(PIM_LICENCE),
    },
    Permission {
        permission: GROUP_MEMBERS,
        unlocks: "Members of groups that hold a role",
        licence: None,
    },
    Permission {
        permission: USERS,
        unlocks: "Whether each account is enabled and whether it is a guest",
        licence: None,
    },
    Permission {
        permission: AUDIT_LOG,
        unlocks: "Registration details: MFA capable, MFA registered and the methods registered",
        licence: Some(REGISTRATION_LICENCE),
    },
    Permission {
        permission: POLICIES,
        unlocks: "Security defaults and Conditional Access policies, which say whether MFA is enforced",
        licence: Some(CONDITIONAL_ACCESS_LICENCE),
    },
];

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-entra-id-admin-mfa",
    version: "microsoft-entra-id-admin-mfa@1",
    provider: Provider::Entra,
    permissions: &[
        ROLE_MANAGEMENT,
        ROLE_ELIGIBILITY,
        GROUP_MEMBERS,
        USERS,
        AUDIT_LOG,
        POLICIES,
    ],
    check_prefix: "microsoft-entra-id-admin-mfa",
    record_addressed: true,
    title: "Administrator MFA",
    statement: "Every selected account that holds a privileged directory role can do multi-factor authentication, and enforcement applies to it.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The selected accounts that hold a Microsoft Entra directory role in the tenant: active, eligible through Privileged Identity Management, or through a group.",
    how_to_fix: "Require MFA for every administrator role with Conditional Access, or turn on security defaults, and have each administrator register a method that makes them MFA capable.",
    versions: &[RuleVersion {
        version: "microsoft-entra-id-admin-mfa@1",
        checks: "Lists every directory role holder, then reads for each selected holder whether the account is enabled, its registration details and whether security defaults or an enabled Conditional Access policy requires MFA for it.",
        passes_when: "Every enabled selected member account that holds a role is MFA capable and MFA is enforced for it, and every part was read in full.",
        fails_when: "An enabled selected account that holds a role is not MFA capable, or neither security defaults nor any enabled Conditional Access policy requires MFA for it.",
        insufficient_when: "A role listing, a group, an account, its registration details or the enforcement data could not be read, for example without the permission or the licence it needs; or no selected account holds a role.",
    }],
};

/// How many of the evaluated accounts satisfy one part of the rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraPart)]
pub struct Part {
    pub satisfied: usize,
    pub total: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraCapability)]
pub enum Capability {
    Capable,
    /// Registered for MFA, but its methods do not make it MFA capable.
    RegisteredNotCapable,
    NotRegistered,
    /// The registration details could not be read, or the report did not list the account.
    NotRead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraEnforcement)]
pub enum Enforcement {
    Enforced,
    NotEnforced,
    /// The enforcement data could not be read, or a policy's conditions leave it open whether it
    /// applies.
    NotDetermined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraEnforcementSource)]
pub enum EnforcementSource {
    SecurityDefaults,
    ConditionalAccess,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraAccountOutcome)]
pub enum AccountOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    /// Not evaluated: a disabled account, or one that holds no directory role.
    Excluded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraExclusion)]
pub enum Exclusion {
    Disabled,
    NoRole,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRoleHolding)]
pub struct RoleHolding {
    pub role: String,
    pub held: Held,
}

/// One selected account and its facts, each with the time it was read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraAccount)]
pub struct AccountEvidence {
    pub object_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    /// Null when the account could not be read.
    #[schema(required = true)]
    pub enabled: Option<bool>,
    pub roles: Vec<RoleHolding>,
    pub capability: Capability,
    /// Registered for MFA, which is weaker than capable; null when not read.
    #[schema(required = true)]
    pub registered: Option<bool>,
    pub methods: Vec<String>,
    pub enforcement: Enforcement,
    #[schema(required = true)]
    pub enforced_by: Option<EnforcementSource>,
    /// The Conditional Access policies that decided enforcement: those that require MFA for the
    /// account, or, when it is not determined, those whose conditions leave it open.
    pub policies: Vec<String>,
    pub outcome: AccountOutcome,
    #[schema(required = true)]
    pub excluded: Option<Exclusion>,
    pub account_observed_at: DateTime<Utc>,
    pub roles_observed_at: DateTime<Utc>,
    pub registration_observed_at: DateTime<Utc>,
    pub enforcement_observed_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraHolderKind)]
pub enum HolderKind {
    Guest,
    ServicePrincipal,
    /// A member account the operator has not selected.
    NotSelected,
}

/// A role holder that is not evaluated: guests, service principals and unselected accounts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRoleHolder)]
pub struct HolderEvidence {
    pub object_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    pub kind: HolderKind,
    pub roles: Vec<RoleHolding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraReadState)]
pub enum ReadState {
    Read,
    /// Graph refused it: the permission is missing or the tenant lacks the licence.
    Refused,
    /// Graph could not be read in full for another reason.
    Unread,
}

/// What one run found, stored on the run and shown on the connection screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraEvidence)]
pub struct Evidence {
    pub capability: Part,
    pub enforcement: Part,
    /// Null when security defaults could not be read.
    #[schema(required = true)]
    pub security_defaults: Option<bool>,
    pub eligible_assignments: ReadState,
    pub registration_details: ReadState,
    pub conditional_access: ReadState,
    pub accounts: Vec<AccountEvidence>,
    pub other_holders: Vec<HolderEvidence>,
}

fn read_state<T>(read: &Read<T>) -> ReadState {
    match &read.value {
        Ok(_) => ReadState::Read,
        Err(SourceError::Refused) => ReadState::Refused,
        Err(_) => ReadState::Unread,
    }
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Whether one Conditional Access policy requires MFA for the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applies {
    Yes,
    No,
    /// The policy names groups or narrows sign-ins by conditions, so whether it requires MFA for
    /// this account is not determined.
    Open,
}

/// Whether the policy's grant requires MFA on its own: `mfa` or an authentication strength, and
/// under OR no other control beside it.
fn requires_mfa(policy: &Value) -> bool {
    let grant = &policy["grantControls"];
    let builtin = strings(&grant["builtInControls"]);
    let strength = !grant["authenticationStrength"].is_null();
    let mfa = builtin
        .iter()
        .any(|control| control.eq_ignore_ascii_case("mfa"))
        || strength;
    let controls = builtin.len() + usize::from(strength);
    let or = grant["operator"]
        .as_str()
        .is_some_and(|operator| operator.eq_ignore_ascii_case("OR"));
    mfa && !(or && controls > 1)
}

/// Conditions that narrow which sign-ins a policy covers.
fn narrowed(conditions: &Value) -> bool {
    let all = |values: Vec<&str>| values.iter().any(|value| value.eq_ignore_ascii_case("all"));
    let locations = &conditions["locations"];
    let client_apps = strings(&conditions["clientAppTypes"]);
    (!locations.is_null()
        && (!all(strings(&locations["includeLocations"]))
            || !strings(&locations["excludeLocations"]).is_empty()))
        || !conditions["platforms"].is_null()
        || !strings(&conditions["signInRiskLevels"]).is_empty()
        || !strings(&conditions["userRiskLevels"]).is_empty()
        || (!client_apps.is_empty() && !all(client_apps))
        || !strings(&conditions["applications"]["excludeApplications"]).is_empty()
}

/// `roles_known` says whether every role holding was read: when one was not, the account may
/// hold a role the policy includes or excludes that `templates` does not show.
fn applies(
    policy: &Value,
    account: &str,
    templates: &BTreeSet<String>,
    roles_known: bool,
) -> Applies {
    if policy["state"].as_str() != Some("enabled") || !requires_mfa(policy) {
        return Applies::No;
    }
    let conditions = &policy["conditions"];
    let all = |values: Vec<&str>| values.iter().any(|value| value.eq_ignore_ascii_case("all"));
    if !all(strings(&conditions["applications"]["includeApplications"])) {
        return Applies::No;
    }
    let users = &conditions["users"];
    let named = |key: &str| {
        strings(&users[key])
            .iter()
            .any(|id| id.eq_ignore_ascii_case(account))
    };
    let role = |key: &str| {
        strings(&users[key])
            .iter()
            .any(|id| templates.contains(&id.to_ascii_lowercase()))
    };
    if named("excludeUsers") || role("excludeRoles") {
        return Applies::No;
    }
    let included =
        all(strings(&users["includeUsers"])) || named("includeUsers") || role("includeRoles");
    let by_group = !strings(&users["includeGroups"]).is_empty();
    let unread = |key: &str| !roles_known && !strings(&users[key]).is_empty();
    let maybe_included = unread("includeRoles");
    if !included && !by_group && !maybe_included {
        return Applies::No;
    }
    if !included
        || unread("excludeRoles")
        || !strings(&users["excludeGroups"]).is_empty()
        || narrowed(conditions)
    {
        return Applies::Open;
    }
    Applies::Yes
}

/// Enforcement for one account: security defaults first, then every enabled Conditional Access
/// policy. Missing data never reads as enforced.
fn enforcement(
    snapshot: &Snapshot,
    account: &str,
    templates: &BTreeSet<String>,
    roles_known: bool,
) -> (Enforcement, Option<EnforcementSource>, Vec<String>) {
    if snapshot.security_defaults.value == Ok(true) {
        return (
            Enforcement::Enforced,
            Some(EnforcementSource::SecurityDefaults),
            Vec::new(),
        );
    }
    let Ok(policies) = &snapshot.policies.value else {
        return (Enforcement::NotDetermined, None, Vec::new());
    };
    let mut covering = Vec::new();
    let mut open = Vec::new();
    for policy in policies {
        let name = || {
            policy["displayName"]
                .as_str()
                .or(policy["id"].as_str())
                .unwrap_or_default()
                .to_owned()
        };
        match applies(policy, account, templates, roles_known) {
            Applies::Yes => covering.push(name()),
            Applies::Open => open.push(name()),
            Applies::No => {}
        }
    }
    if !covering.is_empty() {
        covering.sort();
        return (
            Enforcement::Enforced,
            Some(EnforcementSource::ConditionalAccess),
            covering,
        );
    }
    // Without security defaults read as off, an uncovered account is not determined.
    if !open.is_empty() || snapshot.security_defaults.value != Ok(false) {
        open.sort();
        (Enforcement::NotDetermined, None, open)
    } else {
        (Enforcement::NotEnforced, None, Vec::new())
    }
}

fn role_name(snapshot: &Snapshot, role_id: &str) -> String {
    snapshot
        .roles
        .value
        .as_ref()
        .ok()
        .and_then(|roles| roles.get(role_id))
        .map_or_else(|| role_id.to_owned(), |role| role.name.clone())
}

fn template(snapshot: &Snapshot, role_id: &str) -> String {
    snapshot
        .roles
        .value
        .as_ref()
        .ok()
        .and_then(|roles| roles.get(role_id))
        .map_or_else(|| role_id.to_owned(), |role| role.template_id.clone())
        .to_ascii_lowercase()
}

/// The rule over the snapshot: the evidence and the coverage of the run.
pub fn evaluate(snapshot: &Snapshot, config: &Config) -> (Evidence, Coverage, Outcome) {
    let holdings: Vec<_> = [&snapshot.active, &snapshot.eligible, &snapshot.via_groups]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .collect();
    let roles_of = |id: &str| -> Vec<RoleHolding> {
        let mut roles: Vec<RoleHolding> = holdings
            .iter()
            .filter(|holding| holding.principal_id == id && holding.kind == PrincipalKind::User)
            .map(|holding| RoleHolding {
                role: role_name(snapshot, &holding.role_id),
                held: holding.held,
            })
            .collect();
        roles.sort_by(|a, b| (&a.role, a.held).cmp(&(&b.role, b.held)));
        roles.dedup();
        roles
    };
    let roles_read = snapshot.active.value.is_ok()
        && snapshot.eligible.value.is_ok()
        && snapshot.via_groups.value.is_ok();
    let roles_observed_at = snapshot
        .active
        .observed_at
        .max(snapshot.eligible.observed_at)
        .max(snapshot.via_groups.observed_at);
    let enforcement_observed_at = snapshot
        .security_defaults
        .observed_at
        .max(snapshot.policies.observed_at);
    let mut capability = Part::default();
    let mut enforced = Part::default();
    let mut accounts = Vec::new();
    let mut unread = false;
    for id in &config.accounts {
        let account = snapshot.users.get(id);
        let user = account
            .and_then(|read| read.value.as_ref().ok())
            .cloned()
            .flatten();
        let registration = snapshot.registration.get(id);
        let details = registration
            .and_then(|read| read.value.as_ref().ok())
            .cloned()
            .flatten();
        let roles = roles_of(id);
        let templates: BTreeSet<String> = holdings
            .iter()
            .filter(|holding| holding.principal_id == *id)
            .map(|holding| template(snapshot, &holding.role_id))
            .collect();
        let capable = match &details {
            Some(details) if details.capable => Capability::Capable,
            Some(details) if details.registered => Capability::RegisteredNotCapable,
            Some(_) => Capability::NotRegistered,
            None => Capability::NotRead,
        };
        let (enforcement, enforced_by, policies) =
            enforcement(snapshot, id, &templates, roles_read);
        let enabled = user.as_ref().and_then(|user| user.enabled);
        let excluded = if enabled == Some(false) {
            Some(Exclusion::Disabled)
        } else if roles_read && roles.is_empty() {
            Some(Exclusion::NoRole)
        } else {
            None
        };
        // An account fails only once a privileged role it holds was observed.
        let outcome = if excluded.is_some() {
            AccountOutcome::Excluded
        } else if !roles.is_empty()
            && (capable == Capability::RegisteredNotCapable
                || capable == Capability::NotRegistered
                || enforcement == Enforcement::NotEnforced)
        {
            AccountOutcome::Failed
        } else if capable == Capability::Capable
            && enforcement == Enforcement::Enforced
            && enabled == Some(true)
            && !roles.is_empty()
        {
            AccountOutcome::Passed
        } else {
            AccountOutcome::InsufficientEvidence
        };
        if excluded.is_none() {
            capability.total += 1;
            enforced.total += 1;
            capability.satisfied += usize::from(capable == Capability::Capable);
            enforced.satisfied += usize::from(enforcement == Enforcement::Enforced);
            unread |= outcome == AccountOutcome::InsufficientEvidence;
        }
        accounts.push(AccountEvidence {
            object_id: id.clone(),
            display_name: user.as_ref().and_then(|user| user.display_name.clone()),
            user_principal_name: user
                .as_ref()
                .and_then(|user| user.user_principal_name.clone()),
            enabled,
            roles,
            capability: capable,
            registered: details.as_ref().map(|details| details.registered),
            methods: details.map(|details| details.methods).unwrap_or_default(),
            enforcement,
            enforced_by,
            policies,
            outcome,
            excluded,
            account_observed_at: account.map_or(roles_observed_at, |read| read.observed_at),
            roles_observed_at,
            registration_observed_at: registration
                .map_or(roles_observed_at, |read| read.observed_at),
            enforcement_observed_at,
        });
    }
    // Guests, service principals and unselected member accounts are listed, not evaluated.
    let mut others: BTreeMap<String, HolderEvidence> = BTreeMap::new();
    for holding in &holdings {
        if config.accounts.contains(&holding.principal_id) || holding.kind == PrincipalKind::Group {
            continue;
        }
        let guest = snapshot
            .users
            .get(&holding.principal_id)
            .and_then(|read| read.value.as_ref().ok())
            .and_then(Option::as_ref)
            .is_some_and(|user| user.guest);
        let kind = match holding.kind {
            PrincipalKind::ServicePrincipal => HolderKind::ServicePrincipal,
            _ if guest => HolderKind::Guest,
            _ => HolderKind::NotSelected,
        };
        let holder = others
            .entry(holding.principal_id.clone())
            .or_insert_with(|| HolderEvidence {
                object_id: holding.principal_id.clone(),
                display_name: holding.display_name.clone(),
                kind,
                roles: Vec::new(),
            });
        let role = RoleHolding {
            role: role_name(snapshot, &holding.role_id),
            held: holding.held,
        };
        if !holder.roles.contains(&role) {
            holder.roles.push(role);
        }
    }
    let mut coverage = Coverage::complete();
    let refused = |coverage: Coverage, observed: bool, licensed: bool| {
        let coverage = coverage.and(observed, CoverageReason::MissingPermission);
        if licensed {
            coverage.and(observed, CoverageReason::OutOfLicence)
        } else {
            coverage
        }
    };
    let gap = |coverage: Coverage, error: SourceError, licensed: bool| match error {
        SourceError::Refused => refused(coverage, true, licensed),
        error => coverage.and(true, error.reason()),
    };
    for (read, licensed) in [
        (&snapshot.active.value.as_ref().err(), false),
        (&snapshot.eligible.value.as_ref().err(), true),
        (&snapshot.via_groups.value.as_ref().err(), false),
        (&snapshot.roles.value.as_ref().err(), false),
        (&snapshot.policies.value.as_ref().err(), true),
        (&snapshot.security_defaults.value.as_ref().err(), false),
    ] {
        if let Some(error) = read {
            coverage = gap(coverage, **error, licensed);
        }
    }
    for read in snapshot.users.values() {
        if let Err(error) = read.value {
            coverage = gap(coverage, error, false);
        }
    }
    for read in snapshot.registration.values() {
        match read.value {
            Err(error) => coverage = gap(coverage, error, true),
            // The report does not list an account it cannot describe, such as a disabled one.
            Ok(None) => {}
            Ok(Some(_)) => {}
        }
    }
    let failed = accounts
        .iter()
        .any(|account| account.outcome == AccountOutcome::Failed);
    let outcome = if failed {
        Outcome::Failed
    } else if !unread
        && capability.total > 0
        && capability.satisfied == capability.total
        && enforced.satisfied == enforced.total
    {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    };
    let evidence = Evidence {
        capability,
        enforcement: enforced,
        security_defaults: snapshot.security_defaults.value.ok(),
        eligible_assignments: read_state(&snapshot.eligible),
        registration_details: if snapshot
            .registration
            .values()
            .any(|read| read.value == Err(SourceError::Refused))
        {
            ReadState::Refused
        } else if snapshot
            .registration
            .values()
            .any(|read| read.value.is_err())
        {
            ReadState::Unread
        } else {
            ReadState::Read
        },
        conditional_access: read_state(&snapshot.policies),
        accounts,
        other_holders: others.into_values().collect(),
    };
    (evidence, coverage, outcome)
}

fn held_text(held: Held) -> &'static str {
    match held {
        Held::Active => "active",
        Held::Eligible => "eligible through Privileged Identity Management",
        Held::Group => "through a group",
    }
}

fn observation(key: String, label: &str, detail: String, at: DateTime<Utc>) -> Observation {
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at: at,
    }
}

fn refusal(state: ReadState, permission: &str, licence: &str) -> String {
    match state {
        ReadState::Read => "Read".to_owned(),
        ReadState::Refused => format!(
            "Not observed: Microsoft Graph refused it. It needs {permission} and {licence}."
        ),
        ReadState::Unread => "Not observed: Microsoft Graph could not be read in full.".to_owned(),
    }
}

/// The receipt's facts: one observation per fact, each with the time it was read.
fn observations(snapshot: &Snapshot, evidence: &Evidence) -> Vec<Observation> {
    let mut facts = vec![
        observation(
            "eligible-assignments".into(),
            "Eligible assignments",
            refusal(evidence.eligible_assignments, ROLE_ELIGIBILITY, PIM_LICENCE),
            snapshot.eligible.observed_at,
        ),
        observation(
            "registration-details".into(),
            "Registration details",
            refusal(
                evidence.registration_details,
                AUDIT_LOG,
                REGISTRATION_LICENCE,
            ),
            snapshot
                .registration
                .values()
                .map(|read| read.observed_at)
                .max()
                .unwrap_or(snapshot.eligible.observed_at),
        ),
        observation(
            "conditional-access".into(),
            "Conditional Access",
            refusal(
                evidence.conditional_access,
                POLICIES,
                CONDITIONAL_ACCESS_LICENCE,
            ),
            snapshot.policies.observed_at,
        ),
        observation(
            "security-defaults".into(),
            "Security defaults",
            match evidence.security_defaults {
                Some(true) => "On".into(),
                Some(false) => "Off".into(),
                None => format!("Not observed: it needs {POLICIES}."),
            },
            snapshot.security_defaults.observed_at,
        ),
    ];
    for account in &evidence.accounts {
        let id = &account.object_id;
        let roles = account
            .roles
            .iter()
            .map(|role| format!("{} ({})", role.role, held_text(role.held)))
            .collect::<Vec<_>>()
            .join(", ");
        facts.push(observation(
            format!("account:{id}:enabled"),
            "Account enabled",
            match account.enabled {
                Some(true) => "Enabled".into(),
                Some(false) => "Disabled, so it is excluded".into(),
                None => "Not observed".into(),
            },
            account.account_observed_at,
        ));
        facts.push(observation(
            format!("account:{id}:roles"),
            "Directory roles",
            if roles.is_empty() {
                "None observed".into()
            } else {
                roles
            },
            account.roles_observed_at,
        ));
        facts.push(observation(
            format!("account:{id}:registration"),
            "Registration details",
            match account.capability {
                Capability::NotRead => "Not observed".into(),
                capability => format!(
                    "MFA capable: {}; MFA registered: {}; methods: {}",
                    capability == Capability::Capable,
                    account.registered.unwrap_or(false),
                    if account.methods.is_empty() {
                        "none".to_owned()
                    } else {
                        account.methods.join(", ")
                    }
                ),
            },
            account.registration_observed_at,
        ));
        facts.push(observation(
            format!("account:{id}:enforcement"),
            "MFA enforcement",
            match (account.enforcement, account.enforced_by) {
                (Enforcement::Enforced, Some(EnforcementSource::SecurityDefaults)) => {
                    "Enforced by security defaults".into()
                }
                (Enforcement::Enforced, _) => format!(
                    "Enforced by Conditional Access: {}",
                    account.policies.join(", ")
                ),
                (Enforcement::NotEnforced, _) => "Not enforced".into(),
                (Enforcement::NotDetermined, _) if !account.policies.is_empty() => format!(
                    "Not determined: Conditional Access leaves it open: {}",
                    account.policies.join(", ")
                ),
                (Enforcement::NotDetermined, _) => "Not determined".into(),
            },
            account.enforcement_observed_at,
        ));
    }
    for holder in &evidence.other_holders {
        let kind = match holder.kind {
            HolderKind::Guest => "Guest, not evaluated",
            HolderKind::ServicePrincipal => "Service principal, not evaluated",
            HolderKind::NotSelected => "Not selected, not evaluated",
        };
        facts.push(observation(
            format!("holder:{}", holder.object_id),
            kind,
            holder
                .roles
                .iter()
                .map(|role| format!("{} ({})", role.role, held_text(role.held)))
                .collect::<Vec<_>>()
                .join(", "),
            snapshot.active.observed_at,
        ));
    }
    facts
}

/// The run's one check for the tenant, with the evidence it was decided on.
pub fn result(
    snapshot: &Snapshot,
    config: &Config,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, Evidence) {
    let (evidence, coverage, outcome) = evaluate(snapshot, config);
    let collection = Collection {
        rule: RULE,
        target: Target {
            id: config.tenant_id.clone(),
            name: config.tenant_id.clone(),
        },
        run: CollectionRun {
            requested_scope: config.accounts.clone(),
            window_from: None,
            as_of: finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    };
    let description = match outcome {
        Outcome::Passed => "Every selected administrator is MFA capable and MFA is enforced.",
        Outcome::Failed => {
            "A selected administrator is not MFA capable or MFA is not enforced for them."
        }
        _ => "Not every fact the rule needs could be read.",
    };
    let check = CheckResult::new(
        collection,
        outcome,
        observations(snapshot, &evidence),
        description.to_owned(),
    );
    (check, evidence)
}

/// Every permission the rule reads with.
pub fn permissions() -> Vec<&'static str> {
    RULE.permissions.to_vec()
}
