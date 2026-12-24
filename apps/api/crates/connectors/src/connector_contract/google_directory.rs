//! The Google Workspace tests that read the full user list and the enforcement policies:
//! 2-Step Verification enrollment of every active user, the number of super admins, enforcement
//! for every organizational unit and group, and the accounts of the people who left ([`leavers`]).
//! Each is a pure function of one reading, so a stored record carries every input and replays
//! offline to the outcome the run recorded.
//!
//! A record lists the accounts that decide the outcome — every account that fails, every account
//! the operator excluded and every super admin counted — along with per-unit and per-policy
//! observations up to the 64 KiB limit of one exported record, and counts any remaining omitted
//! items. When even the smallest form cannot fit in one export, the result is insufficient
//! evidence that says why. The accounts that pass are counted per organizational unit.

pub mod alert_center;
pub mod essential_eight;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    self as directory, POLICY_SCOPE, READ_SCOPE, Reading, SourceError,
    policy::{self, Enforcement, TargetKind},
    users::{self, Parameters, User},
};

use super::{
    CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider, RuleIdentity,
    Target,
    catalog::{CatalogRule, RuleVersion},
    google::{Failures, reason},
    portable::{self, Judge, Judged},
};
use crate::test_settings::{Fixed, Kind, Parameter, RuleParameters, Settings, Sourced, State};

pub mod leavers;
pub mod system_alerts;

pub use leavers::{
    LEAVER_GRACE_DAYS, LEAVERS_JUDGE, LEAVERS_JUDGE_V1, LEAVERS_PARAMETER_INPUTS,
    LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, LEAVERS_SUSPENDED_CATALOG, LEAVERS_SUSPENDED_V1,
    MAX_ROSTER_AGE_DAYS, leavers_result,
};
pub use system_alerts::{
    APPROVED_RECIPIENTS, REQUIRED_ALERT_RULES, SYSTEM_ALERT_NOTIFICATIONS,
    SYSTEM_ALERT_NOTIFICATIONS_CATALOG, SYSTEM_ALERT_NOTIFICATIONS_JUDGE,
    SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS, system_alert_notifications_result,
};

/// The current version of the enrollment rule: the excluded accounts are a test setting the
/// record carries, an unset list leaves a verdict that depends on it undecided, and the record
/// carries what the rule judged before the excluded accounts are left out.
pub const ALL_USERS_2SV: RuleIdentity = RuleIdentity {
    id: "google-workspace.all-users-2sv",
    version: "google-workspace.all-users-2sv@2",
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-all-users-2sv",
    record_addressed: true,
    title: "Every active user enrolled in 2-Step Verification",
    statement: "Every active Google Workspace user, other than the accounts the operator excluded, must be enrolled in 2-Step Verification. Suspended and archived users are counted separately.",
};

/// The first version of the enrollment rule, whose records carry neither settings nor judged
/// inputs. Its records still replay and export as they were recorded.
pub const ALL_USERS_2SV_V1: RuleIdentity = RuleIdentity {
    version: "google-workspace.all-users-2sv@1",
    ..ALL_USERS_2SV
};

pub const ALL_USERS_2SV_CATALOG: CatalogRule = CatalogRule {
    rule: ALL_USERS_2SV,
    resource_scope: "Every user of the connected Google Workspace tenant, read from the Directory user list, except the accounts the operator excluded.",
    how_to_fix: "Ask each listed user to enroll in 2-Step Verification, and enforce it for every organizational unit in the Google Admin console under Security, Authentication, 2-Step Verification. Exclude only service accounts, by their user ID, under Excluded accounts in this test's Settings section, or confirm that no account is excluded. When evidence is insufficient, reconnect Google Workspace with every requested read-only scope and run the check again.",
    versions: &[
        RuleVersion {
            version: ALL_USERS_2SV.version,
            checks: "Reads every user of the tenant and checks that each active user, one that is neither suspended nor archived, is enrolled in 2-Step Verification. The record shows overall counts, lists organizational units, unenrolled active users and excluded accounts up to the portable export size limit with any remaining items counted, and carries the excluded accounts the run judged with.",
            passes_when: "The user list was read in full, at least one active user was judged, and every active user outside the excluded accounts is enrolled in 2-Step Verification.",
            fails_when: "An active user outside the excluded accounts is not enrolled in 2-Step Verification.",
            insufficient_when: "The user list could not be read in full, for example because the read-only user scope was not granted, Google limited requests or was unavailable, the list is empty, or no active user was left to judge; an active user is not enrolled while the excluded accounts are not set, because that user could be one the operator excludes; or the record cannot fit in one portable export even in its smallest form.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: ALL_USERS_2SV_V1.version,
            checks: "Reads every user of the tenant and checks that each active user, one that is neither suspended nor archived, is enrolled in 2-Step Verification. The record shows how many active users are enrolled in each organizational unit and lists every user that is not enrolled and every excluded account.",
            passes_when: "The user list was read in full, at least one active user was judged, and every active user outside the excluded accounts is enrolled in 2-Step Verification.",
            fails_when: "An active user outside the excluded accounts is not enrolled in 2-Step Verification.",
            insufficient_when: "The user list could not be read in full, for example because the read-only user scope was not granted, Google limited requests or was unavailable, the list is empty, or no active user was left to judge.",
            ..RuleVersion::BASE
        },
    ],
};

/// The current version of the super admin count: the break-glass accounts and the range are
/// test settings the record carries, an unset list leaves a verdict that depends on it
/// undecided, and the record carries every active super admin before the break-glass accounts
/// are left out.
pub const SUPER_ADMIN_COUNT: RuleIdentity = RuleIdentity {
    id: "google-workspace.super-admin-count",
    version: "google-workspace.super-admin-count@2",
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-super-admin-count",
    record_addressed: true,
    title: "Number of super admin accounts within range",
    statement: "The number of active Google Workspace super admin accounts, not counting the break-glass accounts the operator named, must be at least the minimum and at most the maximum the operator set.",
};

/// The first version of the super admin count, whose records carry neither settings nor judged
/// inputs. Its records still replay and export as they were recorded.
pub const SUPER_ADMIN_COUNT_V1: RuleIdentity = RuleIdentity {
    version: "google-workspace.super-admin-count@1",
    ..SUPER_ADMIN_COUNT
};

pub const SUPER_ADMIN_COUNT_CATALOG: CatalogRule = CatalogRule {
    rule: SUPER_ADMIN_COUNT,
    resource_scope: "Every super admin account of the connected Google Workspace tenant, read from the Directory user list, except the break-glass accounts the operator named.",
    how_to_fix: "Keep at least the minimum number of active super admin accounts, so that one lock-out does not cut the tenant off, and remove the super admin role from every account that does not need it, giving it a narrower administrator role. Name the emergency accounts, by user ID, under Break-glass accounts in this test's Settings section, or confirm that there are none. When evidence is insufficient, reconnect Google Workspace with every requested read-only scope and run the check again.",
    versions: &[
        RuleVersion {
            version: SUPER_ADMIN_COUNT.version,
            checks: "Reads every user of the tenant and counts the active super admins: accounts Google reports as super admins that are neither suspended nor archived, without the break-glass accounts. The record lists counted accounts with their last sign-in and break-glass accounts up to the portable export size limit with any remaining accounts counted, and carries the break-glass accounts and the range the run judged with.",
            passes_when: "The user list was read in full and the number of counted super admins is at least the minimum and at most the maximum of the range, which is 2 to 8 by the CISA SCuBA baseline until the operator sets another.",
            fails_when: "The number of counted super admins is below the minimum or above the maximum.",
            insufficient_when: "The user list could not be read in full, for example because the read-only user scope was not granted, Google limited requests or was unavailable, or the list is empty; the break-glass accounts are not set and leaving some of the counted accounts out could change the verdict; or the record cannot fit in one portable export even in its smallest form.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: SUPER_ADMIN_COUNT_V1.version,
            checks: "Reads every user of the tenant and counts the active super admins: accounts Google reports as super admins that are neither suspended nor archived, without the break-glass accounts. The record lists every counted account with its last sign-in and every break-glass account.",
            passes_when: "The user list was read in full and the number of counted super admins is at least the minimum and at most the maximum the operator set, which are 2 and 8 until the operator changes them.",
            fails_when: "The number of counted super admins is below the minimum or above the maximum.",
            insufficient_when: "The user list could not be read in full, for example because the read-only user scope was not granted, Google limited requests or was unavailable, or the list is empty.",
            ..RuleVersion::BASE
        },
    ],
};

/// The current version of the enforcement rule: the excluded accounts are a test setting the
/// record carries, an unset list leaves a verdict that depends on it undecided, and the record
/// carries what the rule judged before the excluded accounts are left out.
pub const ENFORCEMENT_POLICY: RuleIdentity = RuleIdentity {
    id: "google-workspace.2sv-enforced-policy",
    version: "google-workspace.2sv-enforced-policy@2",
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE, POLICY_SCOPE],
    check_prefix: "google-2sv-policy",
    record_addressed: true,
    title: "2-Step Verification enforced for every unit and group",
    statement: "2-Step Verification enforcement must be in force for every organizational unit and group that has an enforcement policy of its own, and for every active account outside the excluded accounts.",
};

/// The first version of the enforcement rule, whose records carry neither settings nor judged
/// inputs. Its records still replay and export as they were recorded.
pub const ENFORCEMENT_POLICY_V1: RuleIdentity = RuleIdentity {
    version: "google-workspace.2sv-enforced-policy@1",
    ..ENFORCEMENT_POLICY
};

pub const ENFORCEMENT_POLICY_CATALOG: CatalogRule = CatalogRule {
    rule: ENFORCEMENT_POLICY,
    resource_scope: "The 2-Step Verification enforcement policies of every organizational unit and group of the connected Google Workspace tenant, and the accounts under them.",
    how_to_fix: "Turn on enforcement under Security, Authentication, 2-Step Verification in the Google Admin console for every organizational unit and group, with a start time that has passed. Name the accounts this test does not judge, such as service accounts, by user ID under Excluded accounts in this test's Settings section, or confirm that no account is excluded. When evidence is insufficient, reconnect Google Workspace as a super administrator, approve every requested read-only scope including the policy scope, and run the check again.",
    versions: &[
        RuleVersion {
            version: ENFORCEMENT_POLICY.version,
            checks: "Reads every 2-Step Verification enforcement policy of the tenant through the Cloud Identity Policy API and the full user list. Checks that each organizational unit, and each group within its unit, with a policy of its own has enforcement in force now, and that every active user's own setting reports enforcement, which also covers a unit that takes its policy from the unit above and a unit with no policy at all. The record shows overall counts, lists policies, organizational units without enforcement and exported judged accounts up to the portable export size limit with any remaining items counted, and carries the excluded accounts the run judged with.",
            passes_when: "The policy list and the user list were read in full, an organizational unit has an enforcement policy of its own, every organizational unit and group with a policy of its own has an enforcement start time in the past, and every active user outside the excluded accounts reports enforcement on.",
            fails_when: "A unit or group has an enforcement start time in the future, none, or one at the start of 1970, which means enforcement is off; only groups have an enforcement policy and no organizational unit does; an active user outside the excluded accounts reports enforcement off; or no enforcement policy exists and the user list was not read. A failure found while the other list could not be read is still a failure.",
            insufficient_when: "The policy list or the user list could not be read in full, a scope was not granted, the consenting account is not a super administrator, the policies of one unit disagree or a start time cannot be read, or the lists contradict each other; the excluded accounts are not set and leaving out the active users without enforcement could change the verdict; or the record cannot fit in one portable export even in its smallest form.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: ENFORCEMENT_POLICY_V1.version,
            checks: "Reads every 2-Step Verification enforcement policy of the tenant through the Cloud Identity Policy API and the full user list. Checks that each organizational unit, and each group within its unit, with a policy of its own has enforcement in force now, and that every active user's own setting reports enforcement, which also covers a unit that takes its policy from the unit above and a unit with no policy at all.",
            passes_when: "The policy list and the user list were read in full, an organizational unit has an enforcement policy of its own, every organizational unit and group with a policy of its own has an enforcement start time in the past, and every active user outside the excluded accounts reports enforcement on.",
            fails_when: "A unit or group has an enforcement start time in the future, none, or one at the start of 1970, which means enforcement is off; only groups have an enforcement policy and no organizational unit does; an active user outside the excluded accounts reports enforcement off; or no enforcement policy exists and the user list was not read. A failure found while the other list could not be read is still a failure.",
            insufficient_when: "The policy list or the user list could not be read in full, a scope was not granted, the consenting account is not a super administrator, the policies of one unit disagree or a start time cannot be read, or the lists contradict each other.",
            ..RuleVersion::BASE
        },
    ],
};

/// Whether `id` can be a Google Directory user ID: the Google Workspace crate's ID check, which
/// admits letters, digits, `-` and `_` up to its `MAX_ID_LENGTH` of 128 bytes.
fn directory_user_id(id: &str) -> bool {
    Parameters::new(vec![id.to_owned()]).is_ok()
}

/// The accounts the enrollment and enforcement tests do not judge. Specific to the organisation,
/// so it has no default.
pub const EXCLUDED_ACCOUNTS: Parameter = Parameter {
    key: "excluded_accounts",
    label: "Excluded accounts",
    description: "Google Directory user IDs this test does not judge, such as service accounts. The record carries them in its settings.",
    kind: Kind::Names,
    default: None,
    valid_name: directory_user_id,
    name_hint: "Google Directory user ID",
    ignore_case: false,
};

/// The emergency super admin accounts the super admin count leaves out. Specific to the
/// organisation, so it has no default.
pub const BREAK_GLASS_ACCOUNTS: Parameter = Parameter {
    key: "break_glass_accounts",
    label: "Break-glass accounts",
    description: "Google Directory user IDs of the emergency super admin accounts the count leaves out.",
    kind: Kind::Names,
    default: None,
    valid_name: directory_user_id,
    name_hint: "Google Directory user ID",
    ignore_case: false,
};

/// The number of active super admins that passes. CISA's SCuBA Google Workspace baseline states
/// this exact parameter: "Keep 2 to 8 super admin accounts".
pub const SUPER_ADMIN_RANGE: Parameter = Parameter {
    key: "super_admin_range",
    label: "Super admins allowed",
    description: "The fewest and the most active super admins that pass, break-glass accounts not counted.",
    kind: Kind::Range,
    default: Some(Sourced {
        value: Fixed::Range(
            Parameters::DEFAULT_MIN_SUPER_ADMINS as u16,
            Parameters::DEFAULT_MAX_SUPER_ADMINS as u16,
        ),
        source: "CISA SCuBA Google Workspace baseline",
        version: "GWS.COMMONCONTROLS.6.2v1",
    }),
    valid_name: crate::test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// The settings of the tests over the full user list.
pub const PARAMETERS: [RuleParameters; 3] = [
    RuleParameters {
        rule_id: ALL_USERS_2SV.id,
        parameters: &[EXCLUDED_ACCOUNTS],
    },
    RuleParameters {
        rule_id: SUPER_ADMIN_COUNT.id,
        parameters: &[BREAK_GLASS_ACCOUNTS, SUPER_ADMIN_RANGE],
    },
    RuleParameters {
        rule_id: ENFORCEMENT_POLICY.id,
        parameters: &[EXCLUDED_ACCOUNTS],
    },
];

/// The rule versions whose records replay judges again with their recorded settings. The first
/// versions have no judge: their records carry no settings and no judged inputs.
pub const JUDGES: [Judge; 3] = [
    Judge {
        rule_id: ALL_USERS_2SV.id,
        rule_version: ALL_USERS_2SV.version,
        judge: judge_enrollment,
    },
    Judge {
        rule_id: SUPER_ADMIN_COUNT.id,
        rule_version: SUPER_ADMIN_COUNT.version,
        judge: judge_super_admins,
    },
    Judge {
        rule_id: ENFORCEMENT_POLICY.id,
        rule_version: ENFORCEMENT_POLICY.version,
        judge: judge_enforcement,
    },
];

/// The values each rule of one reading is judged with.
pub struct UserTestSettings {
    pub enrollment: Settings,
    pub super_admins: Settings,
    pub enforcement: Settings,
}

impl UserTestSettings {
    /// Every parameter at its default or unset, as in a workspace that set nothing.
    pub fn defaults() -> Self {
        Self {
            enrollment: Settings::defaults(PARAMETERS[0].parameters),
            super_admins: Settings::defaults(PARAMETERS[1].parameters),
            enforcement: Settings::defaults(PARAMETERS[2].parameters),
        }
    }
}

/// The parameters the user list rules read, from one rule's settings. A list that is unset is
/// judged as empty here; the caller decides whether the verdict depends on it.
fn parameters(settings: &Settings) -> Parameters {
    let mut parameters = Parameters::new(settings.names(EXCLUDED_ACCOUNTS.key).unwrap_or_default())
        .unwrap_or_default();
    if let Ok(with) = parameters
        .clone()
        .with_break_glass_accounts(settings.names(BREAK_GLASS_ACCOUNTS.key).unwrap_or_default())
    {
        parameters = with;
    }
    let (min, max) = settings.range(SUPER_ADMIN_RANGE.key).unwrap_or((
        Parameters::DEFAULT_MIN_SUPER_ADMINS as u16,
        Parameters::DEFAULT_MAX_SUPER_ADMINS as u16,
    ));
    parameters
        .clone()
        .with_super_admin_limits(usize::from(min), usize::from(max))
        .unwrap_or(parameters)
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// What the enrollment rule judged, before the excluded accounts are left out, so replay leaves
/// out the recorded ones. When the record would pass one export's size limit, excess non-excluded
/// accounts are left out of `not_enrolled` and counted in `not_enrolled_omitted`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrollmentInputs {
    listed: usize,
    /// Active users enrolled in 2-Step Verification outside the excluded accounts.
    enrolled: usize,
    /// Active users not enrolled, by user ID: every excluded account and as many non-excluded
    /// accounts as fit in one export.
    not_enrolled: Vec<String>,
    /// Active users not enrolled outside the excluded accounts that are not named in
    /// `not_enrolled` so that the record fits in one export.
    #[serde(default, skip_serializing_if = "is_zero")]
    not_enrolled_omitted: usize,
}

/// What the super admin count judged: every active super admin, break-glass accounts included,
/// so replay leaves out the recorded break-glass accounts.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SuperAdminInputs {
    listed: usize,
    super_admins: Vec<String>,
}

/// What the enforcement rule judged, as of the run's finish: the policies when their list was
/// read, and the accounts when theirs was, before the excluded accounts are left out.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnforcementInputs {
    policies: Option<PolicyInputs>,
    accounts: Option<AccountInputs>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyInputs {
    /// Organizational units and groups with a policy of their own.
    targets: usize,
    /// Whether an organizational unit has a policy of its own.
    unit_policy: bool,
    /// Targets whose enforcement is off or not in force yet.
    not_in_force: usize,
    /// Targets whose start time cannot be read or whose policies disagree.
    unreadable: usize,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountInputs {
    /// Active accounts with enforcement on outside the excluded accounts.
    enforced: usize,
    /// Active accounts without enforcement, by user ID: every excluded account and as many
    /// non-excluded accounts as fit in one export.
    not_enforced: Vec<String>,
    /// Active accounts without enforcement outside the excluded accounts that are not named in
    /// `not_enforced` so that the record fits in one export.
    #[serde(default, skip_serializing_if = "is_zero")]
    not_enforced_omitted: usize,
}

/// Whether `ids` name accounts as a complete user list does: each a Directory user ID, and each
/// once.
fn each_once(ids: &[String]) -> bool {
    ids.iter().all(|id| directory_user_id(id))
        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}

impl EnrollmentInputs {
    /// Whether one complete user list could give these inputs: the enrolled and the accounts
    /// not enrolled, named or omitted, are different listed users.
    fn consistent(&self) -> bool {
        each_once(&self.not_enrolled)
            && self
                .not_enrolled
                .len()
                .checked_add(self.not_enrolled_omitted)
                .and_then(|not_enrolled| self.enrolled.checked_add(not_enrolled))
                .is_some_and(|judged| judged <= self.listed)
    }
}

impl SuperAdminInputs {
    /// Whether one complete user list could give these inputs: each super admin a listed user.
    fn consistent(&self) -> bool {
        each_once(&self.super_admins) && self.super_admins.len() <= self.listed
    }
}

impl EnforcementInputs {
    /// Whether one policy list and one user list could give these inputs: a unit's policy is a
    /// target, a target is either off, unreadable or neither, each named account without
    /// enforcement is a different user, and the accounts with and without enforcement (named or
    /// omitted) can be counted together.
    fn consistent(&self) -> bool {
        self.policies.as_ref().is_none_or(|policies| {
            (policies.targets > 0 || !policies.unit_policy)
                && policies
                    .not_in_force
                    .checked_add(policies.unreadable)
                    .is_some_and(|counted| counted <= policies.targets)
        }) && self.accounts.as_ref().is_none_or(|accounts| {
            each_once(&accounts.not_enforced)
                && accounts
                    .not_enforced
                    .len()
                    .checked_add(accounts.not_enforced_omitted)
                    .and_then(|not_enforced| accounts.enforced.checked_add(not_enforced))
                    .is_some()
        })
    }
}

/// The names of a recorded list setting: `None` while it is unset.
fn listed(settings: &Settings, key: &str) -> Option<Vec<String>> {
    match settings.get(key).map(|setting| &setting.state) {
        Some(State::Unset) | None => None,
        Some(_) => settings.names(key),
    }
}

/// The accounts of `ids` that `excluded` does not name.
fn outside<'a>(ids: &'a [String], excluded: &[String]) -> impl Iterator<Item = &'a String> {
    ids.iter().filter(move |id| !excluded.contains(id))
}

/// The enrollment verdict over its inputs and settings. With the excluded accounts unset, an
/// account that is not enrolled could be one the operator means to exclude, so the verdict waits
/// for the setting.
fn enrollment_outcome(inputs: &EnrollmentInputs, settings: &Settings) -> Option<Outcome> {
    let excluded = listed(settings, EXCLUDED_ACCOUNTS.key);
    let failing = outside(
        &inputs.not_enrolled,
        excluded.as_deref().unwrap_or_default(),
    )
    .count()
    .checked_add(inputs.not_enrolled_omitted)?;
    Some(
        if inputs.listed == 0 || (failing > 0 && excluded.is_none()) {
            Outcome::InsufficientEvidence
        } else if failing > 0 {
            Outcome::Failed
        } else if inputs.enrolled == 0 {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        },
    )
}

/// The super admin verdict over its inputs and settings. With the break-glass accounts unset,
/// any of the counted accounts could be one, so the verdict waits for the setting whenever
/// leaving some of them out could change it.
fn super_admin_outcome(inputs: &SuperAdminInputs, settings: &Settings) -> Option<Outcome> {
    let (min, max) = settings.range(SUPER_ADMIN_RANGE.key)?;
    let break_glass = listed(settings, BREAK_GLASS_ACCOUNTS.key);
    let counted = outside(
        &inputs.super_admins,
        break_glass.as_deref().unwrap_or_default(),
    )
    .count();
    let judge = |count: usize| {
        if count < usize::from(min) || count > usize::from(max) {
            Outcome::Failed
        } else {
            Outcome::Passed
        }
    };
    let outcome = judge(counted);
    let waits = break_glass.is_none() && (0..counted).any(|count| judge(count) != outcome);
    Some(if inputs.listed == 0 || waits {
        Outcome::InsufficientEvidence
    } else {
        outcome
    })
}

/// The enforcement verdict over its inputs with `failing` active accounts without enforcement
/// outside the excluded accounts, as `policy::evaluate_enforcement` gives it.
fn enforcement_judged_with_failing(inputs: &EnforcementInputs, failing: usize) -> Option<Outcome> {
    // Whether any account was judged, `None` while the user list was not read.
    let any_judged = match &inputs.accounts {
        Some(accounts) => Some(accounts.enforced.checked_add(failing)? > 0),
        None => None,
    };
    let Some(policies) = &inputs.policies else {
        return Some(if failing > 0 {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        });
    };
    Some(if policies.not_in_force > 0 || failing > 0 {
        Outcome::Failed
    } else if policies.targets == 0 {
        if any_judged.is_none() {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        }
    } else if !policies.unit_policy {
        Outcome::Failed
    } else if any_judged != Some(true) || policies.unreadable > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    })
}

/// The enforcement verdict over its inputs with `excluded` left out, as
/// `policy::evaluate_enforcement` gives it.
fn enforcement_judged(inputs: &EnforcementInputs, excluded: &[String]) -> Option<Outcome> {
    let failing = match &inputs.accounts {
        Some(accounts) => outside(&accounts.not_enforced, excluded)
            .count()
            .checked_add(accounts.not_enforced_omitted)?,
        None => 0,
    };
    enforcement_judged_with_failing(inputs, failing)
}

/// The enforcement verdict over its inputs and settings. With the excluded accounts unset, the
/// most they could leave out is every active account without enforcement; a verdict that changes
/// then waits for the setting.
fn enforcement_outcome(inputs: &EnforcementInputs, settings: &Settings) -> Option<Outcome> {
    match listed(settings, EXCLUDED_ACCOUNTS.key) {
        Some(excluded) => enforcement_judged(inputs, &excluded),
        None => {
            let none = enforcement_judged(inputs, &[])?;
            let widest = match &inputs.accounts {
                Some(_) => Some(enforcement_judged_with_failing(inputs, 0)?),
                None => None,
            };
            Some(if widest.is_some_and(|widest| widest != none) {
                Outcome::InsufficientEvidence
            } else {
                none
            })
        }
    }
}

fn judge_enrollment(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<EnrollmentInputs>(judged.judged.clone())
        .ok()
        .filter(EnrollmentInputs::consistent)?;
    enrollment_outcome(&inputs, &judged.settings)
}

fn judge_super_admins(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[1].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<SuperAdminInputs>(judged.judged.clone())
        .ok()
        .filter(SuperAdminInputs::consistent)?;
    super_admin_outcome(&inputs, &judged.settings)
}

fn judge_enforcement(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[2].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<EnforcementInputs>(judged.judged.clone())
        .ok()
        .filter(EnforcementInputs::consistent)?;
    enforcement_outcome(&inputs, &judged.settings)
}

/// The observation that names an unset setting the verdict waits for, and what it would decide.
fn waiting_for(run: &Run<'_>, label: &str, items: String) -> Observation {
    run.observation(
        "setting-missing".to_owned(),
        "Setting not set",
        format!("{label} is not set, and the verdict depends on it: {items} Set it on this test's page, or confirm none."),
        "Open Compliance test settings".to_owned(),
    )
}

/// The kinds of growable entries a record leaves out from the last when it would not fit in one
/// export, in the order kept. Excluded and break-glass accounts go first, then failing accounts
/// and counted super admins, and organizational unit and enforcement policy observations only when
/// account trimming alone is not enough or there are no trimmable accounts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OmittedKind {
    Policy,
    Unit,
    NotEnrolled,
    NotEnforced,
    SuperAdmin,
    Excluded,
    BreakGlass,
}

impl OmittedKind {
    /// Account-level omission kinds reported in `accounts-not-listed`, in the order kept.
    const ACCOUNTS: [Self; 5] = [
        Self::NotEnrolled,
        Self::NotEnforced,
        Self::SuperAdmin,
        Self::Excluded,
        Self::BreakGlass,
    ];

    fn account_prefix(self) -> Option<&'static str> {
        match self {
            Self::Policy | Self::Unit | Self::NotEnforced => None,
            Self::NotEnrolled => Some("user-"),
            Self::SuperAdmin => Some("super-admin-"),
            Self::Excluded => Some("excluded-"),
            Self::BreakGlass => Some("break-glass-"),
        }
    }

    fn account_nouns(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Policy | Self::Unit => None,
            Self::NotEnrolled => Some(("active user not enrolled", "active users not enrolled")),
            Self::NotEnforced => Some((
                "active account without enforcement",
                "active accounts without enforcement",
            )),
            Self::SuperAdmin => Some(("counted super admin", "counted super admins")),
            Self::Excluded => Some(("excluded account", "excluded accounts")),
            Self::BreakGlass => Some(("break-glass account", "break-glass accounts")),
        }
    }
}

#[derive(Clone, Copy)]
enum Trimmable {
    /// An observation index in `result.observations`. When the kind is
    /// [`OmittedKind::NotEnrolled`], the same user ID is also left out of `judged.notEnrolled` and
    /// counted in `judged.notEnrolledOmitted`.
    Observation(usize),
    /// An index in `EnforcementInputs.accounts.not_enforced` (outside `excluded_accounts`), left
    /// out and counted in `judged.accounts.notEnforcedOmitted`.
    NotEnforced(usize),
}

/// Whether a `policy-*` observation reports a policy that is not in force or unreadable.
fn is_failing_policy(fact: &Observation) -> bool {
    !fact
        .detail
        .contains(": enforcement has been in force since ")
}

/// Whether a `unit-*` observation reports at least one user failing the check.
fn is_failing_unit(fact: &Observation) -> bool {
    if fact.label == "Organizational unit without enforcement" {
        return true;
    }
    !fact
        .detail
        .split_once(" of ")
        .and_then(|(enrolled, rest)| rest.split_once(' ').map(|(active, _)| enrolled == active))
        .unwrap_or(false)
}

fn rule_parameters(rule_id: &str) -> &'static [Parameter] {
    PARAMETERS
        .iter()
        .find(|rule| rule.rule_id == rule_id)
        .map_or(&[], |rule| rule.parameters)
}

/// Empty judged inputs of `rule_id`, which every rule's offline judge evaluates as
/// [`Outcome::InsufficientEvidence`].
fn empty_judged(rule_id: &str) -> Option<serde_json::Value> {
    if rule_id == ALL_USERS_2SV.id {
        serde_json::to_value(EnrollmentInputs {
            listed: 0,
            enrolled: 0,
            not_enrolled: Vec::new(),
            not_enrolled_omitted: 0,
        })
        .ok()
    } else if rule_id == SUPER_ADMIN_COUNT.id {
        serde_json::to_value(SuperAdminInputs {
            listed: 0,
            super_admins: Vec::new(),
        })
        .ok()
    } else if rule_id == ENFORCEMENT_POLICY.id {
        serde_json::to_value(EnforcementInputs {
            policies: None,
            accounts: None,
        })
        .ok()
    } else {
        None
    }
}

/// Insufficient-evidence fallback when even the smallest trimmed form of `result` cannot fit in
/// one portable export.
fn export_too_large(run: &Run<'_>, result: &CheckResult) -> CheckResult {
    let mut base = CheckResult::new(
        result.collection.clone(),
        Outcome::InsufficientEvidence,
        vec![run.observation(
            "evidence-gap-export-size".to_owned(),
            "Evidence gap",
            "The check record could not fit in one portable export even after omitting every optional list, so the check could not be judged for offline replay.".to_owned(),
            "Open Compliance Google Workspace connection".to_owned(),
        )],
        format!(
            "{} in Google Workspace {} could not fit in one portable export.",
            result.collection.rule.title, run.customer
        ),
    )
    .with_blocking_settings(result.blocking_settings().iter().map(String::as_str));
    if result.judged.is_some()
        && let Some(judged) = empty_judged(result.collection.rule.id)
    {
        base = base.with_judged(judged);
    }
    let params = rule_parameters(result.collection.rule.id);
    if !params.is_empty() && (!result.settings.is_empty() || result.judged.is_some()) {
        let recorded = Settings::new(result.settings.clone());
        if recorded.conforms(params) {
            let with_recorded = base.clone().with_settings(recorded);
            if portable::fits(run.workspace, &with_recorded) {
                return with_recorded;
            }
        }
        return base.with_settings(Settings::defaults(params));
    }
    base
}

/// `result` within the size one export of it holds. Growable entries are left out from the last in
/// keep-first order: account entries (`accounts-not-listed`, with non-excluded failing 2SV
/// accounts also left out of judged inputs and counted there so offline replay judges the same
/// outcome), and organizational unit (`units-not-listed`) or enforcement policy
/// (`policies-not-listed`) observations when account trimming alone is not enough or there are no
/// trimmable accounts. Every excluded account in the judged inputs, the settings and the summary
/// stay; if even the smallest form cannot fit in one export, the result is insufficient evidence
/// explaining why.
fn within_export(run: &Run<'_>, result: CheckResult) -> CheckResult {
    if portable::fits(run.workspace, &result) {
        return result;
    }
    let enrollment_inputs = result
        .judged
        .as_ref()
        .filter(|_| result.collection.rule.id == ALL_USERS_2SV.id)
        .and_then(|value| serde_json::from_value::<EnrollmentInputs>(value.clone()).ok());
    let enforcement_inputs = result
        .judged
        .as_ref()
        .filter(|_| result.collection.rule.id == ENFORCEMENT_POLICY.id)
        .and_then(|value| serde_json::from_value::<EnforcementInputs>(value.clone()).ok());
    let excluded: BTreeSet<String> = Settings::new(result.settings.clone())
        .names(EXCLUDED_ACCOUNTS.key)
        .unwrap_or_default()
        .into_iter()
        .collect();

    // Every growable item in keep-first order: failing policies and failing units first, then
    // passing policies and passing units, then failing accounts and counted super admins, and
    // excluded or break-glass accounts last so they drop first.
    let mut trimmable: Vec<(OmittedKind, Trimmable)> = Vec::new();
    for (index, fact) in result.observations.iter().enumerate() {
        if fact.key.starts_with("policy-") && is_failing_policy(fact) {
            trimmable.push((OmittedKind::Policy, Trimmable::Observation(index)));
        }
    }
    for (index, fact) in result.observations.iter().enumerate() {
        if fact.key.starts_with("unit-") && is_failing_unit(fact) {
            trimmable.push((OmittedKind::Unit, Trimmable::Observation(index)));
        }
    }
    for (index, fact) in result.observations.iter().enumerate() {
        if fact.key.starts_with("policy-") && !is_failing_policy(fact) {
            trimmable.push((OmittedKind::Policy, Trimmable::Observation(index)));
        }
    }
    for (index, fact) in result.observations.iter().enumerate() {
        if fact.key.starts_with("unit-") && !is_failing_unit(fact) {
            trimmable.push((OmittedKind::Unit, Trimmable::Observation(index)));
        }
    }
    for kind in OmittedKind::ACCOUNTS {
        match kind.account_prefix() {
            Some(prefix) => {
                for (index, fact) in result.observations.iter().enumerate() {
                    if fact.key.starts_with(prefix) {
                        trimmable.push((kind, Trimmable::Observation(index)));
                    }
                }
            }
            None if kind == OmittedKind::NotEnforced => {
                if let Some(accounts) = enforcement_inputs
                    .as_ref()
                    .and_then(|inputs| inputs.accounts.as_ref())
                {
                    for (index, id) in accounts.not_enforced.iter().enumerate() {
                        if !excluded.contains(id) {
                            trimmable.push((kind, Trimmable::NotEnforced(index)));
                        }
                    }
                }
            }
            None => {}
        }
    }

    let mut base = result.clone();
    base.observations.clear();
    base.judged = None;

    let keeping = |kept: usize| {
        let mut left_out_obs: BTreeSet<usize> = BTreeSet::new();
        let mut dropped_not_enrolled: BTreeSet<&str> = BTreeSet::new();
        let mut left_out_not_enforced: BTreeSet<usize> = BTreeSet::new();
        let dropped = &trimmable[kept..];
        for &(kind, item) in dropped {
            match item {
                Trimmable::Observation(index) => {
                    left_out_obs.insert(index);
                    if kind == OmittedKind::NotEnrolled
                        && let Some(id) = result.observations[index].key.strip_prefix("user-")
                    {
                        dropped_not_enrolled.insert(id);
                    }
                }
                Trimmable::NotEnforced(index) => {
                    left_out_not_enforced.insert(index);
                }
            }
        }
        let mut trimmed = base.clone();
        trimmed.observations = result
            .observations
            .iter()
            .enumerate()
            .filter(|(index, _)| !left_out_obs.contains(index))
            .map(|(_, fact)| fact.clone())
            .collect();
        if !dropped_not_enrolled.is_empty()
            && let Some(inputs) = &enrollment_inputs
        {
            let kept_ids: Vec<String> = inputs
                .not_enrolled
                .iter()
                .filter(|id| !dropped_not_enrolled.contains(id.as_str()))
                .cloned()
                .collect();
            let removed = inputs.not_enrolled.len() - kept_ids.len();
            let trimmed_inputs = EnrollmentInputs {
                listed: inputs.listed,
                enrolled: inputs.enrolled,
                not_enrolled: kept_ids,
                not_enrolled_omitted: inputs.not_enrolled_omitted.saturating_add(removed),
            };
            trimmed.judged = Some(serde_json::to_value(trimmed_inputs).unwrap_or_default());
        } else if !left_out_not_enforced.is_empty()
            && let Some(inputs) = &enforcement_inputs
        {
            let trimmed_inputs = EnforcementInputs {
                policies: inputs.policies.clone(),
                accounts: inputs.accounts.as_ref().map(|accounts| {
                    let kept_ids: Vec<String> = accounts
                        .not_enforced
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| !left_out_not_enforced.contains(index))
                        .map(|(_, id)| id.clone())
                        .collect();
                    let removed = accounts.not_enforced.len() - kept_ids.len();
                    let not_enforced_omitted =
                        accounts.not_enforced_omitted.saturating_add(removed);
                    AccountInputs {
                        enforced: accounts.enforced,
                        not_enforced: kept_ids,
                        not_enforced_omitted,
                    }
                }),
            };
            trimmed.judged = Some(serde_json::to_value(trimmed_inputs).unwrap_or_default());
        } else {
            trimmed.judged = result.judged.clone();
        }
        if !dropped.is_empty() {
            let mut omitted_accounts = 0;
            let mut account_counts: Vec<String> = Vec::new();
            for kind in OmittedKind::ACCOUNTS {
                let count = dropped.iter().filter(|&&(of, _)| of == kind).count();
                if count > 0
                    && let Some((one, many)) = kind.account_nouns()
                {
                    omitted_accounts += count;
                    account_counts.push(if count == 1 {
                        format!("1 {one}")
                    } else {
                        format!("{count} {many}")
                    });
                }
            }
            if omitted_accounts > 0 {
                let verb = if omitted_accounts == 1 { "is" } else { "are" };
                let detail = if result.collection.rule.id == ENFORCEMENT_POLICY.id {
                    format!(
                        "{} {verb} omitted from the exported record's judged account list, so that the record fits in one export.",
                        account_counts.join(" and ")
                    )
                } else {
                    format!(
                        "{} {verb} not listed here, so that the record fits in one export.",
                        account_counts.join(" and ")
                    )
                };
                trimmed.observations.push(run.observation(
                    "accounts-not-listed".to_owned(),
                    "Not listed",
                    detail,
                    "Open Compliance Google Workspace connection".to_owned(),
                ));
            }
            let omitted_units = dropped
                .iter()
                .filter(|&&(of, _)| of == OmittedKind::Unit)
                .count();
            if omitted_units > 0 {
                let (noun, verb, possessive) = if omitted_units == 1 {
                    ("unit", "is", "its")
                } else {
                    ("units", "are", "their")
                };
                let detail = if result.collection.rule.id == ENFORCEMENT_POLICY.id {
                    format!(
                        "{omitted_units} organizational {noun} without enforcement {verb} not listed here, so that the record fits in one export; {possessive} active accounts remain in the summary counts."
                    )
                } else {
                    format!(
                        "{omitted_units} organizational {noun} {verb} not listed here, so that the record fits in one export; {possessive} active users remain in the summary counts."
                    )
                };
                trimmed.observations.push(run.observation(
                    "units-not-listed".to_owned(),
                    "Not listed",
                    detail,
                    "Open Compliance Google Workspace connection".to_owned(),
                ));
            }
            let omitted_policies = dropped
                .iter()
                .filter(|&&(of, _)| of == OmittedKind::Policy)
                .count();
            if omitted_policies > 0 {
                let (noun, verb) = if omitted_policies == 1 {
                    ("policy", "is")
                } else {
                    ("policies", "are")
                };
                trimmed.observations.push(run.observation(
                    "policies-not-listed".to_owned(),
                    "Not listed",
                    format!(
                        "{omitted_policies} enforcement {noun} {verb} counted in the summary and not listed here, so that the record fits in one export."
                    ),
                    "Open Compliance Google Workspace connection".to_owned(),
                ));
            }
            trimmed
                .observations
                .sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        }
        trimmed
    };
    let smallest = keeping(0);
    if !portable::fits(run.workspace, &smallest) {
        return export_too_large(run, &result);
    }
    // The most growable items whose result still fits.
    let (mut fitting, mut over) = (0, trimmable.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(run.workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    if fitting == 0 {
        smallest
    } else {
        keeping(fitting)
    }
}

fn enforcement_resources(
    reading: &Reading,
    evaluation: &policy::EnforcementEvaluation,
    settings: &Settings,
) -> Failures {
    // Without a unit policy the tenant-wide default is itself a failure.
    let mut failures = Failures::new(
        reading.policies.is_ok()
            && reading.users.is_ok()
            && evaluation.users_evaluated > 0
            && evaluation
                .targets
                .iter()
                .any(|t| t.kind == TargetKind::OrgUnit)
            && (evaluation.users_not_enforced.is_empty()
                || listed(settings, EXCLUDED_ACCOUNTS.key).is_some()),
    );
    for user in &evaluation.users_not_enforced {
        failures.add("google-user", &user.user_id, user.primary_email.as_deref());
    }
    for target in &evaluation.targets {
        match target.enforcement {
            Enforcement::InForce(_) => continue,
            Enforcement::Unreadable => return Failures::new(false),
            Enforcement::Scheduled(_) | Enforcement::Unset => {}
        }
        let unit = target.id.strip_prefix("orgUnits/").unwrap_or_default();
        let group = target.id.strip_prefix("groups/").unwrap_or_default();
        match (target.kind, &target.org_unit) {
            (TargetKind::OrgUnit, _) => failures.add("orgUnits", unit, None),
            (TargetKind::Group, None) => failures.add("groups", group, None),
            (TargetKind::Group, Some(scope)) => {
                let id = scope.strip_prefix("orgUnits/").unwrap_or_default();
                if !directory_user_id(id) {
                    return Failures::new(false);
                }
                failures.add(&format!("{scope}/groups"), group, None);
            }
            (TargetKind::Query, _) => return Failures::new(false),
        }
    }
    failures
}

/// The three results of one reading, each judged with its own settings, which it records with
/// what it judged.
pub fn user_list_results(
    run: &Run<'_>,
    reading: &Reading,
    settings: &UserTestSettings,
) -> [CheckResult; 3] {
    let mut enrollment_failures = Failures::new(true);
    let enrollment = {
        let parameters = parameters(&settings.enrollment);
        let mut result = all_users_result(run, reading, &parameters);
        // An unread list records no account, so replay judges it as insufficient again.
        let mut inputs = EnrollmentInputs {
            listed: 0,
            enrolled: 0,
            not_enrolled: Vec::new(),
            not_enrolled_omitted: 0,
        };
        if let Ok(users) = &reading.users {
            let evaluation = users::evaluate_enrollment(users, &parameters);
            for user in &evaluation.not_enrolled {
                enrollment_failures.add(
                    "google-user",
                    &user.user_id,
                    user.primary_email.as_deref(),
                );
            }
            inputs = EnrollmentInputs {
                listed: users.len(),
                enrolled: evaluation.enrolled,
                not_enrolled: users
                    .iter()
                    .filter(|user| user.active() && !user.enrolled)
                    .map(|user| user.user_id.clone())
                    .collect(),
                not_enrolled_omitted: 0,
            };
            if enrollment_outcome(&inputs, &settings.enrollment)
                != Some(evaluated(evaluation.outcome))
            {
                result = result.undecided_for(
                    [EXCLUDED_ACCOUNTS.key],
                    vec![waiting_for(
                        run,
                        EXCLUDED_ACCOUNTS.label,
                        format!(
                            "{} active users are not enrolled, and any of them could be an account the operator excludes.",
                            evaluation.not_enrolled.len()
                        ),
                    )],
                );
            }
        }
        result
            .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
            .with_settings(settings.enrollment.clone())
    };
    let super_admins = {
        let parameters = parameters(&settings.super_admins);
        let mut result = super_admin_count_result(run, reading, &parameters);
        let mut inputs = SuperAdminInputs {
            listed: 0,
            super_admins: Vec::new(),
        };
        if let Ok(users) = &reading.users {
            let evaluation = users::evaluate_super_admins(users, &parameters);
            inputs = SuperAdminInputs {
                listed: users.len(),
                super_admins: users
                    .iter()
                    .filter(|user| user.super_admin && user.active())
                    .map(|user| user.user_id.clone())
                    .collect(),
            };
            if super_admin_outcome(&inputs, &settings.super_admins)
                != Some(evaluated(evaluation.outcome))
            {
                result = result.undecided_for(
                    [BREAK_GLASS_ACCOUNTS.key],
                    vec![waiting_for(
                        run,
                        BREAK_GLASS_ACCOUNTS.label,
                        format!(
                            "{} active super admins are counted, and leaving out break-glass accounts among them could change the verdict.",
                            evaluation.counted.len()
                        ),
                    )],
                );
            }
        }
        result
            .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
            .with_settings(settings.super_admins.clone())
    };
    let enforcement_failures;
    let enforcement = {
        let parameters = parameters(&settings.enforcement);
        let mut result = enforcement_result(run, reading, &parameters);
        let evaluation = policy::evaluate_enforcement(
            reading.policies.as_deref().ok(),
            reading.users.as_deref().ok(),
            &parameters,
            run.finished_at,
        );
        enforcement_failures = enforcement_resources(reading, &evaluation, &settings.enforcement);
        let targets = |enforcement: fn(&Enforcement) -> bool| {
            evaluation
                .targets
                .iter()
                .filter(|target| enforcement(&target.enforcement))
                .count()
        };
        let inputs = EnforcementInputs {
            policies: reading.policies.is_ok().then(|| PolicyInputs {
                targets: evaluation.targets.len(),
                unit_policy: evaluation
                    .targets
                    .iter()
                    .any(|target| target.kind == TargetKind::OrgUnit),
                not_in_force: targets(|enforcement| {
                    matches!(enforcement, Enforcement::Scheduled(_) | Enforcement::Unset)
                }),
                unreadable: targets(|enforcement| *enforcement == Enforcement::Unreadable),
            }),
            accounts: reading.users.as_ref().ok().map(|users| AccountInputs {
                enforced: evaluation.users_evaluated - evaluation.users_not_enforced.len(),
                not_enforced: users
                    .iter()
                    .filter(|user| user.active() && !user.enforced)
                    .map(|user| user.user_id.clone())
                    .collect(),
                not_enforced_omitted: 0,
            }),
        };
        if enforcement_outcome(&inputs, &settings.enforcement)
            != Some(evaluated(evaluation.outcome))
        {
            result = result.undecided_for(
                [EXCLUDED_ACCOUNTS.key],
                vec![waiting_for(
                    run,
                    EXCLUDED_ACCOUNTS.label,
                    format!(
                        "{} active users do not have enforcement on, and any of them could be an account the operator excludes.",
                        inputs
                            .accounts
                            .as_ref()
                            .map_or(0, |accounts| accounts.not_enforced.len())
                    ),
                )],
            );
        }
        result
            .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
            .with_settings(settings.enforcement.clone())
    };
    // A range violation belongs to the count, not to any one administrator.
    [
        enrollment_failures.attach(run.workspace, within_export(run, enrollment)),
        within_export(run, super_admins),
        enforcement_failures.attach(run.workspace, within_export(run, enforcement)),
    ]
}

const COLLECTOR_VERSION: &str = "google-directory-users-collector@1";
const POLICY_COLLECTOR_VERSION: &str = "google-policy-collector@1";
const POLICY_SOURCE: &str = "Google Cloud Identity Policy API policies.list";
const SOURCE: &str = "Google Admin SDK Directory API users.list";

fn evaluated(outcome: directory::Outcome) -> Outcome {
    match outcome {
        directory::Outcome::Passed => Outcome::Passed,
        directory::Outcome::Failed => Outcome::Failed,
        directory::Outcome::InsufficientEvidence => Outcome::InsufficientEvidence,
    }
}

/// The run behind every result of one reading.
pub struct Run<'a> {
    /// The workspace the results are recorded in, whose export each must fit.
    pub workspace: &'a str,
    pub customer: &'a str,
    /// The scopes Google granted this connection.
    pub granted: &'a [String],
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

impl Run<'_> {
    fn collection(&self, rule: RuleIdentity, coverage: Coverage) -> Collection {
        Collection {
            rule,
            target: Target {
                id: self.customer.to_owned(),
                name: format!("Google Workspace {}", self.customer),
            },
            run: CollectionRun {
                requested_scope: vec![self.customer.to_owned()],
                window_from: None,
                as_of: self.finished_at,
                collector_version: if rule.id == ENFORCEMENT_POLICY.id {
                    POLICY_COLLECTOR_VERSION
                } else {
                    COLLECTOR_VERSION
                },
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    fn observation(&self, key: String, label: &str, detail: String, source: String) -> Observation {
        Observation {
            key,
            label: label.to_owned(),
            detail,
            source,
            observed_at: self.finished_at,
        }
    }

    /// The result of a rule whose list could not be read: insufficient evidence, never a pass.
    fn unread(&self, rule: RuleIdentity, error: SourceError, description: String) -> CheckResult {
        CheckResult::new(
            self.collection(rule, Coverage::interrupted(false, reason(error))),
            Outcome::InsufficientEvidence,
            vec![self.gap("evidence-gap", rule.permissions, error)],
            description,
        )
    }

    /// Why a list is missing: a scope Google was not granted, a refusal although it was, or what
    /// else went wrong reading it.
    fn gap(&self, key: &str, scopes: &[&str], error: SourceError) -> Observation {
        let missing: Vec<&str> = scopes
            .iter()
            .copied()
            .filter(|scope| !self.granted.iter().any(|granted| granted == scope))
            .collect();
        let detail = match error {
            SourceError::ScopeDenied if !missing.is_empty() => format!(
                "This connection was not granted {}. Reconnect Google Workspace, approve every requested read-only scope and run the check again.",
                missing.join(" and ")
            ),
            SourceError::ScopeDenied if scopes.contains(&POLICY_SCOPE) => format!(
                "Google refused to list the policies although {POLICY_SCOPE} was granted. Only a super administrator can read policies, and the Cloud Identity API must be enabled in the Google Cloud project of the OAuth client: enable it, reconnect Google Workspace as a super administrator and run the check again."
            ),
            SourceError::ScopeDenied => format!(
                "Google refused to list the users although {} was granted. The consenting account must be allowed to read every user: reconnect Google Workspace as a super administrator and run the check again.",
                scopes.join(" and ")
            ),
            _ => format!("Google could not be read in full: {error}."),
        };
        self.observation(
            key.to_owned(),
            "Evidence gap",
            detail,
            "Open Compliance Google Workspace connection".to_owned(),
        )
    }
}

/// How one account is named for a reader: its full name and email, or whichever Google gave.
fn who(user: &User) -> String {
    let name = user
        .name
        .as_ref()
        .and_then(|name| name.full_name.as_deref())
        .filter(|name| !name.is_empty());
    match (name, user.primary_email.as_deref()) {
        (Some(name), Some(email)) => format!("{name} ({email})"),
        (Some(value), None) | (None, Some(value)) => value.to_owned(),
        (None, None) => format!("User {}", user.user_id),
    }
}

fn unit(user: &User) -> &str {
    user.org_unit_path.as_deref().unwrap_or("no unit reported")
}

fn enrolled_text(user: &User) -> &'static str {
    if user.enrolled {
        "enrolled"
    } else {
        "not enrolled"
    }
}

fn enforced_text(user: &User) -> &'static str {
    if user.enforced {
        "enforced"
    } else {
        "not enforced"
    }
}

/// The enrollment rule over one reading.
pub fn all_users_result(run: &Run<'_>, reading: &Reading, parameters: &Parameters) -> CheckResult {
    let customer = run.customer;
    let users = match &reading.users {
        Ok(users) => users,
        Err(error) => {
            return run.unread(
                ALL_USERS_2SV,
                *error,
                format!(
                    "2-Step Verification enrollment of the users of Google Workspace {customer} could not be judged."
                ),
            );
        }
    };
    let enrollment = users::evaluate_enrollment(users, parameters);
    let mut facts = vec![run.observation(
        "summary".to_owned(),
        "Active users enrolled in 2-Step Verification",
        format!(
            "{} of {} active users are enrolled. Not judged: {} suspended, {} archived and {} excluded accounts.",
            enrollment.enrolled,
            enrollment.evaluated,
            enrollment.suspended,
            enrollment.archived,
            enrollment.excluded.len(),
        ),
        SOURCE.to_owned(),
    )];
    // Active users per unit: how many, how many enrolled, how many with enforcement on.
    let mut units: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    for user in users {
        let excluded = parameters.excluded_accounts().contains(&user.user_id);
        if user.active() && !excluded {
            let counts = units.entry(unit(user)).or_default();
            counts[0] += 1;
            counts[1] += usize::from(user.enrolled);
            counts[2] += usize::from(user.enforced);
        }
    }
    facts.extend(units.into_iter().map(|(path, [active, enrolled, enforced])| {
        run.observation(
            format!("unit-{path}"),
            "Organizational unit",
            format!(
                "{enrolled} of {active} active users in {path} are enrolled; {enforced} have enforcement on."
            ),
            format!("{SOURCE}, organizational unit {path}"),
        )
    }));
    facts.extend(enrollment.not_enrolled.iter().map(|user| {
        run.observation(
            format!("user-{}", user.user_id),
            "Active user not enrolled",
            format!(
                "{} in {} is not enrolled in 2-Step Verification; enforcement is {}.",
                who(user),
                unit(user),
                if user.enforced { "on" } else { "off" },
            ),
            format!("{SOURCE}, user {}", user.user_id),
        )
    }));
    facts.extend(enrollment.excluded.iter().map(|user| {
        run.observation(
            format!("excluded-{}", user.user_id),
            "Excluded account",
            format!(
                "{} is excluded by the operator and not judged. It is {} and {}.",
                who(user),
                enrolled_text(user),
                enforced_text(user),
            ),
            format!("{SOURCE}, user {}", user.user_id),
        )
    }));
    facts.extend(enrollment.excluded_unlisted.iter().map(|id| {
        run.observation(
            format!("excluded-{id}"),
            "Excluded account not found",
            format!("The operator excluded user ID {id}, which the user list does not contain."),
            "Open Compliance Google Workspace connection".to_owned(),
        )
    }));
    CheckResult::new(
        run.collection(ALL_USERS_2SV, Coverage::complete()),
        evaluated(enrollment.outcome),
        facts,
        format!(
            "2-Step Verification enrollment of {} active users in Google Workspace {customer}.",
            enrollment.evaluated
        ),
    )
}

/// When an account last signed in, as Google reports it.
fn last_sign_in(user: &User) -> String {
    match user.last_login_time {
        None => "no sign-in time reported".to_owned(),
        // Google reports the first moment of 1970 for an account that never signed in.
        Some(time) if time.timestamp() <= 0 => "never signed in".to_owned(),
        Some(time) => format!("last signed in {}", time.format("%-d %b %Y")),
    }
}

/// The super admin count rule over one reading.
pub fn super_admin_count_result(
    run: &Run<'_>,
    reading: &Reading,
    parameters: &Parameters,
) -> CheckResult {
    let customer = run.customer;
    let users = match &reading.users {
        Ok(users) => users,
        Err(error) => {
            return run.unread(
                SUPER_ADMIN_COUNT,
                *error,
                format!(
                    "The number of super admins of Google Workspace {customer} could not be judged."
                ),
            );
        }
    };
    let admins = users::evaluate_super_admins(users, parameters);
    let count = admins.counted.len();
    let mut facts = vec![run.observation(
        "summary".to_owned(),
        "Active super admins",
        format!(
            "{count} active super admin accounts are counted; the allowed range is {} to {}. {} break-glass accounts are not counted.",
            admins.min,
            admins.max,
            admins.break_glass.len(),
        ),
        SOURCE.to_owned(),
    )];
    facts.extend(admins.counted.iter().map(|user| {
        run.observation(
            format!("super-admin-{}", user.user_id),
            "Super admin",
            format!("{} in {}, {}.", who(user), unit(user), last_sign_in(user)),
            format!("{SOURCE}, user {}", user.user_id),
        )
    }));
    facts.extend(admins.break_glass.iter().map(|user| {
        let role = if user.super_admin {
            "a super admin"
        } else {
            "not a super admin"
        };
        run.observation(
            format!("break-glass-{}", user.user_id),
            "Break-glass account",
            format!(
                "{} is a break-glass account, {role}, and is not counted; {}.",
                who(user),
                last_sign_in(user),
            ),
            format!("{SOURCE}, user {}", user.user_id),
        )
    }));
    facts.extend(admins.break_glass_unlisted.iter().map(|id| {
        run.observation(
            format!("break-glass-{id}"),
            "Break-glass account not found",
            format!("The operator named user ID {id} as a break-glass account, which the user list does not contain."),
            "Open Compliance Google Workspace connection".to_owned(),
        )
    }));
    CheckResult::new(
        run.collection(SUPER_ADMIN_COUNT, Coverage::complete()),
        evaluated(admins.outcome),
        facts,
        format!(
            "{count} active super admins in Google Workspace {customer} (allowed {} to {}).",
            admins.min, admins.max
        ),
    )
}

fn enforcement_text(enforcement: Enforcement) -> String {
    match enforcement {
        Enforcement::InForce(from) => format!(
            "enforcement has been in force since {}",
            from.format("%-d %b %Y")
        ),
        Enforcement::Scheduled(from) => format!(
            "enforcement is scheduled to start on {}, so it is not in force yet",
            from.format("%-d %b %Y")
        ),
        Enforcement::Unset => {
            "enforcement is off: the setting has no start time, or its start time is the start of 1970".to_owned()
        }
        Enforcement::Unreadable => {
            "the enforcement start time cannot be read, or the policies of this target disagree"
                .to_owned()
        }
    }
}

/// The enforcement rule over one reading, judged at the run's finish.
pub fn enforcement_result(
    run: &Run<'_>,
    reading: &Reading,
    parameters: &Parameters,
) -> CheckResult {
    let customer = run.customer;
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    for (key, scope, error, observed) in [
        (
            "evidence-gap-policies",
            POLICY_SCOPE,
            reading.policies.as_ref().err().copied(),
            reading.users.is_ok(),
        ),
        (
            "evidence-gap-users",
            READ_SCOPE,
            reading.users.as_ref().err().copied(),
            reading.policies.is_ok(),
        ),
    ] {
        if let Some(error) = error {
            coverage = coverage.and(observed, reason(error));
            facts.push(run.gap(key, &[scope], error));
        }
    }
    let evaluation = policy::evaluate_enforcement(
        reading.policies.as_deref().ok(),
        reading.users.as_deref().ok(),
        parameters,
        run.finished_at,
    );
    let in_force = evaluation
        .targets
        .iter()
        .filter(|target| matches!(target.enforcement, Enforcement::InForce(_)))
        .count();
    let enforced_accounts = evaluation
        .users_evaluated
        .saturating_sub(evaluation.users_not_enforced.len());
    let (summary, summary_source) = match (reading.policies.is_ok(), reading.users.is_ok()) {
        (true, true) => (
            format!(
                "{in_force} of {} organizational units and groups with a policy of their own have enforcement in force; {enforced_accounts} of {} active accounts report enforcement on. {} Google default policies were not counted.",
                evaluation.targets.len(),
                evaluation.users_evaluated,
                evaluation.defaults,
            ),
            POLICY_SOURCE.to_owned(),
        ),
        (true, false) => (
            format!(
                "{in_force} of {} organizational units and groups with a policy of their own have enforcement in force; the accounts could not be read. {} Google default policies were not counted.",
                evaluation.targets.len(),
                evaluation.defaults,
            ),
            POLICY_SOURCE.to_owned(),
        ),
        (false, true) => (
            format!(
                "The policies could not be read; {enforced_accounts} of {} active accounts report enforcement on.",
                evaluation.users_evaluated,
            ),
            SOURCE.to_owned(),
        ),
        (false, false) => (
            "Enforcement could not be judged: neither the policies nor the accounts could be read."
                .to_owned(),
            "Open Compliance Google Workspace connection".to_owned(),
        ),
    };
    facts.push(run.observation(
        "summary".to_owned(),
        "2-Step Verification enforcement",
        summary,
        summary_source,
    ));
    let unit_policy = evaluation
        .targets
        .iter()
        .any(|target| target.kind == TargetKind::OrgUnit);
    if reading.policies.is_ok() && !unit_policy {
        facts.push(run.observation(
            "no-unit-policy".to_owned(),
            "No organizational unit enforcement policy",
            "No organizational unit has a 2-Step Verification enforcement policy of its own, so every unit keeps Google's default, which is not enforced.".to_owned(),
            POLICY_SOURCE.to_owned(),
        ));
    }
    facts.extend(evaluation.targets.iter().map(|target| {
        let (key, name) = match (target.kind, &target.org_unit) {
            (TargetKind::OrgUnit, _) => (
                format!("policy-unit-{}", target.id),
                format!("Organizational unit {}", target.id),
            ),
            (TargetKind::Group, Some(unit)) => (
                format!("policy-group-{unit}/{}", target.id),
                format!("Group {} in {unit}", target.id),
            ),
            (TargetKind::Group, None) => (
                format!("policy-group-{}", target.id),
                format!("Group {}", target.id),
            ),
            (TargetKind::Query, _) => (
                format!("policy-query-{}", target.id),
                format!("Policy query {}", target.id),
            ),
        };
        run.observation(
            key,
            "Enforcement policy",
            format!("{name}: {}.", enforcement_text(target.enforcement)),
            format!("{POLICY_SOURCE}, {}", target.policy),
        )
    }));
    let mut units: BTreeMap<&str, [usize; 2]> = BTreeMap::new();
    for user in &evaluation.users_not_enforced {
        units.entry(unit(user)).or_default()[0] += 1;
    }
    if let Ok(users) = &reading.users {
        for user in users
            .iter()
            .filter(|user| user.active() && !parameters.excluded_accounts().contains(&user.user_id))
        {
            if let Some(counts) = units.get_mut(unit(user)) {
                counts[1] += 1;
            }
        }
    }
    facts.extend(units.into_iter().map(|(path, [without, active])| {
        run.observation(
            format!("unit-{path}"),
            "Organizational unit without enforcement",
            format!(
                "{without} of {active} active users in {path} do not have 2-Step Verification enforced."
            ),
            format!("{SOURCE}, organizational unit {path}"),
        )
    }));
    CheckResult::new(
        run.collection(ENFORCEMENT_POLICY, coverage),
        evaluated(evaluation.outcome),
        facts,
        match (reading.policies.is_ok(), reading.users.is_ok()) {
            (true, _) => format!(
                "2-Step Verification enforcement across {} organizational units and groups of Google Workspace {customer}.",
                evaluation.targets.len()
            ),
            (false, true) => format!(
                "2-Step Verification enforcement of the accounts of Google Workspace {customer}; its policies could not be read."
            ),
            (false, false) => format!(
                "2-Step Verification enforcement of Google Workspace {customer} could not be judged."
            ),
        },
    )
}

#[cfg(test)]
mod tests;
