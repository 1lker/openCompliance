//! Accounts nobody has signed in with, and the number of super administrators.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    super::{
        client::{AccessToken, Okta, array},
        collect::checked,
        rules::{
            Administrator, GROUPS_SCOPE, Inputs, ROLES_SCOPE, RoleGrant, SourceError, USERS_SCOPE,
        },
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

pub const INACTIVE: RuleIdentity = RuleIdentity {
    id: "okta.inactive-accounts",
    version: "okta.inactive-accounts@1",
    provider: PROVIDER,
    permissions: &[USERS_SCOPE],
    check_prefix: "okta-inactive-accounts",
    record_addressed: true,
    title: "No unused Okta accounts",
    statement: "Every Okta account that can sign in must have signed in to Okta within the set number of days.",
};

pub const INACTIVE_CATALOG: CatalogRule = CatalogRule {
    rule: INACTIVE,
    resource_scope: "Every Okta account that can sign in: active, locked out, in password recovery or with an expired password. Suspended and deactivated accounts, and accounts never activated, cannot sign in and are not judged.",
    how_to_fix: "In the Okta Admin Console open Directory > People, find each account named here and deactivate it, or suspend it while you ask its owner. For an account that must stay without signing in, such as an emergency account, record an exception with a reason and an end date. When evidence is insufficient, grant the service app okta.users.read and run the check again.",
    versions: &[RuleVersion {
        version: INACTIVE.version,
        why_it_matters: Some(
            "Nobody notices when an unused account is taken over, and it often belongs to someone who has left.",
        ),
        checks: "Lists every account of the org and compares its last sign-in to Okta with this test's setting. An account that never signed in, or was activated again after its last sign-in, is counted from the day it was activated, or created when Okta gives no activation date.",
        passes_when: "Every account that can sign in did so within the set number of days, or was activated within them.",
        fails_when: "At least one account that can sign in has not done so for longer than the set number of days. The record names each one.",
        insufficient_when: "The account listing could not be read in full, the okta.users.read scope was not granted, no account can sign in, or an account has a status or dates this check cannot read.",
    }],
};

pub const SUPER_ADMINS: RuleIdentity = RuleIdentity {
    id: "okta.super-admin-count",
    version: "okta.super-admin-count@1",
    provider: PROVIDER,
    permissions: &[USERS_SCOPE, ROLES_SCOPE, GROUPS_SCOPE],
    check_prefix: "okta-super-admin-count",
    record_addressed: true,
    title: "Number of Okta super administrators",
    statement: "The number of people who hold the Okta super administrator role, directly or through a group, must stay within the range set for this test, and enough of them must be able to sign in.",
};

pub const SUPER_ADMINS_CATALOG: CatalogRule = CatalogRule {
    rule: SUPER_ADMINS,
    resource_scope: "Okta accounts that hold the super administrator role directly or through a group. Suspended and deactivated accounts, and role assignments that are not active, are not counted. Service apps that hold the role are not covered.",
    how_to_fix: "Set the fewest and the most super administrators you allow in this test's Settings; Okta publishes no number, so there is no default. Then open Security > Administrators in the Okta Admin Console and give people who do not need full control a narrower role. When evidence is insufficient, grant the service app okta.users.read, okta.roles.read and okta.groups.read and run the check again.",
    versions: &[RuleVersion {
        version: SUPER_ADMINS.version,
        why_it_matters: Some(
            "A super administrator can change every sign-in rule. Too many raise the risk, and only one can lock you out.",
        ),
        checks: "Reads who holds the super administrator role, directly or through a group, and the status of each account, and compares the count with the range set for this test. An account that cannot sign in now, such as a locked one, counts towards the most allowed, not towards the fewest.",
        passes_when: "The roles and accounts were read in full and the number of super administrators is within the range.",
        fails_when: "More super administrators than allowed were found, or everything was read and fewer of them can sign in now than the range asks for.",
        insufficient_when: "No range is set, the role assignments could not be read in full, a scope was not granted, or no super administrator was found, or the account of a super administrator could not be read or has a status this check does not know.",
    }],
};

/// CIS Controls v8 Safeguard 5.3: disable dormant accounts after 45 days of inactivity.
const DEFAULT_IDLE_DAYS: u16 = 45;

pub const MAX_INACTIVE_DAYS: Parameter = Parameter {
    key: "max_inactive_days",
    label: "Longest time without a sign-in",
    description: "The most days an account may go without signing in to Okta.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_IDLE_DAYS),
        source: "CIS Critical Security Controls",
        version: "v8 Safeguard 5.3",
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const SUPER_ADMIN_RANGE: Parameter = Parameter {
    key: "super_admin_range",
    label: "Super administrators allowed",
    description: "The fewest and the most Okta super administrators allowed, both ends included.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const INACTIVE_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: INACTIVE.id,
    parameters: &[MAX_INACTIVE_DAYS],
};

pub const SUPER_ADMINS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SUPER_ADMINS.id,
    parameters: &[SUPER_ADMIN_RANGE],
};

pub const INACTIVE_INPUT: RuleParameterInput = RuleParameterInput {
    rule_id: INACTIVE.id,
    key: MAX_INACTIVE_DAYS.key,
    input: ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds { min: 1, max: None }),
        options: &[],
    },
};

/// An org always keeps at least one super administrator.
pub const SUPER_ADMINS_INPUT: RuleParameterInput = RuleParameterInput {
    rule_id: SUPER_ADMINS.id,
    key: SUPER_ADMIN_RANGE.key,
    input: ParameterInput {
        control: Control::Range,
        bounds: Some(Bounds { min: 1, max: None }),
        options: &[],
    },
};

/// The most characters of a login a record shows.
const MAX_LOGIN_CHARS: usize = 256;

/// One account as Okta's user listing gives it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub(super) id: String,
    pub(super) status: String,
    #[serde(default)]
    created: Option<DateTime<Utc>>,
    #[serde(default)]
    activated: Option<DateTime<Utc>>,
    #[serde(default)]
    last_login: Option<DateTime<Utc>>,
    #[serde(default)]
    profile: Option<Profile>,
}

#[derive(Deserialize)]
struct Profile {
    #[serde(default)]
    login: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

impl User {
    pub(super) fn login(&self) -> Option<&str> {
        self.profile.as_ref()?.login.as_deref()
    }

    pub(super) fn email(&self) -> Option<&str> {
        self.profile.as_ref()?.email.as_deref()
    }
}

/// Whether an account of one status can sign in; `None` for a status this release does not know.
pub(super) fn can_sign_in(status: &str) -> Option<bool> {
    match status {
        "ACTIVE" | "LOCKED_OUT" | "PASSWORD_EXPIRED" | "RECOVERY" => Some(true),
        "STAGED" | "PROVISIONED" | "ACTIVATING" | "SUSPENDED" | "DEPROVISIONED" => Some(false),
        _ => None,
    }
}

/// Whether someone can sign in with an account of one status now, without waiting for a reset or
/// for another administrator; `None` for a status this release does not know.
fn can_sign_in_now(status: &str) -> Option<bool> {
    can_sign_in(status).map(|_| matches!(status, "ACTIVE" | "PASSWORD_EXPIRED"))
}

impl Okta {
    /// Every account of the org. Okta leaves deactivated accounts out of this listing.
    pub(super) async fn sign_in_users(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<User>, SourceError> {
        let users: Vec<User> = self
            .list("/api/v1/users", &[], array, token, deadline)
            .await?;
        for user in &users {
            checked(&user.id)?;
        }
        Ok(users)
    }
}

pub(super) fn shown_login(login: Option<&str>, id: &str) -> String {
    login
        .map(str::trim)
        .filter(|login| !login.is_empty())
        .unwrap_or(id)
        .chars()
        .take(MAX_LOGIN_CHARS)
        .collect()
}

fn days_text(days: i64) -> String {
    format!("{days} {}", if days == 1 { "day" } else { "days" })
}

// ---- Unused accounts

/// What the unused-account check judges. Counts and the two dates that decide it, so that an org
/// of any size fits in one record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Activity {
    as_of: DateTime<Utc>,
    /// Accounts that can sign in and whose dates could be read.
    judged: usize,
    /// Accounts whose status or dates could not be read.
    undecided: usize,
    /// The longest any judged account has gone unused: since its last sign-in, or activation.
    unused_since: Option<DateTime<Utc>>,
}

impl Activity {
    fn evaluate(&self, settings: &Settings) -> Outcome {
        let Some(limit) = self.limit(settings) else {
            return Outcome::InsufficientEvidence;
        };
        match self.unused_since {
            Some(since) if since < limit => Outcome::Failed,
            Some(_) if self.judged > 0 && self.undecided == 0 => Outcome::Passed,
            _ => Outcome::InsufficientEvidence,
        }
    }

    /// The earliest last sign-in that is still within the setting.
    fn limit(&self, settings: &Settings) -> Option<DateTime<Utc>> {
        let days = settings.days(MAX_INACTIVE_DAYS.key)?;
        self.as_of.checked_sub_signed(Duration::days(days.into()))
    }
}

pub(super) fn judge_inactive(judged: &Judged<'_>) -> Option<Outcome> {
    let activity: Option<Activity> = recorded(judged, INACTIVE_PARAMETERS.parameters)?;
    Some(activity.map_or(Outcome::InsufficientEvidence, |activity| {
        activity.evaluate(&judged.settings)
    }))
}

pub(super) fn inactive_result(
    run: &Run<'_>,
    readings: &Readings,
    settings: &Settings,
) -> CheckResult {
    let users = match &readings.users {
        Ok(users) => users,
        Err(error) => {
            return run.unread(INACTIVE, settings, *error, "Okta accounts");
        }
    };
    let mut dated: Vec<(DateTime<Utc>, &User)> = Vec::new();
    let (mut undecided, mut cannot_sign_in) = (Vec::new(), 0_usize);
    for user in users {
        let since = user.last_login.max(user.activated).or(user.created);
        match (can_sign_in(&user.status), since) {
            (Some(false), _) => cannot_sign_in += 1,
            (Some(true), Some(since)) => dated.push((since, user)),
            _ => undecided.push(user),
        }
    }
    dated.sort_by(|(one, a), (other, b)| (one, &a.id).cmp(&(other, &b.id)));
    let activity = Activity {
        as_of: run.finished_at,
        judged: dated.len(),
        undecided: undecided.len(),
        unused_since: dated.first().map(|(since, _)| *since),
    };
    let outcome = activity.evaluate(settings);
    let limit = activity.limit(settings);
    let unused: Vec<_> = dated
        .iter()
        .take_while(|(since, _)| limit.is_some_and(|limit| *since < limit))
        .collect();
    let days = settings.days(MAX_INACTIVE_DAYS.key).unwrap_or_default();
    let summary = format!(
        "{} of {} accounts that can sign in have not signed in for more than {}. {cannot_sign_in} suspended or not activated accounts were not judged.",
        unused.len(),
        dated.len(),
        days_text(days.into()),
    );
    let judged = json(&activity);
    let coverage = if undecided.is_empty() && !dated.is_empty() {
        Coverage::complete()
    } else {
        Coverage::interrupted(!dated.is_empty(), CoverageReason::NotStated)
    };
    let build = |kept: usize| {
        let mut facts = vec![run.fact("summary", "Unused accounts", summary.clone())];
        if !undecided.is_empty() {
            facts.push(run.fact(
                "undecided",
                "Not decided",
                format!(
                    "{} accounts have a status or dates this check cannot read.",
                    undecided.len()
                ),
            ));
        }
        facts.extend(unused.iter().take(kept).map(|(since, user)| {
            let idle = days_text((run.finished_at - *since).num_days());
            let date: NaiveDate = since.date_naive();
            run.fact(
                format!("account-{}", user.id),
                shown_login(user.login(), &user.id),
                match user.last_login {
                    Some(last) if last < *since => format!(
                        "Last signed in on {}. Activated again on {date}, {idle} ago.",
                        last.date_naive()
                    ),
                    Some(_) => format!("Last signed in on {date}, {idle} ago."),
                    None => {
                        format!("Never signed in. The account dates from {date}, {idle} ago.")
                    }
                },
            )
        }));
        if kept < unused.len() {
            facts.push(run.fact(
                "not-listed",
                "Not listed",
                format!(
                    "{} more unused accounts are left out so the record fits in one export.",
                    unused.len() - kept
                ),
            ));
        }
        // An exception may only cover a list that is whole.
        let failing = (kept == unused.len() && undecided.is_empty()).then(|| {
            unused
                .iter()
                .map(|(_, user)| {
                    FailingResource::new(
                        format!("okta-user/{}", user.id),
                        shown_login(user.login(), &user.id),
                    )
                })
                .collect()
        });
        run.record(
            INACTIVE,
            settings,
            Verdict {
                coverage: coverage.clone(),
                outcome,
                facts,
                description: format!("Okta {}: {summary}", run.org),
                judged: judged.clone(),
                failing,
                blocking: Vec::new(),
                entered: Vec::new(),
            },
        )
    };
    portable::fit_check(run.workspace, unused.len(), build)
}

// ---- Super administrators

/// The Okta role type of a super administrator.
const SUPER_ADMIN: &str = "SUPER_ADMIN";

/// What the super administrator check judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Holders {
    /// Super administrators whose account is not suspended or deactivated.
    counted: usize,
    /// Those of them whose account can sign in now.
    able: usize,
    /// Those of them whose account has a status this release does not know.
    undecided: usize,
    /// Super administrators whose account could not be read.
    unread: usize,
}

impl Holders {
    fn evaluate(self, settings: &Settings) -> Outcome {
        match settings.range(SUPER_ADMIN_RANGE.key) {
            Some((_, max)) if self.counted > max.into() => Outcome::Failed,
            Some((min, _)) if self.unread == 0 => {
                if self.able >= min.into() {
                    Outcome::Passed
                } else if self.able + self.undecided >= min.into() {
                    Outcome::InsufficientEvidence
                } else {
                    Outcome::Failed
                }
            }
            _ => Outcome::InsufficientEvidence,
        }
    }
}

pub(super) fn judge_super_admins(judged: &Judged<'_>) -> Option<Outcome> {
    let holders: Option<Holders> = recorded(judged, SUPER_ADMINS_PARAMETERS.parameters)?;
    Some(holders.map_or(Outcome::InsufficientEvidence, |holders| {
        holders.evaluate(&judged.settings)
    }))
}

fn is_super_admin(grant: &RoleGrant) -> bool {
    grant.role_type == SUPER_ADMIN && !grant.inactive
}

/// How an administrator came to hold the role.
fn held_through(administrator: &Administrator) -> &'static str {
    let direct = administrator
        .roles
        .iter()
        .any(|grant| is_super_admin(grant) && grant.group_id.is_none());
    if direct {
        "Holds the role directly."
    } else {
        "Holds the role through a group."
    }
}

pub(super) fn super_admins_result(
    run: &Run<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    let administrators = match (&inputs.administrators, inputs.discovery_error) {
        (Some(found), None) => found,
        (_, error) => {
            return run.unread(
                SUPER_ADMINS,
                settings,
                error.unwrap_or(SourceError::Unavailable),
                "Okta administrator roles",
            );
        }
    };
    let holding: Vec<_> = administrators
        .iter()
        .filter(|administrator| administrator.roles.iter().any(is_super_admin))
        .collect();
    if holding.is_empty() {
        let summary = "No super administrator was found. Someone always holds this role in an Okta org, so the answer may be incomplete, or only service apps hold it.";
        return run.record(
            SUPER_ADMINS,
            settings,
            Verdict {
                coverage: Coverage::interrupted(true, CoverageReason::NotStated),
                outcome: Outcome::InsufficientEvidence,
                facts: vec![run.fact("summary", "Super administrators", summary)],
                description: format!("Okta {}: {summary}", run.org),
                judged: json(&None::<Holders>),
                failing: None,
                blocking: Vec::new(),
                entered: Vec::new(),
            },
        );
    }
    let (mut counted, mut unread) = (Vec::new(), Vec::new());
    for administrator in holding {
        match inputs
            .accounts
            .iter()
            .find(|account| account.user_id == administrator.user_id)
        {
            Some(account) if matches!(account.status.as_str(), "SUSPENDED" | "DEPROVISIONED") => {}
            Some(account) => counted.push((administrator, account)),
            None => unread.push(administrator),
        }
    }
    let with = |able: Option<bool>| {
        counted
            .iter()
            .filter(|(_, account)| can_sign_in_now(&account.status) == able)
            .count()
    };
    let mut holders = Holders {
        counted: counted.len(),
        able: with(Some(true)),
        undecided: with(None),
        unread: unread.len(),
    };
    let range = settings.range(SUPER_ADMIN_RANGE.key);
    // Too many only if an account of unknown status can be used: that is not known.
    let known = holders.counted - holders.undecided;
    if range.is_some_and(|(_, max)| holders.counted > max.into() && known <= max.into()) {
        holders.unread += holders.undecided;
        holders.counted = known;
        holders.undecided = 0;
    }
    let outcome = holders.evaluate(settings);
    let mut summary = match range {
        Some((min, max)) => format!(
            "{} super administrators found; {min} to {max} are allowed.",
            holders.counted
        ),
        None => format!("{} super administrators found.", holders.counted),
    };
    if holders.able < holders.counted {
        summary.push_str(&format!(" {} of them can sign in now.", holders.able));
    }
    let mut coverage = Coverage::complete();
    if holders.undecided > 0 && outcome != Outcome::Passed {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    if holders.unread > 0 {
        summary.push_str(&format!(
            " The accounts of {} more could not be read or have a status this check does not know.",
            holders.unread
        ));
        coverage = coverage.and(
            true,
            inputs
                .accounts_error
                .map_or(CoverageReason::NotStated, super::coverage_reason),
        );
    }
    let mut blocking = Vec::new();
    if range.is_none() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        blocking.push(SUPER_ADMIN_RANGE.key);
    }
    portable::fit_check(run.workspace, counted.len(), |kept| {
        let mut facts = vec![run.fact("summary", "Super administrators", summary.clone())];
        if range.is_none() {
            facts.push(run.fact(
                "setting",
                "Setting needed",
                test_settings::missing_setting_detail(&SUPER_ADMIN_RANGE),
            ));
        }
        facts.extend(counted.iter().take(kept).map(|(administrator, account)| {
            run.fact(
                format!("account-{}", account.user_id),
                shown_login(account.login.as_deref(), &account.user_id),
                match can_sign_in_now(&account.status) {
                    Some(true) => held_through(administrator).to_owned(),
                    _ => format!(
                        "{} The account's status is {}, so it does not count towards the fewest allowed.",
                        held_through(administrator),
                        account.status
                    ),
                },
            )
        }));
        if kept < counted.len() {
            facts.push(run.fact(
                "not-listed",
                "Not listed",
                format!(
                    "{} more super administrators are left out so the record fits in one export.",
                    counted.len() - kept
                ),
            ));
        }
        run.record(
            SUPER_ADMINS,
            settings,
            Verdict {
                coverage: coverage.clone(),
                outcome,
                facts,
                description: format!("Okta {}: {summary}", run.org),
                judged: json(&holders),
                // The number fails, not any one person, so no single account can be excepted.
                failing: None,
                blocking: blocking.clone(),
                entered: Vec::new(),
            },
        )
    })
}
