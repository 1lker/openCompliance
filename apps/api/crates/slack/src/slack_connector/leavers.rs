//! The Slack leaver test: every person the people roster records as having left has no Slack
//! account, or a deactivated one, once the operator's grace days after their end date have
//! passed. It reads the workspace member list (`users.list`), `admin.users.list` on an Enterprise
//! organization install, and the roster an HR connector recorded, never an HR system itself, so any
//! HR connector serves it.
//!
//! A person is matched to a Slack account by email, without regard to case, which requires the
//! `users:read.email` scope. An account can only count against one person, so an account that more
//! than one person of the roster reaches, or an email that more than one Slack account holds,
//! decides nothing.
//!
//! The grace days are a test setting ([`LEAVER_GRACE_DAYS`]) the record carries with what the rule
//! judged, so replay judges the record again with the recorded value, never the live one.

use std::collections::BTreeMap;

use chrono::{DateTime, Days, NaiveDate};

use super::{
    client::{AdminUser, SlackError},
    rules::{
        ADMIN_SOURCE, ADMIN_USERS_READ, ENTERPRISE_SCOPES, Reading, SOURCE, USERS_READ,
        USERS_READ_EMAIL, reason,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Observation, Outcome, Provider, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    hr_roster::{MatchKey, Person, Recorded, Status},
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

pub const LEAVERS_DEACTIVATED: RuleIdentity = RuleIdentity {
    id: "slack.leavers-deactivated",
    version: "slack.leavers-deactivated@1",
    provider: Provider::Slack,
    permissions: ENTERPRISE_SCOPES,
    check_prefix: "slack-leavers-deactivated",
    record_addressed: true,
    title: "Slack accounts of people who left are deactivated",
    statement: "Every person the people roster records as having left has no Slack account, or a deactivated one, once the operator's grace days after their end date have passed.",
};

pub const LEAVERS_DEACTIVATED_CATALOG: CatalogRule = CatalogRule {
    rule: LEAVERS_DEACTIVATED,
    resource_scope: "Every person the latest people roster of an HR connector records as having left, and the Slack account in the connected workspace whose email is their work email.",
    how_to_fix: "Deactivate the Slack account of each listed person as part of offboarding. When evidence is insufficient, grant users:read.email (and admin.users:read on an Enterprise organization install) on the Slack app and reconnect, connect an HR system such as Rippling and run it until its roster is read in full, record a work email and an end date for every person who left, set Leaver grace days in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: LEAVERS_DEACTIVATED.version,
        checks: "Lists the workspace members with users.list (users:read, users:read.email) and, on the Enterprise organization install, reads is_active and deactivated_ts from admin.users.list (admin.users:read), along with the latest people roster an HR connector recorded. Matches each person the roster records as having left to the Slack account with their work email, without regard to case. An account that is still active counts against the person once their end date plus the operator's grace days is before the day of the run. When nobody who left is due yet, the result is not applicable.",
        passes_when: "The member listing (and admin.users.list on the Enterprise organization install) and the roster were read in full with member emails readable, and every person who left has no Slack account or a deactivated one, or is not due yet, with at least one person judged.",
        fails_when: "A person who left still has an active Slack account after their end date plus the grace days.",
        insufficient_when: "The member listing or admin.users.list could not be read to its last page or was refused, users:read.email was not granted or member emails could not be read, Slack listed no active member, no HR connector has recorded a roster, or the latest roster was not read in full. Also when a person who left has no work email recorded, or has an active Slack account after their end date while Leaver grace days is not set, their end date is not recorded, or their account is reached by more than one person on the roster, or their work email by more than one Slack account.",
    }],
};

/// The days after a person's end date that the Slack account of someone who left may still be
/// active. The research states no value for this exact parameter, so it has no default.
pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that the Slack account of someone who left may still be active. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: crate::test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// The settings of the Slack leaver test.
pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_DEACTIVATED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

/// The leaver rule version whose records replay judges again with their recorded grace days.
pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: LEAVERS_DEACTIVATED.id,
    rule_version: LEAVERS_DEACTIVATED.version,
    judge: judge_leavers,
};

/// One human Slack account merged from `users.list` and, on Enterprise, `admin.users.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackAccount<'a> {
    pub user_id: &'a str,
    pub display_name: &'a str,
    pub email: Option<String>,
    pub deleted: bool,
    pub is_active: Option<bool>,
    pub deactivated_ts: Option<i64>,
    from_admin_only: bool,
}

impl SlackAccount<'_> {
    pub fn deactivated(&self) -> bool {
        match self.is_active {
            Some(active) => !active,
            None => self.deleted,
        }
    }

    fn status_text(&self) -> &'static str {
        match self.is_active {
            Some(true) => "is_active: true",
            Some(false) => "is_active: false",
            None if self.deleted => "deleted: true",
            None => "deleted: false",
        }
    }
}

/// What the rule established for one person the roster records as having left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// No Slack account in the workspace has the person's work email.
    NoAccount,
    /// The Slack account is deactivated (`deleted` true, or `is_active` false on Enterprise).
    Deactivated,
    /// The Slack account is still active after the end date plus the grace days.
    ActiveAfterGrace,
    /// The Slack account is still active, and the end date plus the grace days has not passed, or
    /// the end date itself has not.
    NotDue,
    /// The Slack account is still active after the end date and the grace days are not set.
    GraceNotSet,
    /// The Slack account is still active and the roster records no end date.
    NoEndDate,
    /// The roster records no work email, so no Slack account can be matched to the person.
    NoWorkEmail,
    /// More than one Slack account holds the work email, or more than one person on the roster
    /// reaches the account.
    Ambiguous,
}

impl Standing {
    fn passes(self) -> bool {
        matches!(self, Self::NoAccount | Self::Deactivated)
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::GraceNotSet | Self::NoEndDate | Self::NoWorkEmail | Self::Ambiguous
        )
    }

    /// Where the record lists a person: failures first, then the undecided, then the rest.
    fn order(self) -> u8 {
        if self == Self::ActiveAfterGrace {
            0
        } else if self.undecided() {
            1
        } else if self == Self::NotDue {
            2
        } else {
            3
        }
    }
}

/// One person who left, the Slack account matched to them and what the rule established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaver<'a> {
    pub person: &'a Person,
    pub account: Option<&'a SlackAccount<'a>>,
    pub standing: Standing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leavers<'a> {
    pub outcome: Outcome,
    /// Every person who left, failures first, then the undecided, then the rest.
    pub leavers: Vec<Leaver<'a>>,
}

impl Leavers<'_> {
    fn count(&self, test: impl Fn(Standing) -> bool) -> usize {
        self.leavers
            .iter()
            .filter(|leaver| test(leaver.standing))
            .count()
    }
}

fn normalize_email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// Whether `end` plus `grace` days is before `today`. A sum past the last date the calendar
/// holds never is.
fn due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

/// What the rule establishes for a person who left whose Slack account is still active, from their
/// end date and the grace days. With the grace days unset, a person whose end date itself has not
/// passed is not due with any value, and anyone else waits for the setting.
fn still_active(end: Option<NaiveDate>, grace: Option<u32>, today: NaiveDate) -> Standing {
    match (end, grace) {
        (None, _) => Standing::NoEndDate,
        (Some(end), Some(days)) if due(end, days, today) => Standing::ActiveAfterGrace,
        (Some(_), Some(_)) => Standing::NotDue,
        (Some(end), None) if !due(end, 0, today) => Standing::NotDue,
        (Some(_), None) => Standing::GraceNotSet,
    }
}

/// The verdict over the standings of every person who left: a failure stands whatever else is
/// undecided, and nobody due is not applicable.
fn verdict(standings: impl IntoIterator<Item = Standing>) -> Outcome {
    let (mut failed, mut undecided, mut passed) = (false, false, false);
    for standing in standings {
        failed |= standing == Standing::ActiveAfterGrace;
        undecided |= standing.undecided();
        passed |= standing.passes();
    }
    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else if passed {
        Outcome::Passed
    } else {
        Outcome::NotApplicable
    }
}

/// The rule over a complete Slack account list and a complete roster, judged on `today`. The grace
/// days decide only an account that is still active after the end date: with them unset, such a
/// person is undecided, and every other person is judged as with any value.
pub fn evaluate<'a>(
    accounts: &'a [SlackAccount<'a>],
    people: &'a [Person],
    grace: Option<u32>,
    today: NaiveDate,
) -> Leavers<'a> {
    let mut by_email: BTreeMap<&str, Vec<&SlackAccount<'a>>> = BTreeMap::new();
    for account in accounts {
        if let Some(address) = account.email.as_deref() {
            by_email.entry(address).or_default().push(account);
        }
    }
    // How many people of the roster reach each Slack account.
    let mut holders: BTreeMap<&str, usize> = BTreeMap::new();
    for person in people {
        if let Some(key) = person.key(MatchKey::WorkEmail)
            && let Some([account]) = by_email.get(key.as_str()).map(Vec::as_slice)
        {
            *holders.entry(account.user_id).or_default() += 1;
        }
    }
    let mut leavers: Vec<Leaver<'a>> = people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .map(|person| {
            let Some(key) = person.key(MatchKey::WorkEmail) else {
                return Leaver {
                    person,
                    account: None,
                    standing: Standing::NoWorkEmail,
                };
            };
            let matched = by_email.get(key.as_str()).map(Vec::as_slice);
            let account = match matched.unwrap_or_default() {
                [] => None,
                [account] => Some(*account),
                _ => {
                    return Leaver {
                        person,
                        account: None,
                        standing: Standing::Ambiguous,
                    };
                }
            };
            let standing = match account {
                None => Standing::NoAccount,
                Some(account) if account.deactivated() => Standing::Deactivated,
                Some(account) if holders.get(account.user_id).copied().unwrap_or(0) > 1 => {
                    Standing::Ambiguous
                }
                Some(_) => still_active(person.end_date, grace, today),
            };
            Leaver {
                person,
                account,
                standing,
            }
        })
        .collect();
    leavers.sort_by(|a, b| {
        (
            a.standing.order(),
            a.person.end_date,
            &a.person.work_email,
            &a.person.id,
        )
            .cmp(&(
                b.standing.order(),
                b.person.end_date,
                &b.person.work_email,
                &b.person.id,
            ))
    });
    let outcome = if accounts.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        verdict(leavers.iter().map(|leaver| leaver.standing))
    };
    Leavers { outcome, leavers }
}

/// What the rule judged, in the shape replay judges again with the recorded grace days: the
/// people whom no grace days decide, counted, and the end dates of those whose Slack account is
/// still active.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaverInputs {
    /// People who left with no Slack account, or a deactivated one.
    passed: usize,
    /// People who left that no grace days decide: no work email, no end date, or an account that
    /// is not theirs alone.
    undecided: usize,
    /// The people who left whose Slack account is still active, counted by their end date.
    still_active: BTreeMap<NaiveDate, usize>,
}

impl LeaverInputs {
    fn of(leavers: &Leavers<'_>) -> Self {
        let mut inputs = Self::default();
        for leaver in &leavers.leavers {
            match leaver.standing {
                Standing::NoAccount | Standing::Deactivated => {
                    inputs.passed += 1;
                }
                Standing::NoWorkEmail | Standing::Ambiguous | Standing::NoEndDate => {
                    inputs.undecided += 1;
                }
                Standing::ActiveAfterGrace | Standing::NotDue | Standing::GraceNotSet => {
                    if let Some(end) = leaver.person.end_date {
                        *inputs.still_active.entry(end).or_default() += 1;
                    }
                }
            }
        }
        inputs
    }

    /// Whether one roster could give these inputs: each end date counts at least one person, and
    /// every person can be counted together without overflow.
    fn consistent(&self) -> bool {
        self.still_active.values().all(|&count| count > 0)
            && self
                .still_active
                .values()
                .try_fold(self.passed, |total, &count| total.checked_add(count))
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(&self, grace: Option<u32>, today: NaiveDate) -> Outcome {
        let passed = (self.passed > 0).then_some(Standing::NoAccount);
        let undecided = (self.undecided > 0).then_some(Standing::NoEndDate);
        verdict(
            passed.into_iter().chain(undecided).chain(
                self.still_active
                    .keys()
                    .map(|&end| still_active(Some(end), grace, today)),
            ),
        )
    }
}

/// The grace days a record was judged with, `None` while they were unset.
fn grace_days(settings: &Settings) -> Option<u32> {
    settings.days(LEAVER_GRACE_DAYS.key).map(u32::from)
}

fn judge_leavers(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(LEAVERS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)?;
    Some(inputs.outcome(
        grace_days(&judged.settings),
        judged.finished_at.date_naive(),
    ))
}

/// The HR system a roster came from, as operators name it.
fn source_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Rippling => "Rippling",
        other => other.as_str(),
    }
}

fn day(value: NaiveDate) -> String {
    value.format("%-d %b %Y").to_string()
}

fn deactivated_at(timestamp: Option<i64>) -> String {
    let Some(ts) = timestamp.filter(|&value| value > 0) else {
        return String::new();
    };
    match DateTime::from_timestamp(ts, 0) {
        Some(at) => format!(
            ", deactivated_ts {ts} ({})",
            at.format("%-d %b %Y, %H:%M UTC")
        ),
        None => format!(", deactivated_ts {ts}"),
    }
}

fn observation(
    reading: &Reading<'_>,
    key: String,
    label: &str,
    detail: String,
    source: String,
) -> Observation {
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source,
        observed_at: reading.finished_at,
    }
}

/// The key of a person's observation. Every person sorts after the plan, roster, setting and
/// summary, failures first, then the undecided, the people not due yet and those who pass.
pub fn leaver_key(standing: Standing, person: &str) -> String {
    format!("who-left-{}-{person}", standing.order())
}

fn leaver_fact(
    reading: &Reading<'_>,
    source: &str,
    grace: Option<u32>,
    today: NaiveDate,
    leaver: &Leaver<'_>,
) -> Observation {
    let person = leaver.person;
    let name = person.work_email.as_deref().unwrap_or("no work email");
    let left = person.end_date.map_or_else(
        || "with no end date recorded".to_owned(),
        |end| format!("on {}", day(end)),
    );
    let account = match leaver.account {
        Some(account) if !account.display_name.trim().is_empty() => format!(
            "Their Slack account ({}, {})",
            account.display_name, account.user_id
        ),
        Some(account) => format!("Their Slack account ({})", account.user_id),
        None => "Their Slack account".to_owned(),
    };
    let status = leaver
        .account
        .map_or("deleted: false", SlackAccount::status_text);
    let (label, detail) = match leaver.standing {
        Standing::ActiveAfterGrace => (
            "Account still active",
            format!(
                "{name} left {left}. {account} ({status}) is still active {} days after the end date, past the {} grace days.",
                person.end_date.map_or(0, |end| (today - end).num_days()),
                grace.unwrap_or_default(),
            ),
        ),
        Standing::NoAccount => (
            "No account",
            format!("{name} left {left}. No Slack account has this email."),
        ),
        Standing::Deactivated => {
            let when = deactivated_at(leaver.account.and_then(|found| found.deactivated_ts));
            (
                "Account deactivated",
                format!("{name} left {left}. {account} is deactivated ({status}{when})."),
            )
        }
        Standing::NotDue => (
            "Not due yet",
            format!(
                "{name} left {left}. {account} ({status}) is still active; the end date plus the grace days has not passed."
            ),
        ),
        Standing::GraceNotSet => (
            "Undecided",
            format!(
                "{name} left {left}. {account} ({status}) is still active, and the leaver grace days are not set."
            ),
        ),
        Standing::NoEndDate => (
            "Undecided",
            format!(
                "{name} is recorded as having left {left}. {account} ({status}) is still active."
            ),
        ),
        Standing::NoWorkEmail => (
            "Undecided",
            format!(
                "A person recorded as having left {left} has no work email in {source}, so no Slack account can be matched to them."
            ),
        ),
        Standing::Ambiguous => (
            "Undecided",
            format!(
                "{name} left {left}. More than one Slack account has this email, or more than one person on the roster reaches the account, so no account can be matched to them alone."
            ),
        ),
    };
    let provenance = match leaver.account {
        Some(account) if account.from_admin_only => format!(
            "{source} person {}; {ADMIN_SOURCE}, user {}",
            person.id, account.user_id
        ),
        Some(account) if account.is_active.is_some() => format!(
            "{source} person {}; {SOURCE} and {ADMIN_SOURCE}, user {}",
            person.id, account.user_id
        ),
        Some(account) => format!(
            "{source} person {}; {SOURCE}, user {}",
            person.id, account.user_id
        ),
        None => format!("{source} person {}", person.id),
    };
    observation(
        reading,
        leaver_key(leaver.standing, &person.id),
        label,
        detail,
        provenance,
    )
}

/// The roster a result was judged against: where it came from and when it was read.
fn roster_fact(reading: &Reading<'_>, recorded: &Recorded) -> Observation {
    let source = source_name(recorded.provider);
    let leavers = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .count();
    observation(
        reading,
        "roster".to_owned(),
        "People roster",
        if recorded.roster.complete {
            format!(
                "Read from {source} on {}: {} people, {leavers} of them recorded as having left.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
            )
        } else {
            format!(
                "Read from {source} on {}, not in full.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            )
        },
        format!("{source} people roster"),
    )
}

/// A result that judged nobody: insufficient evidence with `coverage`, the gap that says why and,
/// when an HR connector recorded one, the roster it would have been judged against.
fn not_judged(
    reading: &Reading<'_>,
    coverage: Coverage,
    gap: Observation,
    roster: Option<&Recorded>,
    settings: &Settings,
    description: String,
) -> CheckResult {
    let mut facts: Vec<Observation> = reading.plan_observation().into_iter().collect();
    facts.push(gap);
    facts.extend(roster.map(|recorded| roster_fact(reading, recorded)));
    CheckResult::new(
        reading.collection(LEAVERS_DEACTIVATED, coverage),
        Outcome::InsufficientEvidence,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
    .with_settings(settings.clone())
}

/// Merges human Slack accounts from `users.list` and, on Enterprise, `admin.users.list` (active
/// and `is_active=false`), deduplicated by Slack user ID so a user seen across pages never counts
/// as two accounts.
fn merge_accounts<'a>(reading: &Reading<'a>) -> Vec<SlackAccount<'a>> {
    let mut admin_by_id: BTreeMap<&'a str, (&'a AdminUser, Option<bool>)> = BTreeMap::new();
    if let Some(admin) = reading.deactivated_admin {
        for user in &admin.users {
            if user.person() {
                admin_by_id.insert(user.id.as_str(), (user, user.is_active.or(Some(false))));
            }
        }
    }
    if let Some(admin) = reading.admin {
        for user in &admin.users {
            if user.person() {
                admin_by_id.insert(user.id.as_str(), (user, user.is_active.or(Some(true))));
            }
        }
    }
    let mut accounts: BTreeMap<&'a str, SlackAccount<'a>> = BTreeMap::new();
    for member in &reading.listing.members {
        if !member.person() {
            continue;
        }
        let admin = admin_by_id.get(member.id.as_str()).copied();
        let email = member
            .email()
            .or_else(|| admin.and_then(|(user, _)| user.email()))
            .map(normalize_email);
        accounts.insert(
            member.id.as_str(),
            SlackAccount {
                user_id: member.id.as_str(),
                display_name: member.display_name(),
                email,
                deleted: member.deleted,
                is_active: admin.and_then(|(_, is_active)| is_active),
                deactivated_ts: admin
                    .and_then(|(user, _)| user.deactivated_ts)
                    .filter(|&ts| ts > 0),
                from_admin_only: false,
            },
        );
    }
    for (&id, &(admin, is_active)) in &admin_by_id {
        accounts.entry(id).or_insert_with(|| SlackAccount {
            user_id: id,
            display_name: admin.email().unwrap_or(id),
            email: admin.email().map(normalize_email),
            deleted: is_active == Some(false),
            is_active,
            deactivated_ts: admin.deactivated_ts.filter(|&ts| ts > 0),
            from_admin_only: true,
        });
    }
    accounts.into_values().collect()
}

/// The Slack leaver rule over one reading and the latest roster an HR connector recorded for the
/// workspace, judged on the day the run finished with `settings`, which the result records with
/// what it judged. Each person who left is one observation, failures first. When the export of
/// every person would not fit, the most that fit are listed and one more observation counts the
/// rest; the summary counts every person.
pub fn leavers_result(
    reading: &Reading<'_>,
    workspace: &str,
    roster: Option<&Recorded>,
    settings: &Settings,
) -> CheckResult {
    let team_name = reading.team_name;
    let not_judged_description = format!(
        "The Slack accounts of the people who left could not be judged in Slack {team_name}."
    );
    if let Some(error) = reading.listing.error {
        let detail = match error {
            SlackError::MissingScope => format!(
                "Slack refused users.list ({error}). Grant {USERS_READ} and {USERS_READ_EMAIL} on the Slack app, reconnect Slack and run the check again."
            ),
            SlackError::Authentication => format!(
                "Slack refused the connector's token ({error}). Reconnect Slack with a workspace owner's or admin's token and run the check again."
            ),
            SlackError::NoActiveMembers => format!(
                "Slack {team_name} listed no active member, so no person who left can be matched to a Slack account. Check the Slack connection and run the check again."
            ),
            _ => format!(
                "The Slack member list could not be read in full ({error}), so no person who left is judged."
            ),
        };
        return not_judged(
            reading,
            reading.coverage(),
            observation(
                reading,
                "evidence-gap".to_owned(),
                "Evidence gap",
                detail,
                SOURCE.to_owned(),
            ),
            roster,
            settings,
            not_judged_description,
        );
    }
    let accounts = merge_accounts(reading);
    if accounts.is_empty() {
        return not_judged(
            reading,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            observation(
                reading,
                "evidence-gap-directory".to_owned(),
                "Evidence gap",
                format!(
                    "Slack {team_name} returned no human accounts, so no person who left can be matched to a Slack account."
                ),
                SOURCE.to_owned(),
            ),
            roster,
            settings,
            not_judged_description,
        );
    }
    let missing_email_scope = !reading.granted_scopes.is_empty()
        && !reading
            .granted_scopes
            .iter()
            .any(|scope| scope == USERS_READ_EMAIL);
    let any_email = accounts.iter().any(|account| account.email.is_some());
    if missing_email_scope || !any_email {
        let detail = if missing_email_scope {
            format!(
                "The Slack token does not hold {USERS_READ_EMAIL}, so member email addresses cannot be read to match people who left. Add {USERS_READ_EMAIL} to the Slack app, reconnect Slack and run the check again."
            )
        } else {
            format!(
                "Slack returned no member email addresses from users.list; reading emails requires the {USERS_READ_EMAIL} user scope. Add {USERS_READ_EMAIL} to the Slack app, reconnect Slack and run the check again."
            )
        };
        return not_judged(
            reading,
            Coverage::interrupted(false, CoverageReason::MissingPermission),
            observation(
                reading,
                "evidence-gap-email-scope".to_owned(),
                "Evidence gap",
                detail,
                SOURCE.to_owned(),
            ),
            roster,
            settings,
            format!(
                "The Slack accounts of the people who left could not be judged in Slack {team_name}: {USERS_READ_EMAIL} is required to match members by email."
            ),
        );
    }
    let Some(recorded) = roster.filter(|recorded| recorded.roster.complete) else {
        let detail = match roster {
            None => "No HR connector has read a people roster for this workspace yet. Connect an HR system such as Rippling, run it, and run this check again.".to_owned(),
            Some(recorded) => format!(
                "The latest people roster, read from {} on {}, was not read in full, so it lists nobody. Run {} again once it can read the whole roster, and run this check again.",
                source_name(recorded.provider),
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                source_name(recorded.provider),
            ),
        };
        return not_judged(
            reading,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            observation(
                reading,
                "evidence-gap-roster".to_owned(),
                "Evidence gap",
                detail,
                "Open Compliance people roster".to_owned(),
            ),
            roster,
            settings,
            format!(
                "The Slack accounts of the people who left could not be judged in Slack {team_name}: no people roster was read in full."
            ),
        );
    };
    let source = source_name(recorded.provider);
    let grace = grace_days(settings);
    let today = reading.finished_at.date_naive();
    let evaluation = evaluate(&accounts, &recorded.roster.people, grace, today);
    let count = |standing: Standing| evaluation.count(|found| found == standing);
    let total = evaluation.leavers.len();
    let undecided = evaluation.count(Standing::undecided);
    let judged = evaluation.count(Standing::passes) + count(Standing::ActiveAfterGrace);
    let waiting = count(Standing::GraceNotSet);
    let active_without_email = accounts
        .iter()
        .filter(|account| !account.deactivated() && account.email.is_none())
        .count();

    let mut coverage = Coverage::complete();
    if waiting > 0 {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
    }
    let mut admin_error = None;
    for listing in [reading.admin, reading.deactivated_admin]
        .into_iter()
        .flatten()
    {
        if let Some(error) = listing.error {
            coverage = coverage.and(!listing.users.is_empty(), reason(error));
            if admin_error.is_none() {
                admin_error = Some(error);
            }
        }
    }
    if active_without_email > 0 {
        coverage = coverage.and(true, CoverageReason::MissingPermission);
    }

    let mut facts: Vec<Observation> = reading.plan_observation().into_iter().collect();
    facts.push(roster_fact(reading, recorded));
    facts.push(observation(
        reading,
        "summary".to_owned(),
        "People who left",
        format!(
            "{judged} of {total} people who left were judged. No account: {}. Deactivated account: {}. Account still active after the grace days: {}. Not due yet: {}. Undecided: {undecided}.",
            count(Standing::NoAccount),
            count(Standing::Deactivated),
            count(Standing::ActiveAfterGrace),
            count(Standing::NotDue),
        ),
        format!("{SOURCE} and the {source} people roster"),
    ));
    if waiting > 0 {
        facts.push(observation(
            reading,
            "evidence-gap-grace-days".to_owned(),
            "Evidence gap",
            format!(
                "{} is not set, so {waiting} {} who left and whose Slack account is still active after the end date {} not judged. Set it on this test's page and run the check again.",
                LEAVER_GRACE_DAYS.label,
                if waiting == 1 { "person" } else { "people" },
                if waiting == 1 { "is" } else { "are" },
            ),
            "Open Compliance test settings".to_owned(),
        ));
    }
    if let Some(error) = admin_error {
        let detail = match error {
            SlackError::MissingScope | SlackError::Authentication => format!(
                "Slack admin.users.list could not be read in full ({error}). Reconnect through the Enterprise organization install with {ADMIN_USERS_READ} using an Org Owner or Org Admin token and run the check again."
            ),
            _ => format!(
                "Slack admin.users.list could not be read in full ({error}). Run the check again once Slack answers."
            ),
        };
        facts.push(observation(
            reading,
            "evidence-gap-admin".to_owned(),
            "Evidence gap",
            detail,
            ADMIN_SOURCE.to_owned(),
        ));
    }
    if active_without_email > 0 {
        facts.push(observation(
            reading,
            "evidence-gap-member-emails".to_owned(),
            "Evidence gap",
            format!(
                "{active_without_email} active Slack {} returned no email address; matching requires {USERS_READ_EMAIL}.",
                if active_without_email == 1 {
                    "account"
                } else {
                    "accounts"
                },
            ),
            SOURCE.to_owned(),
        ));
    }
    if total == 0 {
        facts.push(observation(
            reading,
            "summary-nobody-left".to_owned(),
            "Nothing to check",
            format!("The {source} roster records nobody who has left."),
            format!("{source} people roster"),
        ));
    }
    let description = format!(
        "Slack accounts of the {total} people who left, from the {source} roster, in Slack {team_name}."
    );
    let inputs = serde_json::to_value(LeaverInputs::of(&evaluation)).unwrap_or_default();
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            evaluation.leavers[..kept]
                .iter()
                .map(|leaver| leaver_fact(reading, source, grace, today, leaver)),
        );
        if kept < total {
            observations.push(observation(
                reading,
                "unlisted-leavers".to_owned(),
                "Not listed",
                format!(
                    "{} more people who left are counted in the summary and not listed here, so that the record fits in one export.",
                    total - kept
                ),
                format!("{source} people roster"),
            ));
        }
        CheckResult::new(
            reading.collection(LEAVERS_DEACTIVATED, coverage.clone()),
            evaluation.outcome,
            observations,
            description.clone(),
        )
        .with_judged(inputs.clone())
        .with_settings(settings.clone())
    };
    let whole = keeping(total);
    if total == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, total);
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

#[cfg(test)]
mod tests;
