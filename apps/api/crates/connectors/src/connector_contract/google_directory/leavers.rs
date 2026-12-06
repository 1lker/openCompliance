//! The Google Workspace leaver test: every person the people roster records as having left has no
//! account, or one that cannot sign in, once the operator's grace days after their end date have
//! passed. It reads the full user list of one reading and the roster an HR connector recorded,
//! never an HR system itself, so any HR connector serves it.
//!
//! A person is matched to an account by work email, the one field both hold: the person's work
//! email against the account's primary email and its aliases, without regard to case. An account
//! can only count against one person, so an account that more than one person of the roster
//! reaches, or an email that more than one account holds, decides nothing.
//!
//! The grace days are a test setting ([`LEAVER_GRACE_DAYS`]) the record carries with what the rule
//! judged, so replay judges the record again with the recorded value, never the live one.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Days, NaiveDate};
use open_compliance_google_workspace::{READ_SCOPE, Reading, users::User};

use super::{Run, SOURCE, reason, unit};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Observation, Outcome, Provider, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    hr_roster::{MatchKey, Person, Recorded, Status},
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

pub const LEAVERS_SUSPENDED: RuleIdentity = RuleIdentity {
    id: "google-workspace.leavers-suspended",
    version: "google-workspace.leavers-suspended@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-leavers-suspended",
    record_addressed: true,
    title: "Accounts of people who left are suspended",
    statement: "Every person the people roster records as having left has no Google Workspace account, or a suspended or archived one, once the operator's grace days after their end date have passed.",
};

pub const LEAVERS_SUSPENDED_CATALOG: CatalogRule = CatalogRule {
    rule: LEAVERS_SUSPENDED,
    resource_scope: "Every person the latest people roster of an HR connector records as having left, and the Google Workspace account whose primary email or alias is their work email.",
    how_to_fix: "Suspend or delete the Google Workspace account of each listed person as part of offboarding. When evidence is insufficient, connect an HR system such as Rippling and run it until its roster is read in full, record a work email and an end date for every person who left, set Leaver grace days in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: LEAVERS_SUSPENDED.version,
        checks: "Reads every user of the tenant and the latest people roster an HR connector read, and matches each person the roster records as having left to the account whose primary email or one of whose aliases is their work email, without regard to case. An account that can still sign in counts against the person once their end date plus the operator's grace days is before the day of the run. When nobody who left is due yet, the result is not applicable.",
        passes_when: "The user list and the roster were read in full, and every person who left has no account or a suspended or archived one, or is not due yet, with at least one person judged.",
        fails_when: "A person who left still has an account that can sign in after their end date plus the grace days.",
        insufficient_when: "The user list could not be read in full or is empty, no HR connector has recorded a roster, or the latest roster was not read in full. Also when a person who left has no work email recorded, or has an account that can still sign in after their end date while Leaver grace days is not set, their end date is not recorded, or their account is reached by more than one person on the roster, or their work email by more than one account. An empty user list, and a person left undecided because Leaver grace days is not set, record coverage that is not complete.",
    }],
};

/// The days after a person's end date that the account of someone who left may still sign in.
/// The research states no value for this exact parameter, so it has no default.
pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that the account of someone who left may still sign in. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: crate::test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// The settings of the leaver test.
pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_SUSPENDED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

/// The leaver rule version whose records replay judges again with their recorded grace days.
pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: LEAVERS_SUSPENDED.id,
    rule_version: LEAVERS_SUSPENDED.version,
    judge: judge_leavers,
};

/// What the rule established for one person the roster records as having left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// No account of the directory has the person's work email.
    NoAccount,
    Suspended,
    Archived,
    /// The account can still sign in after the end date plus the grace days.
    ActiveAfterGrace,
    /// The account can still sign in, and the end date plus the grace days has not passed, or
    /// the end date itself has not.
    NotDue,
    /// The account can still sign in after the end date and the grace days are not set.
    GraceNotSet,
    /// The account can still sign in and the roster records no end date.
    NoEndDate,
    /// The roster records no work email, so no account can be matched to the person.
    NoWorkEmail,
    /// More than one account holds the work email, or more than one person on the roster reaches
    /// the account, through its primary email or an alias.
    Ambiguous,
}

impl Standing {
    fn passes(self) -> bool {
        matches!(self, Self::NoAccount | Self::Suspended | Self::Archived)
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

/// One person who left, the account matched to them and what the rule established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaver<'a> {
    pub person: &'a Person,
    pub account: Option<&'a User>,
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

fn email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// Whether `end` plus `grace` days is before `today`. A sum past the last date the calendar
/// holds never is.
fn due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

/// What the rule establishes for a person who left whose account can still sign in, from their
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

/// The rule over a complete user list and a complete roster, judged on `today`. The grace days
/// decide only an account that can still sign in after the end date: with them unset, such a
/// person is undecided, and every other person is judged as with any value.
pub fn evaluate<'a>(
    users: &'a [User],
    people: &'a [Person],
    grace: Option<u32>,
    today: NaiveDate,
) -> Leavers<'a> {
    let mut accounts: BTreeMap<String, Vec<&User>> = BTreeMap::new();
    for user in users {
        let addresses: BTreeSet<String> = user
            .primary_email
            .iter()
            .chain(&user.aliases)
            .chain(&user.non_editable_aliases)
            .map(|address| email(address))
            .filter(|address| !address.is_empty())
            .collect();
        for address in addresses {
            accounts.entry(address).or_default().push(user);
        }
    }
    // How many people of the roster reach each account, through any of its addresses.
    let mut holders: BTreeMap<&str, usize> = BTreeMap::new();
    for person in people {
        if let Some(key) = person.key(MatchKey::WorkEmail)
            && let Some([account]) = accounts.get(&key).map(Vec::as_slice)
        {
            *holders.entry(account.user_id.as_str()).or_default() += 1;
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
            let account = match accounts.get(&key).map(Vec::as_slice).unwrap_or_default() {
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
                Some(account) if account.suspended => Standing::Suspended,
                Some(account) if account.archived => Standing::Archived,
                Some(account)
                    if holders
                        .get(account.user_id.as_str())
                        .copied()
                        .unwrap_or_default()
                        > 1 =>
                {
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
    let outcome = if users.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        verdict(leavers.iter().map(|leaver| leaver.standing))
    };
    Leavers { outcome, leavers }
}

/// What the rule judged, in the shape replay judges again with the recorded grace days: the
/// people whom no grace days decide, counted, and the end dates of those whose account can still
/// sign in.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaverInputs {
    /// People who left with no account, or a suspended or archived one.
    passed: usize,
    /// People who left that no grace days decide: no work email, no end date, or an account that
    /// is not theirs alone.
    undecided: usize,
    /// The people who left whose account can still sign in, counted by their end date.
    still_active: BTreeMap<NaiveDate, usize>,
}

impl LeaverInputs {
    fn of(leavers: &Leavers<'_>) -> Self {
        let mut inputs = Self::default();
        for leaver in &leavers.leavers {
            match leaver.standing {
                Standing::NoAccount | Standing::Suspended | Standing::Archived => {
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
    /// every person can be counted together.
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

fn leaver_fact(
    run: &Run<'_>,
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
    // The work email already names the account, so only the account's own name is added.
    let account = leaver
        .account
        .and_then(|user| user.name.as_ref()?.full_name.as_deref())
        .filter(|full| !full.is_empty())
        .map_or_else(
            || "Their account".to_owned(),
            |full| format!("Their account ({full})"),
        );
    let (label, detail) = match leaver.standing {
        Standing::ActiveAfterGrace => (
            "Account still active",
            format!(
                "{name} left {left}. {account} in {} can still sign in {} days after the end date, past the {} grace days.",
                leaver.account.map_or("no unit reported", unit),
                person.end_date.map_or(0, |end| (today - end).num_days()),
                grace.unwrap_or_default(),
            ),
        ),
        Standing::NoAccount => (
            "No account",
            format!("{name} left {left}. No account has this email."),
        ),
        Standing::Suspended => (
            "Account suspended",
            format!("{name} left {left}. {account} is suspended."),
        ),
        Standing::Archived => (
            "Account archived",
            format!("{name} left {left}. {account} is archived."),
        ),
        Standing::NotDue => (
            "Not due yet",
            format!(
                "{name} left {left}. {account} can still sign in; the end date plus the grace days has not passed."
            ),
        ),
        Standing::GraceNotSet => (
            "Undecided",
            format!(
                "{name} left {left}. {account} can still sign in, and the leaver grace days are not set."
            ),
        ),
        Standing::NoEndDate => (
            "Undecided",
            format!("{name} is recorded as having left {left}. {account} can still sign in."),
        ),
        Standing::NoWorkEmail => (
            "Undecided",
            format!(
                "A person recorded as having left {left} has no work email in {source}, so no account can be matched to them."
            ),
        ),
        Standing::Ambiguous => (
            "Undecided",
            format!(
                "{name} left {left}. More than one account has this email, or more than one person on the roster reaches the account, so no account can be matched to them alone."
            ),
        ),
    };
    let source = match leaver.account {
        Some(account) => format!(
            "{source} person {}; {SOURCE}, user {}",
            person.id, account.user_id
        ),
        None => format!("{source} person {}", person.id),
    };
    run.observation(
        leaver_key(leaver.standing, &person.id),
        label,
        detail,
        source,
    )
}

/// The key of a person's observation. Every person sorts after the roster, the setting and the
/// summary, failures first, then the undecided, the people not due yet and those who pass.
pub fn leaver_key(standing: Standing, person: &str) -> String {
    format!("who-left-{}-{person}", standing.order())
}

/// The roster a result was judged against: where it came from and when it was read.
fn roster_fact(run: &Run<'_>, recorded: &Recorded) -> Observation {
    let source = source_name(recorded.provider);
    let leavers = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .count();
    run.observation(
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
    run: &Run<'_>,
    coverage: Coverage,
    gap: Observation,
    roster: Option<&Recorded>,
    settings: &Settings,
    description: String,
) -> CheckResult {
    let mut facts = vec![gap];
    facts.extend(roster.map(|recorded| roster_fact(run, recorded)));
    CheckResult::new(
        run.collection(LEAVERS_SUSPENDED, coverage),
        Outcome::InsufficientEvidence,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
    .with_settings(settings.clone())
}

/// The leaver rule over one reading and the latest roster an HR connector recorded for the
/// workspace, judged on the day the run finished with `settings`, which the result records with
/// what it judged. Each person who left is one observation, failures first. When the export of
/// every person would not fit, the most that fit are listed and one more observation counts the
/// rest; the summary counts every person.
pub fn leavers_result(
    run: &Run<'_>,
    reading: &Reading,
    roster: Option<&Recorded>,
    settings: &Settings,
) -> CheckResult {
    let customer = run.customer;
    let not_judged_description = format!(
        "The accounts of the people who left could not be judged in Google Workspace {customer}."
    );
    let users = match &reading.users {
        Ok(users) => users,
        Err(error) => {
            return not_judged(
                run,
                Coverage::interrupted(false, reason(*error)),
                run.gap("evidence-gap", LEAVERS_SUSPENDED.permissions, *error),
                roster,
                settings,
                not_judged_description,
            );
        }
    };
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
            run,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            run.observation(
                "evidence-gap-roster".to_owned(),
                "Evidence gap",
                detail,
                "Open Compliance people roster".to_owned(),
            ),
            roster,
            settings,
            format!(
                "The accounts of the people who left could not be judged in Google Workspace {customer}: no people roster was read in full."
            ),
        );
    };
    let source = source_name(recorded.provider);
    // An empty list is no evidence that a person has no account: nobody is judged.
    if users.is_empty() {
        return not_judged(
            run,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            run.observation(
                "evidence-gap-directory".to_owned(),
                "Evidence gap",
                format!(
                    "Google Workspace {customer} returned no users, so no person who left can be matched to an account. Check that the consenting account can read every user, reconnect Google Workspace and run the check again."
                ),
                "Open Compliance Google Workspace connection".to_owned(),
            ),
            Some(recorded),
            settings,
            not_judged_description,
        );
    }
    let grace = grace_days(settings);
    let today = run.finished_at.date_naive();
    let evaluation = evaluate(users, &recorded.roster.people, grace, today);
    let count = |standing: Standing| evaluation.count(|found| found == standing);
    let total = evaluation.leavers.len();
    let undecided = evaluation.count(Standing::undecided);
    let judged = evaluation.count(Standing::passes) + count(Standing::ActiveAfterGrace);
    let waiting = count(Standing::GraceNotSet);
    // A person left undecided for want of the grace days was not judged: coverage is partial.
    let coverage = if waiting > 0 {
        Coverage::complete().and(true, CoverageReason::UnconfirmedRoster)
    } else {
        Coverage::complete()
    };
    let mut facts = vec![
        roster_fact(run, recorded),
        run.observation(
            "summary".to_owned(),
            "People who left",
            format!(
                "{judged} of {total} people who left were judged. No account: {}. Suspended or archived account: {}. Account that can still sign in after the grace days: {}. Not due yet: {}. Undecided: {undecided}.",
                count(Standing::NoAccount),
                count(Standing::Suspended) + count(Standing::Archived),
                count(Standing::ActiveAfterGrace),
                count(Standing::NotDue),
            ),
            format!("{SOURCE} and the {source} people roster"),
        ),
    ];
    if waiting > 0 {
        facts.push(run.observation(
            "evidence-gap-grace-days".to_owned(),
            "Evidence gap",
            format!(
                "{} is not set, so {waiting} {} who left and whose account can still sign in after the end date {} not judged. Set it on this test's page and run the check again.",
                LEAVER_GRACE_DAYS.label,
                if waiting == 1 { "person" } else { "people" },
                if waiting == 1 { "is" } else { "are" },
            ),
            "Open Compliance test settings".to_owned(),
        ));
    }
    if total == 0 {
        facts.push(run.observation(
            "summary-nobody-left".to_owned(),
            "Nothing to check",
            format!("The {source} roster records nobody who has left."),
            format!("{source} people roster"),
        ));
    }
    let description = format!(
        "Google Workspace accounts of the {total} people who left, from the {source} roster, in Google Workspace {customer}."
    );
    let inputs = serde_json::to_value(LeaverInputs::of(&evaluation)).unwrap_or_default();
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            evaluation.leavers[..kept]
                .iter()
                .map(|leaver| leaver_fact(run, source, grace, today, leaver)),
        );
        if kept < total {
            observations.push(run.observation(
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
            run.collection(LEAVERS_SUSPENDED, coverage.clone()),
            evaluation.outcome,
            observations,
            description.clone(),
        )
        .with_judged(inputs.clone())
        .with_settings(settings.clone())
    };
    let whole = keeping(total);
    if total == 0 || portable::fits(run.workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, total);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(run.workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

#[cfg(test)]
mod tests;
