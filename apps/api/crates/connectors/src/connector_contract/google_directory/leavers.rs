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

use chrono::NaiveDate;
use open_compliance_google_workspace::{READ_SCOPE, Reading, users::User};

use super::{Run, SOURCE, reason, unit};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Observation, Outcome, Provider, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        leavers as shared,
        portable::{Judge, Judged},
    },
    hr_roster::{Person, Recorded},
    test_settings::{Parameter, RuleParameters, Settings},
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
pub const LEAVER_GRACE_DAYS: Parameter = shared::grace_days_parameter(
    "The whole days after a person's end date that the account of someone who left may still sign in. 0 means the day after the end date.",
);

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inactive {
    Suspended,
    Archived,
}

struct DirectoryAccount<'a>(&'a User);

impl shared::Account for DirectoryAccount<'_> {
    type Inactive = Inactive;

    fn id(&self) -> &str {
        self.0.user_id.as_str()
    }

    fn emails(&self) -> impl Iterator<Item = &str> {
        self.0
            .primary_email
            .iter()
            .chain(&self.0.aliases)
            .chain(&self.0.non_editable_aliases)
            .map(String::as_str)
    }

    fn inactive(&self) -> Option<Inactive> {
        if self.0.suspended {
            Some(Inactive::Suspended)
        } else if self.0.archived {
            Some(Inactive::Archived)
        } else {
            None
        }
    }
}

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
    fn to_shared(self) -> shared::Standing<Inactive> {
        match self {
            Self::NoAccount => shared::Standing::NoAccount,
            Self::Suspended => shared::Standing::Inactive(Inactive::Suspended),
            Self::Archived => shared::Standing::Inactive(Inactive::Archived),
            Self::ActiveAfterGrace => shared::Standing::ActiveAfterGrace,
            Self::NotDue => shared::Standing::NotDue,
            Self::GraceNotSet => shared::Standing::GraceNotSet,
            Self::NoEndDate => shared::Standing::NoEndDate,
            Self::NoWorkEmail => shared::Standing::NoWorkEmail,
            Self::Ambiguous => shared::Standing::Ambiguous,
        }
    }
}

impl From<shared::Standing<Inactive>> for Standing {
    fn from(standing: shared::Standing<Inactive>) -> Self {
        match standing {
            shared::Standing::NoAccount => Self::NoAccount,
            shared::Standing::Inactive(Inactive::Suspended) => Self::Suspended,
            shared::Standing::Inactive(Inactive::Archived) => Self::Archived,
            shared::Standing::ActiveAfterGrace => Self::ActiveAfterGrace,
            shared::Standing::NotDue => Self::NotDue,
            shared::Standing::GraceNotSet => Self::GraceNotSet,
            shared::Standing::NoEndDate => Self::NoEndDate,
            shared::Standing::NoWorkEmail => Self::NoWorkEmail,
            shared::Standing::Ambiguous => Self::Ambiguous,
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

/// The rule over a complete user list and a complete roster, judged on `today`. The grace days
/// decide only an account that can still sign in after the end date: with them unset, such a
/// person is undecided, and every other person is judged as with any value.
pub fn evaluate<'a>(
    users: &'a [User],
    people: &'a [Person],
    grace: Option<u32>,
    today: NaiveDate,
) -> Leavers<'a> {
    let accounts: Vec<DirectoryAccount<'a>> = users.iter().map(DirectoryAccount).collect();
    let evaluation = shared::evaluate(&accounts, people, grace, today);
    Leavers {
        outcome: evaluation.outcome,
        leavers: evaluation
            .leavers
            .into_iter()
            .map(|leaver| Leaver {
                person: leaver.person,
                account: leaver.account.map(|found| found.0),
                standing: Standing::from(leaver.standing),
            })
            .collect(),
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<Outcome> {
    shared::judge_leavers(judged, LEAVERS_PARAMETERS.parameters)
}

fn leaver_fact(
    run: &Run<'_>,
    source: &str,
    grace: Option<u32>,
    today: NaiveDate,
    leaver: &shared::EvaluatedLeaver<'_, '_, DirectoryAccount<'_>, Inactive>,
) -> Observation {
    let person = leaver.person;
    let user = leaver.account.map(|found| found.0);
    let standing = Standing::from(leaver.standing);
    let name = person.work_email.as_deref().unwrap_or("no work email");
    let left = person.end_date.map_or_else(
        || "with no end date recorded".to_owned(),
        |end| format!("on {}", shared::day(end)),
    );
    // The work email already names the account, so only the account's own name is added.
    let account = user
        .and_then(|user| user.name.as_ref()?.full_name.as_deref())
        .filter(|full| !full.is_empty())
        .map_or_else(
            || "Their account".to_owned(),
            |full| format!("Their account ({full})"),
        );
    let (label, detail) = match standing {
        Standing::ActiveAfterGrace => (
            "Account still active",
            format!(
                "{name} left {left}. {account} in {} can still sign in {} days after the end date, past the {} grace days.",
                user.map_or("no unit reported", unit),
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
    let source = match user {
        Some(account) => format!(
            "{source} person {}; {SOURCE}, user {}",
            person.id, account.user_id
        ),
        None => format!("{source} person {}", person.id),
    };
    run.observation(leaver_key(standing, &person.id), label, detail, source)
}

/// The key of a person's observation. Every person sorts after the roster, the setting and the
/// summary, failures first, then the undecided, the people not due yet and those who pass.
pub fn leaver_key(standing: Standing, person: &str) -> String {
    shared::leaver_key(standing.to_shared().order(), person)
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
    facts.extend(roster.map(|recorded| shared::roster_fact(recorded, run.finished_at)));
    CheckResult::new(
        run.collection(LEAVERS_SUSPENDED, coverage),
        Outcome::InsufficientEvidence,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(shared::LeaverInputs::default()).unwrap_or_default())
    .with_settings(settings.clone())
}

/// The leaver rule over one reading and the latest roster an HR connector recorded for the
/// workspace, judged on the day the run finished with `settings`, which the result records with
/// what it judged. Each person who left is one observation, failures first. When the export of
/// every person would not fit, the most that fit are listed and one more observation counts the
/// rest; the summary counts every person.
pub fn leavers_result<'a>(
    run: &Run<'_>,
    reading: &Reading,
    roster: impl Into<crate::hr_roster::LatestRef<'a>>,
    settings: &Settings,
) -> CheckResult {
    let roster = roster.into();
    let single_roster = roster.single();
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
                single_roster,
                settings,
                not_judged_description,
            );
        }
    };
    let Some(recorded) = single_roster.filter(|recorded| recorded.roster.complete) else {
        let description = match roster {
            crate::hr_roster::LatestRef::Multiple(providers) => format!(
                "The accounts of the people who left could not be judged in Google Workspace {customer}: {}",
                crate::hr_roster::multiple_sources_detail(providers)
            ),
            _ => format!(
                "The accounts of the people who left could not be judged in Google Workspace {customer}: no people roster was read in full."
            ),
        };
        return not_judged(
            run,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            shared::missing_roster_gap(roster, run.finished_at),
            single_roster,
            settings,
            description,
        );
    };
    let source = shared::source_name(recorded.provider);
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
    let grace = shared::grace_days(settings);
    let today = run.finished_at.date_naive();
    let accounts: Vec<DirectoryAccount<'_>> = users.iter().map(DirectoryAccount).collect();
    let evaluation = shared::evaluate(&accounts, &recorded.roster.people, grace, today);
    let count = |standing: shared::Standing<Inactive>| evaluation.count(|found| found == standing);
    let total = evaluation.leavers.len();
    let undecided = evaluation.count(shared::Standing::undecided);
    let judged =
        evaluation.count(shared::Standing::passes) + count(shared::Standing::ActiveAfterGrace);
    let waiting = count(shared::Standing::GraceNotSet);
    // A person left undecided for want of the grace days was not judged: coverage is partial.
    let coverage = if waiting > 0 {
        Coverage::complete().and(true, CoverageReason::SettingNotSet)
    } else {
        Coverage::complete()
    };
    let blocking_settings: &[&str] = if waiting > 0 {
        &[LEAVER_GRACE_DAYS.key]
    } else {
        &[]
    };
    let mut facts = vec![
        shared::roster_fact(recorded, run.finished_at),
        run.observation(
            "summary".to_owned(),
            "People who left",
            format!(
                "{judged} of {total} people who left were judged. No account: {}. Suspended or archived account: {}. Account that can still sign in after the grace days: {}. Not due yet: {}. Undecided: {undecided}.",
                count(shared::Standing::NoAccount),
                count(shared::Standing::Inactive(Inactive::Suspended))
                    + count(shared::Standing::Inactive(Inactive::Archived)),
                count(shared::Standing::ActiveAfterGrace),
                count(shared::Standing::NotDue),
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
        facts.push(shared::nobody_left_fact(source, run.finished_at));
    }
    let description = format!(
        "Google Workspace accounts of the {total} people who left, from the {source} roster, in Google Workspace {customer}."
    );
    let inputs = serde_json::to_value(shared::LeaverInputs::of(&evaluation)).unwrap_or_default();
    shared::fit_within_export(run.workspace, total, |kept| {
        let mut observations = facts.clone();
        observations.extend(
            evaluation.leavers[..kept]
                .iter()
                .map(|leaver| leaver_fact(run, source, grace, today, leaver)),
        );
        if kept < total {
            observations.push(shared::unlisted_leavers_fact(
                total - kept,
                source,
                run.finished_at,
            ));
        }
        CheckResult::new(
            run.collection(LEAVERS_SUSPENDED, coverage.clone()),
            evaluation.outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings(blocking_settings.iter().copied())
        .with_judged(inputs.clone())
        .with_settings(settings.clone())
    })
}

#[cfg(test)]
mod tests;
