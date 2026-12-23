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
    test_settings::{
        Bounds, Control, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

pub const LEAVERS_SUSPENDED: RuleIdentity = RuleIdentity {
    id: "google-workspace.leavers-suspended",
    version: "google-workspace.leavers-suspended@2",
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-leavers-suspended",
    record_addressed: true,
    title: "Accounts of people who left are suspended",
    statement: "Every person the people roster records as having left has no Google Workspace account, or a suspended or archived one, once the operator's grace days after their end date have passed, judged against a complete people roster within the operator's maximum roster age.",
};

/// The first version of the leaver rule, whose records carry only `leaver_grace_days` and no
/// `max_roster_age_days` freshness gate. Kept replayable offline for historical checks.
pub const LEAVERS_SUSPENDED_V1: RuleIdentity = RuleIdentity {
    version: "google-workspace.leavers-suspended@1",
    statement: "Every person the people roster records as having left has no Google Workspace account, or a suspended or archived one, once the operator's grace days after their end date have passed.",
    ..LEAVERS_SUSPENDED
};

pub const LEAVERS_SUSPENDED_CATALOG: CatalogRule = CatalogRule {
    rule: LEAVERS_SUSPENDED,
    resource_scope: "Every person the latest people roster of the connected HR connector(s) records as having left, and the Google Workspace account whose primary email or alias is their work email.",
    how_to_fix: "Suspend or delete the Google Workspace account of each listed person as part of offboarding. When evidence is insufficient, connect an HR system such as Rippling, BambooHR, or Deel and run it until its roster is read in full and within Maximum people roster age, resolve any conflicting HR records across connected HR systems, record a work email and an end date for every person who left, set Leaver grace days and Maximum people roster age in this test's Settings section, and run the check again.",
    versions: &[
        RuleVersion {
            version: LEAVERS_SUSPENDED.version,
            checks: "Checks that every person who left the organization has no active Google Workspace account past grace days. Reads every tenant user and the latest complete people roster across connected HR connector(s), verifies that the newest complete roster is within the operator's maximum people roster age, and matches each leaver's work email against each account's primary email and aliases without regard to case. An account that can still sign in counts against the person once their end date plus the operator's grace days is before the day of the run; when nobody who left is due yet and there are no conflicting HR records, the result is not applicable.",
            passes_when: "The user list and the people roster were read in full, the roster is within Maximum people roster age, there are no conflicting HR records, and every person who left has no account or a suspended or archived one, or is not due yet, with at least one person judged.",
            fails_when: "The people roster is within Maximum people roster age and a person who left still has an account that can sign in after their end date plus the grace days.",
            insufficient_when: "The user list could not be read in full or is empty, no HR connector has recorded a roster, any connected HR connector's latest roster was not read in full, or the newest complete roster is older than Maximum people roster age. Also when Maximum people roster age is not set, when a person's records conflict across connected HR systems, or when a person who left has no work email recorded, or has an account that can still sign in after their end date while Leaver grace days is not set, their end date is not recorded, or their account is reached by more than one person on the roster, or their work email by more than one account.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: LEAVERS_SUSPENDED_V1.version,
            checks: "Reads every user of the tenant and the latest people roster an HR connector read, and matches each person the roster records as having left to the account whose primary email or one of whose aliases is their work email, without regard to case. An account that can still sign in counts against the person once their end date plus the operator's grace days is before the day of the run. When nobody who left is due yet, the result is not applicable.",
            passes_when: "The user list and the roster were read in full, and every person who left has no account or a suspended or archived one, or is not due yet, with at least one person judged.",
            fails_when: "A person who left still has an account that can sign in after their end date plus the grace days.",
            insufficient_when: "The user list could not be read in full or is empty, no HR connector has recorded a roster, or the latest roster was not read in full. Also when a person who left has no work email recorded, or has an account that can still sign in after their end date while Leaver grace days is not set, their end date is not recorded, or their account is reached by more than one person on the roster, or their work email by more than one account. An empty user list, and a person left undecided because Leaver grace days is not set, record coverage that is not complete.",
            ..RuleVersion::BASE
        },
    ],
};

/// The days after a person's end date that the account of someone who left may still sign in.
/// The research states no value for this exact parameter, so it has no default.
pub const LEAVER_GRACE_DAYS: Parameter = shared::grace_days_parameter(
    "The whole days after a person's end date that the account of someone who left may still sign in. 0 means the day after the end date.",
);

/// Maximum age in whole days of the latest complete HR people roster accepted to decide leavers.
/// No default is set until a product decision confirms one.
pub const MAX_ROSTER_AGE_DAYS: Parameter = shared::max_roster_age_days_parameter(
    "Whole days before a complete people roster is too old to judge leavers.",
);

/// Historical `@1` parameters kept so stored `@1` records continue to replay offline.
const LEAVERS_PARAMETERS_V1: &[Parameter] = &[LEAVER_GRACE_DAYS];

/// The settings of the current `@2` leaver test.
pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_SUSPENDED.id,
    parameters: &[LEAVER_GRACE_DAYS, MAX_ROSTER_AGE_DAYS],
};

/// Explicit parameter input metadata for `google-workspace.leavers-suspended` parameters whose
/// bounds extend [`ParameterInput::default_for`].
pub const LEAVERS_PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: LEAVERS_SUSPENDED.id,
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

/// The current `@2` leaver rule judge replaying recorded grace days and roster age limit.
pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: LEAVERS_SUSPENDED.id,
    rule_version: LEAVERS_SUSPENDED.version,
    judge: judge_leavers_v2,
};

/// Historical `@1` leaver rule judge kept so stored `@1` records continue to replay offline.
pub const LEAVERS_JUDGE_V1: Judge = Judge {
    rule_id: LEAVERS_SUSPENDED_V1.id,
    rule_version: LEAVERS_SUSPENDED_V1.version,
    judge: judge_leavers_v1,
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

fn judge_leavers_v1(judged: &Judged<'_>) -> Option<Outcome> {
    shared::judge_leavers(judged, LEAVERS_PARAMETERS_V1)
}

fn judge_leavers_v2(judged: &Judged<'_>) -> Option<Outcome> {
    shared::judge_leavers_v2(judged, LEAVERS_PARAMETERS.parameters)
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
    judged: shared::LeaverInputs,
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
    .with_judged(serde_json::to_value(judged).unwrap_or_default())
    .with_settings(settings.clone())
}

/// The leaver rule over one reading and the latest roster an HR connector (or composed set of
/// active HR connectors) recorded for the workspace, judged on the day the run finished with
/// `settings`, which the result records with what it judged. Each person who left is one
/// observation, failures first. When the export of every person and conflicting HR record would
/// not fit, the most that fit are listed and one more observation counts the rest; the summary
/// counts every person.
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
                shared::LeaverInputs::unevaluated(None),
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
            Coverage::interrupted(false, shared::missing_roster_reason(roster)),
            shared::missing_roster_gap(roster, run.finished_at),
            single_roster,
            shared::LeaverInputs::unevaluated(None),
            settings,
            description,
        );
    };
    let source = recorded.source_label();
    // An empty list is no evidence that a person has no account: nobody is judged.
    if users.is_empty() {
        return not_judged(
            run,
            Coverage::interrupted(false, CoverageReason::NotStated),
            run.observation(
                "evidence-gap-directory".to_owned(),
                "Evidence gap",
                format!(
                    "Google Workspace {customer} returned no users, so no person who left can be matched to an account. Check that the consenting account can read every user, reconnect Google Workspace and run the check again."
                ),
                "Open Compliance Google Workspace connection".to_owned(),
            ),
            Some(recorded),
            shared::LeaverInputs::unevaluated(None),
            settings,
            not_judged_description,
        );
    }
    if shared::roster_is_in_future(recorded.roster.as_of, run.finished_at) {
        let as_of_text = recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC");
        let finished_text = run.finished_at.format("%-d %b %Y, %H:%M UTC");
        return not_judged(
            run,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            run.observation(
                "evidence-gap-roster-clock".to_owned(),
                "Evidence gap",
                format!(
                    "The latest complete people roster from {source} reports an as-of timestamp ({as_of_text}) later than this run's finish time ({finished_text}), so its freshness cannot be trusted. Check system and connector clocks, run the connected HR connector again, then run this check again."
                ),
                "Open Compliance people roster".to_owned(),
            ),
            Some(recorded),
            shared::LeaverInputs::unevaluated(None),
            settings,
            format!(
                "The accounts of the people who left could not be judged in Google Workspace {customer}: the latest complete people roster from {source} (as of {as_of_text}) is timestamped later than this run finished ({finished_text})."
            ),
        );
    }
    let max_age_days = shared::max_roster_age_days(settings);
    if let Some(max_days) = max_age_days
        && shared::roster_is_stale(recorded.roster.as_of, run.finished_at, max_days)
    {
        let as_of_text = recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC");
        let day_word = if max_days == 1 { "day" } else { "days" };
        return not_judged(
            run,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            run.observation(
                "evidence-gap-roster-age".to_owned(),
                "Evidence gap",
                format!(
                    "The newest complete people roster from {source} as of {as_of_text} is older than the configured maximum people roster age of {max_days} {day_word}. Run the connected HR connector again to refresh the people roster, then run this check again."
                ),
                "Open Compliance people roster".to_owned(),
            ),
            Some(recorded),
            shared::LeaverInputs::unevaluated(Some(recorded.roster.as_of)),
            settings,
            format!(
                "The accounts of the people who left could not be judged in Google Workspace {customer}: the latest complete people roster from {source} (as of {as_of_text}) is older than the configured maximum age of {max_days} {day_word}."
            ),
        );
    }

    let grace = shared::grace_days(settings);
    let today = run.finished_at.date_naive();
    let accounts: Vec<DirectoryAccount<'_>> = users.iter().map(DirectoryAccount).collect();
    let evaluation = shared::evaluate_with_conflicts(
        &accounts,
        &recorded.roster.people,
        &recorded.roster.conflicts,
        grace,
        today,
    );
    let count = |standing: shared::Standing<Inactive>| evaluation.count(|found| found == standing);
    let total = evaluation.leavers.len();
    let undecided = evaluation.count(shared::Standing::undecided);
    let conflicts = recorded.roster.conflicts.len();
    let judged =
        evaluation.count(shared::Standing::passes) + count(shared::Standing::ActiveAfterGrace);
    let waiting = count(shared::Standing::GraceNotSet);

    let mut blocking_settings: Vec<&str> = Vec::new();
    if waiting > 0 {
        blocking_settings.push(LEAVER_GRACE_DAYS.key);
    }
    if max_age_days.is_none() {
        blocking_settings.push(MAX_ROSTER_AGE_DAYS.key);
    }
    let coverage = if !blocking_settings.is_empty() {
        Coverage::complete().and(true, CoverageReason::SettingNotSet)
    } else {
        Coverage::complete()
    };
    let outcome =
        if max_age_days.is_none() || (evaluation.outcome != Outcome::Failed && conflicts > 0) {
            Outcome::InsufficientEvidence
        } else {
            evaluation.outcome
        };

    let summary_detail = if conflicts == 0 {
        format!(
            "{judged} of {total} people who left were judged. No account: {}. Suspended or archived account: {}. Account that can still sign in after the grace days: {}. Not due yet: {}. Undecided: {undecided}.",
            count(shared::Standing::NoAccount),
            count(shared::Standing::Inactive(Inactive::Suspended))
                + count(shared::Standing::Inactive(Inactive::Archived)),
            count(shared::Standing::ActiveAfterGrace),
            count(shared::Standing::NotDue),
        )
    } else {
        format!(
            "{judged} of {total} people who left were judged. No account: {}. Suspended or archived account: {}. Account that can still sign in after the grace days: {}. Not due yet: {}. Undecided: {undecided}. Conflicting HR records: {conflicts}.",
            count(shared::Standing::NoAccount),
            count(shared::Standing::Inactive(Inactive::Suspended))
                + count(shared::Standing::Inactive(Inactive::Archived)),
            count(shared::Standing::ActiveAfterGrace),
            count(shared::Standing::NotDue),
        )
    };
    let mut facts = vec![
        shared::roster_fact(recorded, run.finished_at),
        run.observation(
            "summary".to_owned(),
            "People who left",
            summary_detail,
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
    if max_age_days.is_none() {
        facts.push(run.observation(
            "evidence-gap-max-roster-age".to_owned(),
            "Evidence gap",
            format!(
                "{} is not set, so the freshness of the {source} people roster (as of {}) cannot be verified. Set it on this test's page and run the check again.",
                MAX_ROSTER_AGE_DAYS.label,
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            ),
            "Open Compliance test settings".to_owned(),
        ));
    }
    if total == 0 && conflicts == 0 {
        facts.push(shared::nobody_left_fact(&source, run.finished_at));
    }
    let conflict_facts =
        crate::hr_roster::conflict_observations(&recorded.roster.conflicts, run.finished_at);
    let description = format!(
        "Google Workspace accounts of the {total} people who left, from the {source} roster, in Google Workspace {customer}."
    );
    let inputs = serde_json::to_value(shared::LeaverInputs::evaluated_v2(
        &evaluation,
        recorded.roster.as_of,
        conflicts,
    ))
    .unwrap_or_default();
    let failing_count = evaluation
        .leavers
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let listable_total = total + conflict_facts.len();
    let mut failures = super::Failures::new(undecided == 0 && conflicts == 0);
    for leaver in &evaluation.leavers {
        if leaver.standing == shared::Standing::ActiveAfterGrace {
            match leaver.account {
                Some(account) => failures.add(
                    "google-user",
                    &account.0.user_id,
                    account.0.primary_email.as_deref(),
                ),
                None => failures.invalidate(),
            }
        }
    }
    let result = shared::fit_within_export(run.workspace, listable_total, |kept| {
        let kept_failing = kept.min(failing_count);
        let kept_conflicts = (kept - kept_failing).min(conflict_facts.len());
        let kept_rest = kept - kept_failing - kept_conflicts;
        let kept_leavers = kept_failing + kept_rest;

        let mut observations = facts.clone();
        observations.extend(conflict_facts[..kept_conflicts].iter().cloned());
        if kept_conflicts < conflict_facts.len() {
            observations.push(shared::unlisted_conflicts_fact(
                conflict_facts.len() - kept_conflicts,
                run.finished_at,
            ));
        }
        observations.extend(evaluation.leavers[..kept_leavers].iter().map(|leaver| {
            let person_source = leaver.person.source_label(recorded.provider);
            leaver_fact(run, &person_source, grace, today, leaver)
        }));
        if kept_leavers < total {
            observations.push(shared::unlisted_leavers_fact(
                total - kept_leavers,
                &source,
                run.finished_at,
            ));
        }
        CheckResult::new(
            run.collection(LEAVERS_SUSPENDED, coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings(blocking_settings.iter().copied())
        .with_judged(inputs.clone())
        .with_settings(settings.clone())
    });
    failures.attach(run.workspace, result)
}

#[cfg(test)]
mod tests;
