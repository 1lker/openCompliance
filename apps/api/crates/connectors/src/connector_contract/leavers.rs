//! Shared HR-roster leaver evaluation, offline replay, roster observations, and portable export
//! trimming used by connector leaver rules (such as Google Workspace and Slack).
//!
//! Each connector supplies its accounts through [`Account`], builds connector-specific per-leaver
//! observations, and delegates email matching, grace-day evaluation, judged-input replay, roster
//! facts, and 64 KiB export fitting here so every connector judges leavers by the same rules.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use super::{
    CheckResult, CoverageReason, CoverageState, Observation, Outcome, Provider,
    portable::{self, Judged},
};
use crate::{
    hr_roster::{MatchKey, Person, PersonConflict, Recorded, Status},
    test_settings::{Kind, Parameter, Settings},
};

/// Setting key shared by every connector leaver rule.
pub const LEAVER_GRACE_DAYS_KEY: &str = "leaver_grace_days";

/// Setting key for the maximum age in days of a complete HR people roster.
pub const MAX_ROSTER_AGE_DAYS_KEY: &str = "max_roster_age_days";

/// Builds the `leaver_grace_days` test parameter with connector-specific wording. The research
/// states no value for this exact parameter, so it has no default.
pub const fn grace_days_parameter(description: &'static str) -> Parameter {
    Parameter {
        key: LEAVER_GRACE_DAYS_KEY,
        label: "Leaver grace days",
        description,
        kind: Kind::Days,
        default: None,
        valid_name: crate::test_settings::any_name,
        name_hint: "",
        ignore_case: false,
    }
}

/// Builds the `max_roster_age_days` test parameter with connector-specific wording. No product
/// default is confirmed, so `default` is `None`.
pub const fn max_roster_age_days_parameter(description: &'static str) -> Parameter {
    Parameter {
        key: MAX_ROSTER_AGE_DAYS_KEY,
        label: "Maximum people roster age",
        description,
        kind: Kind::Days,
        default: None,
        valid_name: crate::test_settings::valid_positive_days,
        name_hint: "",
        ignore_case: false,
    }
}

/// One connector account matched against the HR people roster.
pub trait Account {
    /// Connector-specific inactive state that satisfies the leaver rule (for example suspended or
    /// archived in Google Workspace, or deactivated in Slack).
    type Inactive: Copy;

    /// Stable provider identifier used to detect when more than one person on the roster reaches
    /// the same account.
    fn id(&self) -> &str;

    /// Every email address that reaches this account (primary email and any aliases).
    fn emails(&self) -> impl Iterator<Item = &str>;

    /// `Some` when the account cannot sign in, `None` while it is still active.
    fn inactive(&self) -> Option<Self::Inactive>;
}

/// What the leaver rule established for one person the roster records as having left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing<I> {
    /// No account in the connector has the person's work email.
    NoAccount,
    /// The matched account is inactive (`I` names the connector-specific inactive state).
    Inactive(I),
    /// The account is still active after the end date plus the grace days.
    ActiveAfterGrace,
    /// The account is still active, and the end date plus the grace days has not passed, or the
    /// end date itself has not.
    NotDue,
    /// The account is still active after the end date and the grace days are not set.
    GraceNotSet,
    /// The account is still active and the roster records no end date.
    NoEndDate,
    /// The roster records no work email, so no account can be matched to the person.
    NoWorkEmail,
    /// More than one account holds the work email, or more than one person on the roster reaches
    /// the account.
    Ambiguous,
}

impl<I> Standing<I> {
    pub fn passes(self) -> bool {
        matches!(self, Self::NoAccount | Self::Inactive(_))
    }

    pub fn undecided(self) -> bool {
        matches!(
            self,
            Self::GraceNotSet | Self::NoEndDate | Self::NoWorkEmail | Self::Ambiguous
        )
    }

    /// Where the record lists a person: failures first, then the undecided, then the rest.
    pub fn order(self) -> u8 {
        match self {
            Self::ActiveAfterGrace => 0,
            Self::GraceNotSet | Self::NoEndDate | Self::NoWorkEmail | Self::Ambiguous => 1,
            Self::NotDue => 2,
            Self::NoAccount | Self::Inactive(_) => 3,
        }
    }
}

/// One person who left, the matched account and what the rule established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedLeaver<'p, 'a, A, I> {
    pub person: &'p Person,
    pub account: Option<&'a A>,
    pub standing: Standing<I>,
}

/// Evaluation of every person who left against one connector's accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation<'p, 'a, A, I> {
    pub outcome: Outcome,
    /// Every person who left, failures first, then the undecided, then the rest.
    pub leavers: Vec<EvaluatedLeaver<'p, 'a, A, I>>,
}

impl<A, I: Copy> Evaluation<'_, '_, A, I> {
    pub fn count(&self, test: impl Fn(Standing<I>) -> bool) -> usize {
        self.leavers
            .iter()
            .filter(|leaver| test(leaver.standing))
            .count()
    }
}

/// Normalizes an email address for case- and whitespace-insensitive matching.
pub fn normalize_email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// Whether `end` plus `grace` days is before `today`. A sum past the last date the calendar holds
/// never is.
fn due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

/// What the rule establishes for a person who left whose account is still active, from their end
/// date and the grace days. With the grace days unset, a person whose end date itself has not
/// passed is not due with any value, and anyone else waits for the setting.
fn still_active<I>(end: Option<NaiveDate>, grace: Option<u32>, today: NaiveDate) -> Standing<I> {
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
fn verdict<I>(standings: impl IntoIterator<Item = Standing<I>>) -> Outcome {
    let (mut failed, mut undecided, mut passed) = (false, false, false);
    for standing in standings {
        match standing {
            Standing::ActiveAfterGrace => failed = true,
            Standing::GraceNotSet
            | Standing::NoEndDate
            | Standing::NoWorkEmail
            | Standing::Ambiguous => undecided = true,
            Standing::NoAccount | Standing::Inactive(_) => passed = true,
            Standing::NotDue => {}
        }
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

/// The rule over a complete connector account list and a complete roster, judged on `today`. The
/// grace days decide only an account that is still active after the end date: with them unset,
/// such a person is undecided, and every other person is judged as with any value.
pub fn evaluate<'p, 'a, A: Account>(
    accounts: &'a [A],
    people: &'p [Person],
    grace: Option<u32>,
    today: NaiveDate,
) -> Evaluation<'p, 'a, A, A::Inactive> {
    evaluate_with_conflicts(accounts, people, &[], grace, today)
}

/// [`evaluate`], also accounting for conflicting HR records omitted from `people` so an active
/// aliased account shared between a leaver and a conflicting person is judged
/// [`Standing::Ambiguous`] instead of falsely failing as an active leaver account.
pub fn evaluate_with_conflicts<'p, 'a, A: Account>(
    accounts: &'a [A],
    people: &'p [Person],
    conflicts: &[PersonConflict],
    grace: Option<u32>,
    today: NaiveDate,
) -> Evaluation<'p, 'a, A, A::Inactive> {
    let mut by_email: BTreeMap<String, Vec<&'a A>> = BTreeMap::new();
    for account in accounts {
        let addresses: BTreeSet<String> = account
            .emails()
            .map(normalize_email)
            .filter(|address| !address.is_empty())
            .collect();
        for address in addresses {
            by_email.entry(address).or_default().push(account);
        }
    }
    // How many people of the roster reach each account, through any of its addresses.
    let mut holders: BTreeMap<&'a str, usize> = BTreeMap::new();
    for person in people {
        if let Some(key) = person.key(MatchKey::WorkEmail)
            && let Some(&[account]) = by_email.get(&key).map(Vec::as_slice)
        {
            *holders.entry(account.id()).or_default() += 1;
        }
    }
    // Each conflicting HR record omitted from `people` still claims its work email for collision
    // detection, deduplicated per normalized conflict email.
    let conflict_emails: BTreeSet<String> = conflicts
        .iter()
        .map(|conflict| normalize_email(&conflict.work_email))
        .filter(|email| !email.is_empty())
        .collect();
    for email in conflict_emails {
        if let Some(matched) = by_email.get(&email) {
            for account in matched {
                *holders.entry(account.id()).or_default() += 1;
            }
        }
    }
    let mut leavers: Vec<EvaluatedLeaver<'p, 'a, A, A::Inactive>> = people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .map(|person| {
            let Some(key) = person.key(MatchKey::WorkEmail) else {
                return EvaluatedLeaver {
                    person,
                    account: None,
                    standing: Standing::NoWorkEmail,
                };
            };
            let account = match by_email.get(&key).map(Vec::as_slice).unwrap_or_default() {
                [] => None,
                [account] => Some(*account),
                _ => {
                    return EvaluatedLeaver {
                        person,
                        account: None,
                        standing: Standing::Ambiguous,
                    };
                }
            };
            let standing = match account {
                None => Standing::NoAccount,
                Some(account) => match account.inactive() {
                    Some(inactive) => Standing::Inactive(inactive),
                    None if holders.get(account.id()).copied().unwrap_or(0) > 1 => {
                        Standing::Ambiguous
                    }
                    None => still_active(person.end_date, grace, today),
                },
            };
            EvaluatedLeaver {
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
    Evaluation { outcome, leavers }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// What a leaver rule judged, in the shape replay judges again with the recorded settings: the
/// people whom no grace days decide, counted, the end dates of those whose account is still
/// active, and for `@2` rules the complete roster's `as_of` timestamp and whether leaver
/// evaluation ran.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaverInputs {
    /// People who left with no account, or an inactive one.
    passed: usize,
    /// People who left that no grace days decide: no work email, no end date, an account that
    /// is not theirs alone, or conflicting records across connected HR sources.
    undecided: usize,
    /// The people who left whose account is still active, counted by their end date.
    still_active: BTreeMap<NaiveDate, usize>,
    /// Oldest `as_of` of the complete HR people roster judged by `@2` rules. Omitted on `@1`
    /// records and whenever no complete roster was available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roster_as_of: Option<DateTime<Utc>>,
    /// Whether `@2` evaluated the complete roster against connector accounts (`false` when skipped
    /// because the roster was missing, incomplete, or stale). Omitted on `@1` records.
    #[serde(default, skip_serializing_if = "is_false")]
    evaluated: bool,
}

impl LeaverInputs {
    pub fn of<A, I>(evaluation: &Evaluation<'_, '_, A, I>) -> Self {
        Self::of_with_conflicts(evaluation, 0)
    }

    pub fn of_with_conflicts<A, I>(
        evaluation: &Evaluation<'_, '_, A, I>,
        conflicts: usize,
    ) -> Self {
        let mut inputs = Self {
            undecided: conflicts,
            ..Self::default()
        };
        for leaver in &evaluation.leavers {
            match leaver.standing {
                Standing::NoAccount | Standing::Inactive(_) => {
                    inputs.passed = inputs.passed.saturating_add(1);
                }
                Standing::NoWorkEmail | Standing::Ambiguous | Standing::NoEndDate => {
                    inputs.undecided = inputs.undecided.saturating_add(1);
                }
                Standing::ActiveAfterGrace | Standing::NotDue | Standing::GraceNotSet => {
                    if let Some(end) = leaver.person.end_date {
                        let entry = inputs.still_active.entry(end).or_default();
                        *entry = entry.saturating_add(1);
                    }
                }
            }
        }
        inputs
    }

    /// `@2` judged inputs when leaver evaluation did not run (missing/incomplete directory or HR
    /// roster, or complete HR roster rejected as stale).
    pub fn unevaluated(roster_as_of: Option<DateTime<Utc>>) -> Self {
        Self {
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::new(),
            roster_as_of,
            evaluated: false,
        }
    }

    /// `@2` judged inputs when leaver evaluation ran against a complete HR roster as of
    /// `roster_as_of`.
    pub fn evaluated_v2<A, I>(
        evaluation: &Evaluation<'_, '_, A, I>,
        roster_as_of: DateTime<Utc>,
        conflicts: usize,
    ) -> Self {
        let mut inputs = Self::of_with_conflicts(evaluation, conflicts);
        inputs.roster_as_of = Some(roster_as_of);
        inputs.evaluated = true;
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
        let passed = (self.passed > 0).then_some(Standing::<()>::NoAccount);
        let undecided = (self.undecided > 0).then_some(Standing::<()>::NoEndDate);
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
pub fn grace_days(settings: &Settings) -> Option<u32> {
    settings.days(LEAVER_GRACE_DAYS_KEY).map(u32::from)
}

/// The maximum HR roster age in days a record was judged with, `None` while unset.
pub fn max_roster_age_days(settings: &Settings) -> Option<u32> {
    settings.days(MAX_ROSTER_AGE_DAYS_KEY).map(u32::from)
}

/// Whether a complete HR roster read at `as_of` is older than `max_days` when judged at
/// `finished_at`.
pub fn roster_is_stale(as_of: DateTime<Utc>, finished_at: DateTime<Utc>, max_days: u32) -> bool {
    chrono::TimeDelta::try_days(i64::from(max_days))
        .is_some_and(|limit| finished_at.signed_duration_since(as_of) > limit)
}

/// Whether a complete HR roster's `as_of` timestamp is later than the check run's `finished_at`.
pub fn roster_is_in_future(as_of: DateTime<Utc>, finished_at: DateTime<Utc>) -> bool {
    as_of > finished_at
}

/// Replays a `@1` recorded leaver check against its recorded `parameters`, settings, and judged
/// inputs. Rejects `@2`-only fields (`rosterAsOf`, `evaluated`).
pub fn judge_leavers(judged: &Judged<'_>, parameters: &[Parameter]) -> Option<Outcome> {
    if !judged.settings.conforms(parameters) {
        return None;
    }
    if judged
        .judged
        .as_object()
        .is_none_or(|obj| obj.contains_key("rosterAsOf") || obj.contains_key("evaluated"))
    {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)
        .filter(|inputs| inputs.roster_as_of.is_none() && !inputs.evaluated)?;
    Some(inputs.outcome(
        grace_days(&judged.settings),
        judged.finished_at.date_naive(),
    ))
}

/// Replays a `@2` recorded leaver check (including `max_roster_age_days` freshness) against its
/// recorded `parameters`, settings, and judged inputs.
pub fn judge_leavers_v2(judged: &Judged<'_>, parameters: &[Parameter]) -> Option<Outcome> {
    if !judged.settings.conforms(parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)?;
    let coverage = judged.coverage_state();
    match inputs.roster_as_of {
        None => {
            if coverage == Some(CoverageState::Complete)
                || inputs.evaluated
                || inputs.passed != 0
                || inputs.undecided != 0
                || !inputs.still_active.is_empty()
            {
                return None;
            }
            Some(Outcome::InsufficientEvidence)
        }
        Some(as_of) => {
            if roster_is_in_future(as_of, judged.finished_at) {
                return None;
            }
            match max_roster_age_days(&judged.settings) {
                None => {
                    if coverage == Some(CoverageState::Complete) || !inputs.evaluated {
                        return None;
                    }
                    Some(Outcome::InsufficientEvidence)
                }
                Some(max_days) if roster_is_stale(as_of, judged.finished_at, max_days) => {
                    if coverage == Some(CoverageState::Complete)
                        || inputs.evaluated
                        || inputs.passed != 0
                        || inputs.undecided != 0
                        || !inputs.still_active.is_empty()
                    {
                        return None;
                    }
                    Some(Outcome::InsufficientEvidence)
                }
                Some(_) => {
                    if !inputs.evaluated {
                        return None;
                    }
                    Some(inputs.outcome(
                        grace_days(&judged.settings),
                        judged.finished_at.date_naive(),
                    ))
                }
            }
        }
    }
}

/// The HR system a roster came from, as operators name it.
pub fn source_name(provider: Provider) -> &'static str {
    crate::hr_roster::source_name(provider)
}

/// Formats a calendar date in plain English for leaver observations.
pub fn day(value: NaiveDate) -> String {
    value.format("%-d %b %Y").to_string()
}

/// The key of a person's observation. Every person sorts after the plan, roster, setting and
/// summary, failures first, then the undecided, the people not due yet and those who pass.
pub fn leaver_key(order: u8, person: &str) -> String {
    format!("who-left-{order}-{person}")
}

/// The roster a result was judged against: where it came from and when it was read.
pub fn roster_fact(recorded: &Recorded, observed_at: DateTime<Utc>) -> Observation {
    let source = recorded.source_label();
    let leavers = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .count();
    let detail = if recorded.roster.complete {
        if recorded.roster.conflicts.is_empty() {
            format!(
                "Read from {source} on {}: {} people, {leavers} of them recorded as having left.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
            )
        } else {
            let conflicts = recorded.roster.conflicts.len();
            format!(
                "Read from {source} on {}: {} people, {leavers} of them recorded as having left, and {conflicts} conflicting HR {}.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
                if conflicts == 1 { "record" } else { "records" },
            )
        }
    } else if recorded.roster.sources.len() >= 2 {
        let incomplete = crate::hr_roster::format_provider_names(&recorded.incomplete_providers());
        format!(
            "Read from {source} on {}, not in full (incomplete: {incomplete}).",
            recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
        )
    } else {
        format!(
            "Read from {source} on {}, not in full.",
            recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
        )
    };
    Observation {
        key: "roster".to_owned(),
        label: "People roster".to_owned(),
        detail,
        source: format!("{source} people roster"),
        observed_at,
    }
}

/// Why a leaver test could not use a complete people roster. No roster at all is
/// [`CoverageReason::NoPeopleRoster`], which is not a connection gap: the connector read its own
/// source, and the next step is to connect an HR system. A roster that was read only in part, or
/// conflicting rosters, stay [`CoverageReason::SourceUnavailable`].
pub const fn roster_gap_reason(any_roster_recorded: bool) -> CoverageReason {
    if any_roster_recorded {
        CoverageReason::SourceUnavailable
    } else {
        CoverageReason::NoPeopleRoster
    }
}

/// [`roster_gap_reason`] for the latest roster state of the workspace.
pub fn missing_roster_reason<'a>(
    roster: impl Into<crate::hr_roster::LatestRef<'a>>,
) -> CoverageReason {
    roster_gap_reason(!matches!(roster.into(), crate::hr_roster::LatestRef::None))
}

/// The evidence-gap observation when no HR connector has recorded a complete people roster, or
/// when a legacy pre-IAN-593 multi-source conflict was passed.
pub fn missing_roster_gap<'a>(
    roster: impl Into<crate::hr_roster::LatestRef<'a>>,
    observed_at: DateTime<Utc>,
) -> Observation {
    let detail = match roster.into() {
        crate::hr_roster::LatestRef::None => "No HR connector has read a people roster for this workspace yet. Connect an HR system such as Rippling, run it, and run this check again.".to_owned(),
        crate::hr_roster::LatestRef::One(recorded) => {
            crate::hr_roster::incomplete_roster_detail(recorded)
        }
        crate::hr_roster::LatestRef::Multiple(providers) => {
            crate::hr_roster::multiple_sources_detail(providers)
        }
    };
    Observation {
        key: "evidence-gap-roster".to_owned(),
        label: "Evidence gap".to_owned(),
        detail,
        source: "Open Compliance people roster".to_owned(),
        observed_at,
    }
}

/// Observation recorded when a complete HR roster lists nobody who has left.
pub fn nobody_left_fact(source: &str, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: "summary-nobody-left".to_owned(),
        label: "Nothing to check".to_owned(),
        detail: format!("The {source} roster records nobody who has left."),
        source: format!("{source} people roster"),
        observed_at,
    }
}

/// Observation counting conflicting HR records omitted from individual observations so the record
/// fits one export.
pub fn unlisted_conflicts_fact(unlisted: usize, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: "unlisted-conflicts".to_owned(),
        label: "Not listed".to_owned(),
        detail: format!(
            "{unlisted} more conflicting HR {} counted in the summary and not listed here, so that the record fits in one export.",
            if unlisted == 1 {
                "record is"
            } else {
                "records are"
            },
        ),
        source: "Open Compliance people roster".to_owned(),
        observed_at,
    }
}

/// Observation counting leavers omitted from individual observations so the record fits one export.
pub fn unlisted_leavers_fact(
    unlisted: usize,
    source: &str,
    observed_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: "unlisted-leavers".to_owned(),
        label: "Not listed".to_owned(),
        detail: format!(
            "{unlisted} more people who left are counted in the summary and not listed here, so that the record fits in one export."
        ),
        source: format!("{source} people roster"),
        observed_at,
    }
}

/// Returns the largest prefix of `total` leaver observations whose [`CheckResult`] fits in one
/// portable export for `workspace`.
pub fn fit_within_export(
    workspace: &str,
    total: usize,
    keeping: impl Fn(usize) -> CheckResult,
) -> CheckResult {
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
