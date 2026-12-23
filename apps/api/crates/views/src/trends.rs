//! The Trends report (`GET /api/workspace/trends` and its PDF): how the workspace's tests and its
//! active frameworks stood over a period, for a management review (ISO/IEC 27001 clause 9.3).
//!
//! Everything is read from what was recorded at the time; nothing is estimated and no snapshot is
//! kept. The period is cut into steps (days, weeks or months), and in each step:
//! - A test that ran has the worst result across the latest run on each of its targets by the end
//!   of the step, as the Tests page reads it. A test that ran before but not in the step has **no
//!   result** there, and a step in which nothing ran is a gap (`collected` is false); neither is
//!   ever a pass. The tests are the ones the workspace follows today and its custom tests, each
//!   counted from its first recorded run, also when that was before the period.
//! - A framework has the requirements met out of those that apply at the end of the step's last
//!   day, by the one readiness rule (`framework_packs::readiness`) and the records made by then.
//!   It has no figure while it was not active, and none for a past day on which one of its tests
//!   counted a result that has been deleted since ([`packs_missing_results`]): without that result
//!   the figure can read too low, and too high where it was a failure.
//!
//! Three things of the past can't be read any more, and the screen and the PDF say so: an evidence
//! document or an attached result deleted under the retention rules no longer counts on any day,
//! a disconnection that ended before reconnections were recorded is not known, and which tests
//! the workspace followed on a past day is not recorded, so today's choice counts throughout.
//! There is no figure across frameworks and none for the workspace.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, Datelike, Days, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::{CheckStatus, PASS_COUNTS_DAYS, result_counts_at},
    config::DueSoonWindow,
    connector_contract::Provider,
    control_register::evidence_schedule::unread_github_window,
    errors::{database_unavailable, invalid},
    framework_packs::{
        Origin,
        families::{family_of, framework_key},
        readiness::{ReadinessFigure, RecordedPack, RecordedTest, figures_on, packs_reading},
    },
    test_catalog::{SHIPPED, direct, find},
};

mod report;

/// Days the report covers when the request names no period.
const DEFAULT_PERIOD_DAYS: u64 = 90;
/// The longest period one report covers: two years, one of them a leap year.
const PERIOD_MAX_DAYS: i64 = 731;
/// The longest period shown day by day.
const DAILY_MAX_DAYS: i64 = 31;
/// The longest period shown week by week: half a year.
const WEEKLY_MAX_DAYS: i64 = 184;
/// Days in one weekly step.
const WEEK_DAYS: u64 = 7;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrendsQuery {
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
}

/// How long one step of the period is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TrendStep)]
enum Step {
    Day,
    Week,
    Month,
}

/// One step of the period, both days counted (UTC). The first and the last may be shorter than
/// the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TrendSpan)]
struct Span {
    from: NaiveDate,
    to: NaiveDate,
    /// Whether the step has all its days behind it. A step cut short by the period's edge, or
    /// that ends today, leaves out tests that have not run in it yet, so its counts are not
    /// compared with a whole step's.
    whole: bool,
}

/// How many tests had each result in one step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TrendTestCounts)]
struct TestCounts {
    /// Whether any of the tests ran in the step. When false, the step is a gap.
    collected: bool,
    failed: i64,
    insufficient_evidence: i64,
    passed: i64,
    /// Tests that had run before and did not run in the step, or whose pass no longer counted at
    /// its end: its source was disconnected or turned off, or it was older than 8 days.
    no_result: i64,
}

/// One connector's tests over the period.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TrendConnector)]
struct ConnectorTrend {
    /// The connector the tests read; null for the workspace's custom tests.
    #[schema(required = true)]
    provider: Option<Provider>,
    /// One entry per step.
    tests: Vec<TestCounts>,
}

/// The requirements a framework met at the end of one step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TrendRequirementCount)]
struct RequirementCount {
    met: i64,
    /// Requirements that applied then.
    applicable: i64,
}

/// One active framework over the period.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TrendFramework)]
struct FrameworkTrend {
    origin: Origin,
    /// The framework's identifier; a framework shipped in parts (SOC 2) is listed once, under its
    /// family's.
    framework: String,
    edition: String,
    name: String,
    /// The identifiers of its active packs: one, or the active parts of a framework shipped in
    /// parts, whose figures are added up.
    parts: Vec<String>,
    /// The first day of its current stretch of being active.
    active_since: NaiveDate,
    /// One entry per step; null while the framework was not active, and where results that counted
    /// then have been deleted.
    requirements: Vec<Option<RequirementCount>>,
    /// The tests that support the framework, one entry per step. Empty when no test that ran in
    /// or before the period supports it.
    tests: Vec<TestCounts>,
}

/// How the workspace's tests and active frameworks stood over a period, from what was recorded.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Trends {
    access: Member,
    from: NaiveDate,
    to: NaiveDate,
    step: Step,
    /// The steps of the period, oldest first. Every list of figures has one entry per step.
    steps: Vec<Span>,
    /// The day of the first test result the workspace still has; null before any.
    #[schema(required = true)]
    first_result_on: Option<NaiveDate>,
    /// Every test together, one entry per step.
    tests: Vec<TestCounts>,
    connectors: Vec<ConnectorTrend>,
    frameworks: Vec<FrameworkTrend>,
}

/// The start of the day after `day`: records made before it were made by the end of `day`.
fn day_after(day: NaiveDate) -> Option<DateTime<Utc>> {
    day.checked_add_days(Days::new(1))
        .map(|next| next.and_time(NaiveTime::MIN).and_utc())
}

/// The period the request asks for, ending today at the latest.
fn period(query: &TrendsQuery, today: NaiveDate) -> Option<(NaiveDate, NaiveDate)> {
    let to = query.to.unwrap_or(today);
    let from = match query.from {
        Some(from) => from,
        None => to.checked_sub_days(Days::new(DEFAULT_PERIOD_DAYS - 1))?,
    };
    (from <= to && to <= today && (to - from).num_days() < PERIOD_MAX_DAYS).then_some((from, to))
}

/// Cuts the period into steps: days, weeks counted back from its last day, or calendar months.
fn steps(from: NaiveDate, to: NaiveDate, today: NaiveDate) -> (Step, Vec<Span>) {
    let days = (to - from).num_days() + 1;
    let step = if days <= DAILY_MAX_DAYS {
        Step::Day
    } else if days <= WEEKLY_MAX_DAYS {
        Step::Week
    } else {
        Step::Month
    };
    let mut spans = Vec::new();
    let mut end = to;
    loop {
        let start = match step {
            Step::Day => Some(end),
            Step::Week => end.checked_sub_days(Days::new(WEEK_DAYS - 1)),
            Step::Month => end.with_day(1),
        }
        .unwrap_or(from)
        .max(from);
        spans.push(Span {
            from: start,
            to: end,
            whole: match step {
                Step::Day => end < today,
                Step::Week => {
                    end < today && start.checked_add_days(Days::new(WEEK_DAYS - 1)) == Some(end)
                }
                Step::Month => {
                    end < today
                        && start.day() == 1
                        && end.succ_opt().is_some_and(|next| next.day() == 1)
                }
            },
        });
        match start.pred_opt().filter(|_| start > from) {
            Some(before) => end = before,
            None => break,
        }
    }
    spans.reverse();
    (step, spans)
}

/// The latest run of a test on one target within a step, or before the period (`step` 0).
#[derive(Clone, Debug, FromRow)]
struct RunRow {
    /// 1 for the first step of the period; 0 for the latest run before it.
    step: i32,
    kind: String,
    provider: Option<String>,
    rule_id: String,
    target_id: String,
    check_id: Option<String>,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    /// The position of the first step at whose end the run, a pass, no longer counted.
    #[sqlx(skip)]
    lapsed_in: Option<usize>,
}

impl RunRow {
    /// Whether the run still counted at the end of the step at `position`.
    fn counts_in(&self, position: usize) -> bool {
        self.lapsed_in.is_none_or(|lapsed| position < lapsed)
    }
}

/// A connector's run, which also decides whether a control's own test held.
const CONNECTOR_RUN: &str = "connector";
/// A run of a custom test on connected data: the same, listed with the custom tests.
const CUSTOM_RUN: &str = "custom";
/// A custom test's result a script pushed.
const PUSHED_RUN: &str = "pushed";
/// A scheduled run of the GitHub change approval test, which the Tests page reads in place of its
/// results per pull request.
const SCHEDULE_RUN: &str = "schedule";

/// The latest run per test and target in every step, and the latest before the period, oldest
/// step first. `starts` holds the first moment of each step and `end` the first after the period.
async fn runs(
    connection: &mut PgConnection,
    workspace: &str,
    starts: &[DateTime<Utc>],
    end: DateTime<Utc>,
) -> Result<Vec<RunRow>, sqlx::Error> {
    sqlx::query_as(
        // The runs are sorted on as little as possible, byte by byte: there can be a million.
        r#"WITH recorded AS (
             SELECT $5 AS kind, record.provider, record.rule_id, record.target_id, record.check_id,
                    checks.status AS result, checks.checked_at
             FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND checks.checked_at < $3
               AND checks.tombstoned_at IS NULL AND record.target_id NOT LIKE 'prowler:%'
             UNION ALL
             SELECT $6, NULL, reported.rule_id, reported.subject, reported.check_id,
                    checks.status, checks.checked_at
             FROM custom_rule_results reported
             JOIN checks ON (checks.workspace_id, checks.id) = (reported.workspace_id, reported.check_id)
             WHERE reported.workspace_id = $1 AND checks.checked_at < $3
               AND checks.tombstoned_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM connector_check_records record
                               WHERE (record.workspace_id, record.check_id)
                                   = (reported.workspace_id, reported.check_id))
             UNION ALL
             SELECT $7, 'github', $8, run.repository_id::text, NULL, run.outcome, run.recorded_at
             FROM github_scheduled_check_runs run
             WHERE run.workspace_id = $1 AND run.recorded_at < $3
         ), latest AS (
             SELECT DISTINCT ON (step, kind COLLATE "C", provider COLLATE "C", rule_id COLLATE "C",
                                 target_id COLLATE "C")
                    width_bucket(checked_at, $2) AS step, recorded.*
             FROM recorded
             ORDER BY step, kind COLLATE "C", provider COLLATE "C", rule_id COLLATE "C",
                      target_id COLLATE "C", checked_at DESC, check_id COLLATE "C" DESC
         )
         SELECT latest.step,
                CASE WHEN latest.kind = $5 AND EXISTS (
                         SELECT 1 FROM custom_rule_results custom
                         WHERE (custom.workspace_id, custom.check_id) = ($1, latest.check_id))
                     THEN $4 ELSE latest.kind END AS kind,
                latest.provider, latest.rule_id, latest.target_id, latest.check_id,
                latest.result, latest.checked_at
         FROM latest
         ORDER BY latest.step"#,
    )
    .bind(workspace)
    .bind(starts)
    .bind(end)
    .bind(CUSTOM_RUN)
    .bind(CONNECTOR_RUN)
    .bind(PUSHED_RUN)
    .bind(SCHEDULE_RUN)
    .bind(PULL_REQUESTS)
    .fetch_all(connection)
    .await
}

/// The day of the earliest result the workspace still has among the runs the report reads.
async fn first_result_on(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<NaiveDate>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT (least(
             (SELECT min(checks.checked_at) FROM checks
              WHERE checks.workspace_id = $1 AND checks.tombstoned_at IS NULL
                AND (EXISTS (SELECT 1 FROM connector_check_records record
                             WHERE (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
                               AND record.target_id NOT LIKE 'prowler:%')
                     OR EXISTS (SELECT 1 FROM custom_rule_results reported
                                WHERE (reported.workspace_id, reported.check_id)
                                    = (checks.workspace_id, checks.id)))),
             (SELECT min(run.recorded_at) FROM github_scheduled_check_runs run
              WHERE run.workspace_id = $1)) AT TIME ZONE 'UTC')::date",
    )
    .bind(workspace)
    .fetch_one(connection)
    .await
}

/// How bad a result is: the worst target decides a test.
fn severity(result: CheckStatus) -> u8 {
    match result {
        CheckStatus::Failed => 3,
        CheckStatus::InsufficientEvidence => 2,
        CheckStatus::Passed => 1,
        CheckStatus::NotApplicable => 0,
    }
}

/// What a run read: the kind of run and the target's identifier.
type Target<'a> = (&'a str, &'a str);

/// A test the report counts: its connector (none for a custom test) and its rule.
type TestKey = (Option<Provider>, String);

/// Each counted test's result per step: `None` before its first run and where it was not
/// applicable, otherwise its result or none.
type TestHistory = BTreeMap<TestKey, Vec<Option<StepResult>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepResult {
    Ran(CheckStatus),
    /// It ran in the step, and no pass of it still counted at its end.
    Lapsed,
    NoResult,
}

fn key(row: &RunRow) -> Option<TestKey> {
    match row.kind.as_str() {
        CUSTOM_RUN | PUSHED_RUN => Some((None, row.rule_id.clone())),
        _ => row
            .provider
            .as_deref()
            .and_then(Provider::parse)
            .map(|provider| (Some(provider), row.rule_id.clone())),
    }
}

/// Folds the runs into each test's result per step. In a step the test ran in, its result is the
/// worst across the latest run on every target by then, as the Tests page reads it: a target that
/// was not read in the step keeps its last result, so a standing failure is never shown as a pass.
/// A pass that no longer counted at the step's end (`RunRow::lapsed_in`) is no result.
/// `retired` gives the moment a custom test was retired: from the step it falls in, a missing run
/// is no longer a missing result.
fn history(
    rows: &[RunRow],
    ends: &[DateTime<Utc>],
    counted: impl Fn(&RunRow) -> bool,
    retired: &HashMap<String, DateTime<Utc>>,
    accounts: &[AwsAccount],
) -> TestHistory {
    // Per test: the latest result on each target in each step, with the time before the period
    // first.
    let mut runs: BTreeMap<TestKey, Vec<Vec<(Target<'_>, &RunRow)>>> = BTreeMap::new();
    for row in rows.iter().filter(|row| counted(row)) {
        let (Some(key), Ok(step)) = (key(row), usize::try_from(row.step)) else {
            continue;
        };
        let steps = runs
            .entry(key)
            .or_insert_with(|| vec![Vec::new(); ends.len() + 1]);
        if let Some(step) = steps.get_mut(step) {
            step.push(((row.kind.as_str(), row.target_id.as_str()), row));
        }
    }
    runs.into_iter()
        .map(|((provider, rule), steps)| {
            let retired_at = retired.get(&rule).filter(|_| provider.is_none());
            let mut steps = steps.into_iter();
            let accounts = if provider == Some(Provider::Aws) {
                accounts
            } else {
                &[]
            };
            let mut standing: HashMap<Target<'_>, &RunRow> =
                steps.next().unwrap_or_default().into_iter().collect();
            let results = steps
                .zip(ends)
                .enumerate()
                .map(|(position, (ran, end))| {
                    let has_run = !ran.is_empty();
                    standing.extend(ran);
                    let read: Vec<&RunRow> = standing
                        .values()
                        .copied()
                        .filter(|run| !accounts.iter().any(|account| account.left(run, *end)))
                        .collect();
                    if read
                        .iter()
                        .all(|run| run.result == CheckStatus::NotApplicable)
                    {
                        return None;
                    }
                    if has_run {
                        let worst = read
                            .iter()
                            .filter(|run| run.counts_in(position))
                            .map(|run| run.result)
                            .max_by_key(|result| severity(*result))
                            .filter(|result| *result != CheckStatus::NotApplicable);
                        Some(match worst {
                            None => StepResult::Lapsed,
                            Some(CheckStatus::Passed)
                                if accounts.iter().any(|account| account.unread(&read, *end)) =>
                            {
                                StepResult::Ran(CheckStatus::InsufficientEvidence)
                            }
                            Some(result) => StepResult::Ran(result),
                        })
                    } else {
                        retired_at
                            .is_none_or(|at| at >= end)
                            .then_some(StepResult::NoResult)
                    }
                })
                .collect::<Vec<_>>();
            ((provider, rule), results)
        })
        .filter(|(_, results)| results.iter().any(Option::is_some))
        .collect()
}

/// Counts the tests of `history` that `include` admits, step by step.
fn count(
    history: &TestHistory,
    steps: usize,
    include: impl Fn(&TestKey) -> bool,
) -> Vec<TestCounts> {
    let mut counts = vec![TestCounts::default(); steps];
    for (_, results) in history.iter().filter(|(key, _)| include(key)) {
        for (total, result) in counts.iter_mut().zip(results) {
            let Some(result) = result else { continue };
            let slot = match result {
                StepResult::NoResult => {
                    total.no_result += 1;
                    continue;
                }
                StepResult::Lapsed => {
                    total.collected = true;
                    total.no_result += 1;
                    continue;
                }
                StepResult::Ran(CheckStatus::Failed) => &mut total.failed,
                StepResult::Ran(CheckStatus::InsufficientEvidence) => {
                    &mut total.insufficient_evidence
                }
                StepResult::Ran(CheckStatus::Passed) => &mut total.passed,
                StepResult::Ran(CheckStatus::NotApplicable) => continue,
            };
            *slot += 1;
            total.collected = true;
        }
    }
    counts
}

/// The GitHub change approval test, whose results are read per pull request.
const PULL_REQUESTS: &str = crate::connector_contract::github::RULE.id;

/// An AWS account connected beside the first one. A test that passes on the others does not speak
/// for it (`checks::aws_account_unread`), and once a member stops reading it, its results no
/// longer say anything about the workspace (`checks::left_by_aws_account`).
#[derive(FromRow)]
struct AwsAccount {
    account_id: String,
    added_at: DateTime<Utc>,
    removed_at: Option<DateTime<Utc>>,
}

impl AwsAccount {
    /// Whether `run` read this account and no longer counted at `end`.
    fn left(&self, run: &RunRow, end: DateTime<Utc>) -> bool {
        run.target_id == self.account_id
            && (self.removed_at.is_some_and(|at| at < end)
                || (self.added_at < end && run.checked_at < self.added_at))
    }

    /// Whether it was connected at `end` and none of a test's latest runs had read it by then.
    fn unread(&self, runs: &[&RunRow], end: DateTime<Utc>) -> bool {
        self.added_at < end
            && self.removed_at.is_none_or(|at| at >= end)
            && !runs.iter().any(|run| run.target_id == self.account_id)
    }
}

/// The latest run on every target, by the test's provider and rule.
type LatestRuns<'a> = BTreeMap<(&'a str, &'a str), BTreeMap<&'a str, &'a RunRow>>;

/// What each connector test said at the end of a step, by the rule a control's own tests follow
/// (`evidence_schedule::control_test_results`): the worst across the latest run on every target,
/// leaving out the passes that no longer counted then and a run that was not applicable.
/// A pull request's pass reads as insufficient evidence while a repository's window was `unread`,
/// and a pass on AWS while one of the `accounts` was not read.
fn recorded_tests(
    latest: &LatestRuns<'_>,
    followed: &HashSet<(String, String)>,
    position: usize,
    unread: bool,
    accounts: &[AwsAccount],
    end: DateTime<Utc>,
) -> Vec<RecordedTest> {
    latest
        .iter()
        .filter(|((provider, rule), _)| {
            followed.contains(&((*provider).to_owned(), (*rule).to_owned()))
        })
        .filter_map(|((provider, rule), targets)| {
            let accounts = if *provider == Provider::Aws.as_str() {
                accounts
            } else {
                &[]
            };
            let read: Vec<&RunRow> = targets
                .values()
                .copied()
                .filter(|run| !accounts.iter().any(|account| account.left(run, end)))
                .collect();
            let is_doubted = (unread && *rule == PULL_REQUESTS)
                || (!read.iter().any(|run| run.kind == CUSTOM_RUN)
                    && accounts.iter().any(|account| account.unread(&read, end)));
            let standing: Vec<&RunRow> = read
                .into_iter()
                .filter(|run| match run.result {
                    CheckStatus::NotApplicable => false,
                    CheckStatus::Passed => run.counts_in(position),
                    CheckStatus::Failed | CheckStatus::InsufficientEvidence => true,
                })
                .collect();
            let judged = |run: &RunRow| {
                if is_doubted && run.result == CheckStatus::Passed {
                    CheckStatus::InsufficientEvidence
                } else {
                    run.result
                }
            };
            let worst = standing
                .iter()
                .max_by_key(|run| (severity(judged(run)), run.checked_at))?;
            Some(RecordedTest {
                provider: (*provider).to_owned(),
                rule_id: (*rule).to_owned(),
                check_id: worst.check_id.clone()?,
                result: judged(worst),
                checked_at: worst.checked_at,
                latest_at: standing.iter().map(|run| run.checked_at).max()?,
            })
        })
        .collect()
}

#[derive(FromRow)]
struct PackRow {
    id: i64,
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
}

/// A pack's recorded switches, oldest first.
type Activations = Vec<(DateTime<Utc>, bool)>;

fn active_before(activations: &Activations, end: DateTime<Utc>) -> bool {
    activations
        .iter()
        .rfind(|(at, _)| *at < end)
        .is_some_and(|(_, active)| *active)
}

/// When the pack's current stretch of being active began.
fn active_since(activations: &Activations) -> Option<DateTime<Utc>> {
    activations
        .iter()
        .rev()
        .take_while(|(_, active)| *active)
        .last()
        .map(|(at, _)| *at)
}

/// Every connector test and custom test that has a run, or had one deleted since, and that the
/// workspace follows today.
async fn followed_tests(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[RunRow],
    deleted: &[DeletedResult],
) -> Result<HashSet<(String, String)>, sqlx::Error> {
    let (providers, rules): (Vec<String>, Vec<String>) = rows
        .iter()
        .filter_map(|row| Some((row.provider.clone()?, row.rule_id.clone())))
        .chain(
            deleted
                .iter()
                .filter_map(|result| Some((result.provider.clone()?, result.rule_id.clone()?))),
        )
        .collect::<HashSet<_>>()
        .into_iter()
        .unzip();
    let followed: Vec<(String, String)> = sqlx::query_as(
        "SELECT rule.provider, rule.id FROM unnest($2::text[], $3::text[]) AS rule(provider, id)
         WHERE test_rule_needed($1, rule.provider, rule.id)",
    )
    .bind(workspace)
    .bind(&providers)
    .bind(&rules)
    .fetch_all(connection)
    .await?;
    Ok(followed.into_iter().collect())
}

/// Notes on every connector's pass the first step at whose end it no longer counted, by the rule
/// today's results follow (`checks::result_counts`). A pass that has lapsed never counts again, so
/// each step asks about the others only. A step that ends today is judged at `now`.
async fn mark_lapsed_passes(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &mut [RunRow],
    ends: &[DateTime<Utc>],
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let rule = format!(
        "SELECT pass.row FROM unnest($2::text[], $3::bigint[], $4::timestamptz[])
             AS pass(provider, row, checked_at)
         WHERE NOT {}",
        result_counts_at(
            "$1",
            "pass.provider",
            "'passed'",
            "pass.checked_at",
            "$5::timestamptz"
        )
    );
    // The rows are in the order of their steps: the latest on every target so far, by its place.
    let mut latest: HashMap<(String, String, String, String), usize> = HashMap::new();
    let mut next = 0;
    for (position, end) in ends.iter().enumerate() {
        while let Some(row) = rows
            .get(next)
            .filter(|row| usize::try_from(row.step).is_ok_and(|step| step <= position + 1))
        {
            if let Some(provider) = &row.provider {
                latest.insert(
                    (
                        row.kind.clone(),
                        provider.clone(),
                        row.rule_id.clone(),
                        row.target_id.clone(),
                    ),
                    next,
                );
            }
            next += 1;
        }
        let (mut providers, mut places, mut checked) = (Vec::new(), Vec::new(), Vec::new());
        for (place, row) in latest
            .values()
            .filter_map(|place| Some((*place, rows.get(*place)?)))
        {
            if row.result == CheckStatus::Passed && row.lapsed_in.is_none() {
                providers.push(row.provider.clone());
                places.push(i64::try_from(place).unwrap_or(i64::MAX));
                checked.push(row.checked_at);
            }
        }
        let lapsed: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(rule.as_str()))
            .bind(workspace)
            .bind(&providers)
            .bind(&places)
            .bind(&checked)
            .bind((*end).min(now))
            .fetch_all(&mut *connection)
            .await?;
        for place in lapsed {
            if let Some(row) = usize::try_from(place)
                .ok()
                .and_then(|place| rows.get_mut(place))
            {
                row.lapsed_in = Some(position);
            }
        }
    }
    Ok(())
}

async fn active_packs(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(PackRow, Activations)>, sqlx::Error> {
    let packs: Vec<PackRow> = sqlx::query_as(
        "SELECT p.id, p.origin, p.framework, p.edition, p.name FROM framework_packs p
         WHERE p.workspace_id = $1 AND COALESCE((
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1), false)
         ORDER BY lower(p.name), p.edition, p.id",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let ids: Vec<i64> = packs.iter().map(|pack| pack.id).collect();
    let switches: Vec<(i64, DateTime<Utc>, bool)> = sqlx::query_as(
        "SELECT pack_id, recorded_at, active FROM framework_pack_activations
         WHERE workspace_id = $1 AND pack_id = ANY($2) ORDER BY id",
    )
    .bind(workspace)
    .bind(&ids)
    .fetch_all(connection)
    .await?;
    let mut by_pack: HashMap<i64, Activations> = HashMap::new();
    for (pack, at, active) in switches {
        by_pack.entry(pack).or_default().push((at, active));
    }
    Ok(packs
        .into_iter()
        .map(|pack| {
            let activations = by_pack.remove(&pack.id).unwrap_or_default();
            (pack, activations)
        })
        .collect())
}

/// A connector result deleted since, and how long it could count.
#[derive(FromRow)]
struct DeletedResult {
    /// `None` for one deleted before its test was kept.
    provider: Option<String>,
    rule_id: Option<String>,
    checked_at: DateTime<Utc>,
    counted_until: DateTime<Utc>,
}

impl DeletedResult {
    /// Whether it was its target's latest result at `end`, and a test counted it then.
    fn counted_at(&self, end: DateTime<Utc>) -> bool {
        self.checked_at < end && self.counted_until >= end
    }
}

/// The connector results deleted since that could count in the period: until a later run on the
/// target replaced them or they were deleted, and a pass no longer than [`PASS_COUNTS_DAYS`].
async fn deleted_results(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<Vec<DeletedResult>, sqlx::Error> {
    sqlx::query_as(
        "SELECT * FROM (
             SELECT deleted.provider, deleted.rule_id, checks.checked_at,
                    least(deleted.replaced_at, checks.tombstoned_at,
                          CASE WHEN checks.status = 'passed'
                               THEN checks.checked_at + make_interval(days => $4) END) AS counted_until
             FROM deleted_connector_results deleted
             JOIN checks ON (checks.workspace_id, checks.id) = (deleted.workspace_id, deleted.check_id)
             WHERE deleted.workspace_id = $1 AND checks.tombstoned_at IS NOT NULL
               AND checks.status <> 'not_applicable' AND checks.checked_at < $3
         ) result WHERE result.counted_until > $2",
    )
    .bind(workspace)
    .bind(from)
    .bind(end)
    .bind(PASS_COUNTS_DAYS)
    .fetch_all(connection)
    .await
}

/// The packs that have no figure for the past day `on`, which ends at `end`: a control of theirs
/// read a test of which a result that counted then has been deleted since. Every pack, where the
/// deleted result's test is not known.
async fn packs_missing_results(
    connection: &mut PgConnection,
    workspace: &str,
    deleted: &[DeletedResult],
    followed: &HashSet<(String, String)>,
    packs: &[i64],
    on: NaiveDate,
    end: DateTime<Utc>,
) -> Result<HashSet<i64>, AppError> {
    let mut rules: BTreeSet<&str> = BTreeSet::new();
    for result in deleted.iter().filter(|result| result.counted_at(end)) {
        match (&result.provider, &result.rule_id) {
            (Some(provider), Some(rule)) => {
                if followed.contains(&(provider.clone(), rule.clone())) {
                    rules.insert(rule);
                }
            }
            _ => return Ok(packs.iter().copied().collect()),
        }
    }
    if rules.is_empty() {
        return Ok(HashSet::new());
    }
    let rules: Vec<&str> = rules.into_iter().collect();
    packs_reading(connection, workspace, packs, &rules, on).await
}

/// The requirements of a framework's parts together, per step: those of the parts that were active
/// then, and none where no part was, or where one of them misses its figure (`is_gap`).
fn added_up<'a>(
    parts: impl Iterator<Item = &'a Vec<Option<RequirementCount>>>,
    steps: usize,
    is_gap: impl Fn(usize) -> bool,
) -> Vec<Option<RequirementCount>> {
    let mut sums: Vec<Option<RequirementCount>> = vec![None; steps];
    for part in parts {
        for (sum, figure) in sums.iter_mut().zip(part) {
            if let Some(figure) = figure {
                let known = sum.unwrap_or(RequirementCount {
                    met: 0,
                    applicable: 0,
                });
                *sum = Some(RequirementCount {
                    met: known.met + figure.met,
                    applicable: known.applicable + figure.applicable,
                });
            }
        }
    }
    for (step, sum) in sums.iter_mut().enumerate() {
        if is_gap(step) {
            *sum = None;
        }
    }
    sums
}

/// Reads the report for the period the request asks for.
async fn compute(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    window: Option<DueSoonWindow>,
    query: &TrendsQuery,
) -> Result<Trends, AppError> {
    crate::skip_query_compilation(tx).await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut **tx)
        .await
        .map_err(database_unavailable)?;
    let today = now.date_naive();
    let (from, to) = period(query, today).ok_or_else(invalid)?;
    let (step, spans) = steps(from, to, today);
    let starts: Vec<DateTime<Utc>> = spans
        .iter()
        .map(|span| span.from.and_time(NaiveTime::MIN).and_utc())
        .collect();
    let ends: Vec<DateTime<Utc>> = spans
        .iter()
        .map(|span| day_after(span.to))
        .collect::<Option<_>>()
        .ok_or_else(invalid)?;
    let end = *ends.last().ok_or_else(invalid)?;
    let workspace = &member.workspace_id;

    let mut rows = runs(&mut *tx, workspace, &starts, end)
        .await
        .map_err(database_unavailable)?;
    mark_lapsed_passes(&mut *tx, workspace, &mut rows, &ends, now)
        .await
        .map_err(database_unavailable)?;
    let first = *starts.first().ok_or_else(invalid)?;
    let deleted = deleted_results(&mut *tx, workspace, first, end)
        .await
        .map_err(database_unavailable)?;
    let followed = followed_tests(&mut *tx, workspace, &rows, &deleted)
        .await
        .map_err(database_unavailable)?;
    let retired: HashMap<String, DateTime<Utc>> = sqlx::query_as::<_, (String, DateTime<Utc>)>(
        "SELECT id, retired_at FROM custom_rules WHERE workspace_id = $1 AND retired_at IS NOT NULL",
    )
    .bind(workspace)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable)?
    .into_iter()
    .collect();
    let counted = |row: &RunRow| match row.kind.as_str() {
        CONNECTOR_RUN => {
            find(SHIPPED, &row.rule_id).is_some_and(|rule| !rule.scheduled())
                && row.provider.as_ref().is_some_and(|provider| {
                    followed.contains(&(provider.clone(), row.rule_id.clone()))
                })
        }
        SCHEDULE_RUN => row
            .provider
            .as_ref()
            .is_some_and(|provider| followed.contains(&(provider.clone(), row.rule_id.clone()))),
        _ => true,
    };
    let accounts: Vec<AwsAccount> = sqlx::query_as(
        "SELECT account_id, added_at, removed_at FROM aws_accounts WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable)?;
    let tests = history(&rows, &ends, counted, &retired, &accounts);
    let packs = active_packs(&mut *tx, workspace)
        .await
        .map_err(database_unavailable)?;

    // The packs and steps without a figure because a result has been deleted.
    let mut gaps: HashSet<(i64, usize)> = HashSet::new();

    // Walk the steps once, carrying the latest run on every target forward.
    let mut requirements: HashMap<i64, Vec<Option<RequirementCount>>> = HashMap::new();
    let mut latest = LatestRuns::new();
    let unread: Vec<bool> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM unnest($2::timestamptz[]) WITH ORDINALITY AS step(at, position)
         ORDER BY step.position",
        unread_github_window("$1", "step.at")
    )))
    .bind(workspace)
    .bind(&ends)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable)?;
    let connector_runs: Vec<&RunRow> = rows
        .iter()
        .filter(|row| matches!(row.kind.as_str(), CONNECTOR_RUN | CUSTOM_RUN))
        .collect();
    let mut pending = connector_runs.into_iter().peekable();
    for (index, (span, end)) in spans.iter().zip(&ends).enumerate() {
        while let Some(row) =
            pending.next_if(|row| usize::try_from(row.step).is_ok_and(|step| step <= index + 1))
        {
            if let Some(provider) = row.provider.as_deref() {
                latest
                    .entry((provider, row.rule_id.as_str()))
                    .or_default()
                    .insert(row.target_id.as_str(), row);
            }
        }
        let active: Vec<RecordedPack> = packs
            .iter()
            .filter(|(_, activations)| active_before(activations, *end))
            .map(|(pack, _)| RecordedPack {
                id: pack.id,
                origin: pack.origin,
                framework: pack.framework.clone(),
                edition: pack.edition.clone(),
            })
            .collect();
        // Today is judged as every other screen judges it, a past day from its records.
        let on = (span.to < today).then_some(span.to);
        let missing = match on {
            Some(on) => {
                let ids: Vec<i64> = active.iter().map(|pack| pack.id).collect();
                packs_missing_results(&mut *tx, workspace, &deleted, &followed, &ids, on, *end)
                    .await?
            }
            None => HashSet::new(),
        };
        gaps.extend(missing.iter().map(|pack| (*pack, index)));
        let judged: Vec<RecordedPack> = active
            .into_iter()
            .filter(|pack| !missing.contains(&pack.id))
            .collect();
        let mut figures: HashMap<i64, ReadinessFigure> = if judged.is_empty() {
            HashMap::new()
        } else {
            let recorded = match on {
                Some(_) => recorded_tests(
                    &latest,
                    &followed,
                    index,
                    unread.get(index).copied().unwrap_or_default(),
                    &accounts,
                    *end,
                ),
                None => Vec::new(),
            };
            figures_on(&mut *tx, member, &judged, window, on, &recorded).await?
        };
        for (pack, _) in &packs {
            requirements
                .entry(pack.id)
                .or_default()
                .push(figures.remove(&pack.id).map(|figure| RequirementCount {
                    met: figure.met,
                    applicable: figure.applicable,
                }));
        }
    }

    let direct = direct::shipped()?;
    // A framework shipped in parts is one framework here, as on every other screen.
    let mut groups: Vec<(String, Vec<&(PackRow, Activations)>)> = Vec::new();
    for entry in &packs {
        let key = framework_key(entry.0.origin, &entry.0.framework, &entry.0.edition);
        match groups.iter_mut().find(|(known, _)| *known == key) {
            Some((_, parts)) => parts.push(entry),
            None => groups.push((key, vec![entry])),
        }
    }
    let mut frameworks = Vec::with_capacity(groups.len());
    for (_, parts) in &groups {
        let Some((pack, _)) = parts.first() else {
            continue;
        };
        let family = family_of(pack.origin, &pack.framework);
        let supports = |(provider, rule): &TestKey| {
            provider.is_some()
                && direct.of(rule).iter().any(|supported| {
                    parts.iter().any(|(part, _)| {
                        part.origin == Origin::Shipped
                            && supported.framework == part.framework
                            && supported.edition == part.edition
                    })
                })
        };
        frameworks.push(FrameworkTrend {
            origin: pack.origin,
            framework: family.map_or_else(|| pack.framework.clone(), |family| family.id.to_owned()),
            edition: pack.edition.clone(),
            name: family.map_or_else(|| pack.name.clone(), |family| family.name.to_owned()),
            active_since: parts
                .iter()
                .filter_map(|(_, activations)| active_since(activations))
                .min()
                .unwrap_or(now)
                .date_naive(),
            requirements: added_up(
                parts
                    .iter()
                    .filter_map(|(part, _)| requirements.get(&part.id)),
                spans.len(),
                |step| {
                    parts
                        .iter()
                        .any(|(part, _)| gaps.contains(&(part.id, step)))
                },
            ),
            parts: parts
                .iter()
                .map(|(part, _)| part.framework.clone())
                .collect(),
            tests: if tests.keys().any(supports) {
                count(&tests, spans.len(), supports)
            } else {
                Vec::new()
            },
        });
    }
    let mut providers: Vec<Option<Provider>> = Vec::new();
    for (provider, _) in tests.keys() {
        if !providers.contains(provider) {
            providers.push(*provider);
        }
    }
    let first_result_on = first_result_on(&mut *tx, workspace)
        .await
        .map_err(database_unavailable)?;
    Ok(Trends {
        access: member.clone(),
        from,
        to,
        step,
        first_result_on,
        tests: count(&tests, spans.len(), |_| true),
        connectors: providers
            .into_iter()
            .map(|provider| ConnectorTrend {
                provider,
                tests: count(&tests, spans.len(), |(of, _)| *of == provider),
            })
            .collect(),
        frameworks,
        steps: spans,
    })
}

#[utoipa::path(
    get,
    path = "/api/workspace/trends",
    operation_id = "readTrends",
    params(
        ("from" = Option<NaiveDate>, Query, description = "First day of the period (UTC), 90 days by default"),
        ("to" = Option<NaiveDate>, Query, description = "Last day of the period (UTC), today by default and at the latest")
    ),
    responses(
        (status = 200, description = "Test results and requirements met per framework over the period, from the recorded history; steps nothing was collected in are marked as gaps", body = Trends),
        (status = 400, description = "The period is not a range of days up to today of at most two years", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "The history could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<TrendsQuery>, QueryRejection>,
) -> Result<Json<Trends>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let window = window.map(|Extension(window)| window);
    let trends = compute(&mut tx, &member, window, &query).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(trends))
}

#[utoipa::path(
    get,
    path = "/api/workspace/trends/pdf",
    operation_id = "downloadTrendsPdf",
    params(
        ("from" = Option<NaiveDate>, Query, description = "First day of the period (UTC), 90 days by default"),
        ("to" = Option<NaiveDate>, Query, description = "Last day of the period (UTC), today by default and at the latest")
    ),
    responses(
        (status = 200, description = "The period's figures as a PDF report for a management review", content_type = "application/pdf", body = Vec<u8>),
        (status = 400, description = "The period is not a range of days up to today of at most two years", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "The report could not be read or written as PDF", body = ApiError)
    )
)]
pub async fn pdf(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<TrendsQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let window = window.map(|Extension(window)| window);
    let trends = compute(&mut tx, &member, window, &query).await?;
    let logo = open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    report::respond(&trends, logo).await
}
