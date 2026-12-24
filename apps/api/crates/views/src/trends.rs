//! The Trends report (`GET /api/workspace/trends` and its PDF): how the workspace's tests and its
//! active frameworks stood over a period, for a management review (ISO/IEC 27001 clause 9.3).
//!
//! Everything is read from what was recorded at the time; nothing is estimated and no snapshot is
//! kept. The period is cut into steps (days, weeks or months), and in each step:
//! - A test has the worst result across the latest run on each of its targets by the end of the
//!   step, as the Tests page would have read it then, whether or not it ran in the step: a failure
//!   and insufficient evidence count until a later run replaces them, and a pass as long as
//!   `checks::result_counts` or, for a custom test, its cadence lets it. A test left without any
//!   has **no result**, and a step in which nothing ran is a gap (`collected` is false); neither is
//!   ever a pass. The tests are the ones the workspace follows today and its custom tests, each
//!   counted from its first recorded run, also when that was before the period. Counts that miss a
//!   result deleted since say so (`results_deleted`).
//! - A framework has the requirements met out of those that apply at the end of the step's last
//!   day, by the one readiness rule (`framework_packs::readiness`) and the records made by then.
//!   It has no figure while it was not active, and none for a past day on which one of its tests
//!   counted a result that has been deleted since ([`packs_missing_results`]): without that result
//!   the figure can read too low, and too high where it was a failure.
//!
//! Four things of the past can't be read any more, and the screen and the PDF say so: an evidence
//! document or an attached result deleted under the retention rules no longer counts on any day,
//! a disconnection that ended before reconnections were recorded is not known, of a repository only
//! the latest time it was out of scope is, and which tests
//! the workspace followed on a past day is not recorded, so today's choice counts throughout.
//! There is no figure across frameworks and none for the workspace.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, Datelike, Days, Duration, NaiveDate, NaiveTime, Utc};
use open_compliance_controls::{
    custom_rules::{cadence_in_force, reported_at},
    custom_tests::{RULE_ID_PREFIX, source::Source},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use tokio::sync::{Semaphore, SemaphorePermit};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::{CheckStatus, PASS_COUNTS_DAYS, result_counts_at, source_gone},
    config::DueSoonWindow,
    connector_contract::Provider,
    control_register::{evidence_schedule::unread_github_window, policies::pdf::MissingCharacters},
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
/// How many reports are computed at once; the others wait without a database connection. On a large
/// workspace one takes seconds, and the pool, which every other screen shares, holds five.
static REPORTS: Semaphore = Semaphore::const_new(2);
/// Days in one weekly step.
const WEEK_DAYS: u64 = 7;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrendsQuery {
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
}

/// [`TrendsQuery`] for the PDF, which can also be taken with characters it cannot show.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrendsPdfQuery {
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    #[serde(default)]
    allow_missing_characters: bool,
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
}

/// How many tests stood at each result at the end of one step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TrendTestCounts)]
struct TestCounts {
    /// Whether any of the tests ran in the step. When false, the step is a gap.
    collected: bool,
    failed: i64,
    insufficient_evidence: i64,
    passed: i64,
    /// Tests that had run before and had no result that still counted: their passes were older than
    /// 8 days (for a custom test, than its cadence), or their source was disconnected or turned off.
    no_result: i64,
    /// Whether a result that counted then has been deleted since, so that the counts can differ
    /// from what they were.
    results_deleted: bool,
}

impl TestCounts {
    /// The tests that had a result.
    fn with_result(&self) -> i64 {
        self.failed + self.insufficient_evidence + self.passed
    }
}

/// The steps a change is counted between: the last one something was collected in, and the first
/// whose counts miss no deleted result. Every step's counts are what stood at its end, so a step
/// that is still under way compares like any other.
fn compared(tests: &[TestCounts]) -> Option<(usize, usize)> {
    let last = tests.iter().rposition(|counts| counts.collected)?;
    let first = tests
        .iter()
        .position(|counts| counts.collected && !counts.results_deleted)
        .filter(|first| *first < last)
        .unwrap_or(last);
    Some((first, last))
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
fn steps(from: NaiveDate, to: NaiveDate) -> (Step, Vec<Span>) {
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
        });
        match start.pred_opt().filter(|_| start > from) {
            Some(before) => end = before,
            None => break,
        }
    }
    spans.reverse();
    (step, spans)
}

/// A test on one target. Its runs share it: a period can hold hundreds of thousands of them. In
/// order, the targets of one test follow each other.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, FromRow)]
struct Subject {
    provider: Option<String>,
    rule_id: String,
    target_id: String,
    kind: String,
}

/// The latest runs of a test on one target, one per step it ran in, as the database lists them.
#[derive(FromRow)]
struct SubjectRuns {
    #[sqlx(flatten)]
    subject: Subject,
    steps: Vec<i32>,
    check_ids: Vec<Option<String>>,
    results: Vec<CheckStatus>,
    checked: Vec<DateTime<Utc>>,
}

/// The latest run of a test on one target within a step, or before the period (`step` 0).
#[derive(Clone, Debug)]
struct RunRow {
    /// 1 for the first step of the period; 0 for the latest run before it.
    step: i32,
    subject: Arc<Subject>,
    /// The subject's place among all of them, in order.
    place: usize,
    check_id: Option<String>,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    /// The position of the first step at whose end the run, a pass, no longer counted.
    lapsed_in: Option<usize>,
    /// The steps at whose end the run, which did not pass, did not count: its repository was out of
    /// scope, or back in scope and not read again. A GitHub pull request's counts again after that.
    left_in: Vec<usize>,
}

impl RunRow {
    /// Whether the run still counted at the end of the step at `position`.
    fn counts_in(&self, position: usize) -> bool {
        self.lapsed_in.is_none_or(|lapsed| position < lapsed) && !self.left_in.contains(&position)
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

/// The first moment the connectors' runs are read from: the days before the period on which a pass
/// still counts, or none, for all of them, where the older ones are few.
async fn read_from(
    connection: &mut PgConnection,
    workspace: &str,
    first: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    /// Up to this many older results, reading them all is faster than a lookup per target.
    const OLDER_RESULTS_READ: i64 = 100_000;
    sqlx::query_scalar(
        "SELECT CASE WHEN count(*) > $4 THEN $2 - make_interval(days => $3) END
         FROM (SELECT 1 FROM checks
               WHERE workspace_id = $1 AND checked_at < $2 - make_interval(days => $3)
               LIMIT $4 + 1) older",
    )
    .bind(workspace)
    .bind(first)
    .bind(PASS_COUNTS_DAYS)
    .bind(OLDER_RESULTS_READ)
    .fetch_one(connection)
    .await
}

/// The latest run per test and target in every step, and the latest before the period, oldest
/// step first. `starts` holds the first moment of each step and `end` the first after the period.
/// Of the connectors' runs, which can be a million, it reads those since [`read_from`]; for a
/// target without one between then and the period it adds the latest [`older_runs`].
async fn runs(
    connection: &mut PgConnection,
    workspace: &str,
    starts: &[DateTime<Utc>],
    end: DateTime<Utc>,
) -> Result<Vec<RunRow>, sqlx::Error> {
    let since = match starts.first() {
        Some(first) => read_from(&mut *connection, workspace, *first).await?,
        None => None,
    };
    let mut found: Vec<SubjectRuns> = sqlx::query_as(
        // The runs are sorted on a number first and then byte by byte: comparing names is slow.
        r#"WITH recorded AS (
             SELECT $5 AS kind, record.provider, record.rule_id, record.target_id, record.check_id,
                    checks.status AS result, checks.checked_at
             FROM checks
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
             WHERE checks.workspace_id = $1 AND checks.checked_at < $3
               AND ($9 IS NULL OR checks.checked_at >= $9)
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
             SELECT DISTINCT ON (place, kind, provider, rule_id, target_id, step) *
             FROM (
                 SELECT hashtextextended(target_id, hashtext(rule_id)) AS place,
                        kind COLLATE "C" AS kind, provider COLLATE "C" AS provider,
                        rule_id COLLATE "C" AS rule_id, target_id COLLATE "C" AS target_id,
                        width_bucket(checked_at, $2) AS step, check_id, result, checked_at
                 FROM recorded
             ) run
             ORDER BY place, kind, provider, rule_id, target_id, step, checked_at DESC,
                      check_id COLLATE "C" DESC
         )
         SELECT CASE WHEN latest.kind = $5 AND rule_id LIKE $10 || '%' THEN $4
                     ELSE latest.kind END AS kind,
                provider, rule_id, target_id, array_agg(step) AS steps,
                array_agg(check_id) AS check_ids, array_agg(result) AS results,
                array_agg(checked_at) AS checked
         FROM latest
         GROUP BY place, latest.kind, provider, rule_id, target_id"#,
    )
    .bind(workspace)
    .bind(starts)
    .bind(end)
    .bind(CUSTOM_RUN)
    .bind(CONNECTOR_RUN)
    .bind(PUSHED_RUN)
    .bind(SCHEDULE_RUN)
    .bind(PULL_REQUESTS)
    .bind(since)
    .bind(RULE_ID_PREFIX)
    // Planned for its own period each time, which takes milliseconds.
    .persistent(false)
    .fetch_all(&mut *connection)
    .await?;
    if let Some(since) = since {
        let older = older_runs(connection, workspace, since, &found).await?;
        found.extend(older);
    }
    found.sort_by(|one, other| one.subject.cmp(&other.subject));
    // A target can be found twice: with its runs in the period, and with its latest before that.
    let mut place = 0;
    let mut before: Option<Arc<Subject>> = None;
    let mut rows: Vec<RunRow> = found
        .into_iter()
        .flat_map(|found| {
            let subject = Arc::new(found.subject);
            if before.as_ref().is_some_and(|before| *before != subject) {
                place += 1;
            }
            before = Some(Arc::clone(&subject));
            let place = place;
            found
                .steps
                .into_iter()
                .zip(found.check_ids)
                .zip(found.results)
                .zip(found.checked)
                .map(move |(((step, check_id), result), checked_at)| RunRow {
                    step,
                    subject: Arc::clone(&subject),
                    place,
                    check_id,
                    result,
                    checked_at,
                    lapsed_in: None,
                    left_in: Vec::new(),
                })
        })
        .collect();
    rows.sort_by_key(|row| row.step);
    Ok(rows)
}

/// The latest connector run before `since` on every target of which `found` has none before the
/// period: the target's head, unless it ran again since.
async fn older_runs(
    connection: &mut PgConnection,
    workspace: &str,
    since: DateTime<Utc>,
    found: &[SubjectRuns],
) -> Result<Vec<SubjectRuns>, sqlx::Error> {
    let (mut providers, mut rules, mut targets) = (Vec::new(), Vec::new(), Vec::new());
    for run in found.iter().filter(|run| run.steps.contains(&0)) {
        if let Some(provider) = &run.subject.provider
            && run.subject.kind != SCHEDULE_RUN
        {
            providers.push(provider.as_str());
            rules.push(run.subject.rule_id.as_str());
            targets.push(run.subject.target_id.as_str());
        }
    }
    sqlx::query_as(
        r#"SELECT CASE WHEN head.rule_id LIKE $7 || '%' THEN $6 ELSE $5 END AS kind,
                  head.provider, head.rule_id, head.target_id, ARRAY[0] AS steps,
                  ARRAY[run.check_id] AS check_ids, ARRAY[run.result] AS results,
                  ARRAY[run.checked_at] AS checked
           FROM (
               SELECT DISTINCT ON (provider COLLATE "C", rule_id COLLATE "C", target_id COLLATE "C")
                      provider, rule_id, target_id, check_id, checked_at
               FROM live_connector_heads
               WHERE workspace_id = $1 AND target_id NOT LIKE 'prowler:%'
               ORDER BY provider COLLATE "C", rule_id COLLATE "C", target_id COLLATE "C",
                        checked_at DESC, check_id COLLATE "C" DESC
           ) head
           CROSS JOIN LATERAL (
               SELECT record.check_id, checks.status AS result, checks.checked_at
               FROM connector_check_records record
               JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
               WHERE (record.workspace_id, record.provider, record.rule_id, record.target_id)
                   = ($1, head.provider, head.rule_id, head.target_id)
                 AND (record.check_id = head.check_id OR head.checked_at >= $8)
                 AND checks.checked_at < $8
                 AND checks.tombstoned_at IS NULL
               ORDER BY checks.checked_at DESC, checks.id COLLATE "C" DESC
               LIMIT 1
           ) run
           WHERE NOT EXISTS (
               SELECT 1 FROM unnest($2::text[], $3::text[], $4::text[]) AS known(provider, rule_id, target_id)
               WHERE (known.provider, known.rule_id, known.target_id)
                   = (head.provider, head.rule_id, head.target_id))"#,
    )
    .bind(workspace)
    .bind(providers)
    .bind(rules)
    .bind(targets)
    .bind(CONNECTOR_RUN)
    .bind(CUSTOM_RUN)
    .bind(RULE_ID_PREFIX)
    .bind(since)
    // PostgreSQL may keep one plan for a prepared statement it runs often, made for a few known
    // targets: it would look up an older result for every target.
    .persistent(false)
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

/// A test's runs per step, each with its target.
type StepRuns<'a> = Vec<Vec<(Target<'a>, &'a RunRow)>>;

/// A test the report counts: its connector (none for a custom test) and its rule.
type TestKey = (Option<Provider>, String);

/// Each counted test's result per step: `None` before its first run and where it was not
/// applicable.
type TestHistory = BTreeMap<TestKey, Vec<Option<StepResult>>>;

/// The custom tests that were not reported at the end of a step, by rule and the step's position.
type Unreported = HashSet<(String, usize)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StepResult {
    /// The worst result that still counted at the step's end; none when none did.
    standing: Option<CheckStatus>,
    /// Whether the test ran in the step.
    ran: bool,
}

fn key(subject: &Subject) -> Option<TestKey> {
    match subject.kind.as_str() {
        CUSTOM_RUN | PUSHED_RUN => Some((None, subject.rule_id.clone())),
        _ => subject
            .provider
            .as_deref()
            .and_then(Provider::parse)
            .map(|provider| (Some(provider), subject.rule_id.clone())),
    }
}

/// Folds the runs into each test's result per step: the worst across the latest run on every target
/// by the step's end, as the Tests page reads it, leaving out the results that no longer counted
/// (`RunRow::counts_in`; for a custom test, the steps it was `unreported` in). `retired` gives the
/// moment a custom test was retired: after the step it falls in, the test is no longer counted.
#[allow(clippy::too_many_arguments)]
fn history(
    rows: &[RunRow],
    ends: &[DateTime<Utc>],
    counted: impl Fn(&Subject) -> bool,
    retired: &HashMap<String, DateTime<Utc>>,
    unreported: &Unreported,
    accounts: &[AwsAccount],
    repositories: &[ReturnedRepository],
    chosen: &[ChosenTarget],
) -> TestHistory {
    // Per test: the latest result on each target in each step, with the time before the period
    // first.
    let mut runs: Vec<(TestKey, StepRuns<'_>)> = Vec::new();
    let mut numbers: BTreeMap<TestKey, usize> = BTreeMap::new();
    // The number of each subject's test, asked once: there are many runs of each.
    let mut tests: HashMap<usize, Option<usize>> = HashMap::new();
    for row in rows {
        let test = *tests.entry(row.place).or_insert_with(|| {
            let key = Some(row.subject.as_ref())
                .filter(|subject| counted(subject))
                .and_then(key)?;
            Some(*numbers.entry(key.clone()).or_insert_with(|| {
                runs.push((key, vec![Vec::new(); ends.len() + 1]));
                runs.len() - 1
            }))
        });
        let (Some((_, steps)), Ok(step)) = (
            test.and_then(|test| runs.get_mut(test)),
            usize::try_from(row.step),
        ) else {
            continue;
        };
        if let Some(step) = steps.get_mut(step) {
            step.push((
                (row.subject.kind.as_str(), row.subject.target_id.as_str()),
                row,
            ));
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
                    let ran_now = !ran.is_empty();
                    standing.extend(ran);
                    if !ran_now && retired_at.is_some_and(|at| at < end) {
                        return None;
                    }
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
                    let is_unreported =
                        provider.is_none() && unreported.contains(&(rule.clone(), position));
                    let worst = read
                        .iter()
                        .filter(|run| match run.result {
                            CheckStatus::NotApplicable => false,
                            CheckStatus::Passed if provider.is_none() => !is_unreported,
                            _ => run.counts_in(position),
                        })
                        .map(|run| run.result)
                        .max_by_key(|result| severity(*result));
                    // A repository that was not read again says so itself, also with no other result.
                    let is_doubted = (worst == Some(CheckStatus::Passed)
                        && (accounts.iter().any(|account| account.unread(&read, *end))
                            || provider.is_some_and(|provider| {
                                misses_target(chosen, provider.as_str(), &read, *end)
                            })))
                        || (matches!(worst, None | Some(CheckStatus::Passed))
                            && provider.is_some_and(|provider| {
                                repositories
                                    .iter()
                                    .any(|known| known.unread(provider.as_str(), &read, *end))
                            }));
                    Some(StepResult {
                        standing: if is_doubted {
                            Some(CheckStatus::InsufficientEvidence)
                        } else {
                            worst
                        },
                        ran: ran_now,
                    })
                })
                .collect::<Vec<_>>();
            ((provider, rule), results)
        })
        .filter(|(_, results)| results.iter().any(Option::is_some))
        .collect()
}

/// A result deleted since that the test counts miss: its test, none where that is not known, and
/// whether it counted at the end of each step.
type MissingResult = (Option<TestKey>, Vec<bool>);

/// Counts the tests of `history` that `include` admits, step by step.
fn count(
    history: &TestHistory,
    missing: &[MissingResult],
    steps: usize,
    include: impl Fn(&TestKey) -> bool,
) -> Vec<TestCounts> {
    let mut counts = vec![TestCounts::default(); steps];
    for (_, results) in history.iter().filter(|(key, _)| include(key)) {
        for (total, result) in counts.iter_mut().zip(results) {
            let Some(result) = result else { continue };
            total.collected |= result.ran;
            *match result.standing {
                Some(CheckStatus::Failed) => &mut total.failed,
                Some(CheckStatus::InsufficientEvidence) => &mut total.insufficient_evidence,
                Some(CheckStatus::Passed) => &mut total.passed,
                Some(CheckStatus::NotApplicable) | None => &mut total.no_result,
            } += 1;
        }
    }
    for (_, counted) in missing
        .iter()
        .filter(|(key, _)| key.as_ref().is_none_or(&include))
    {
        for (total, counted) in counts.iter_mut().zip(counted) {
            total.results_deleted |= counted;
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
        run.subject.target_id == self.account_id
            && (self.removed_at.is_some_and(|at| at < end)
                || (self.added_at < end && run.checked_at < self.added_at))
    }

    /// Whether it was connected at `end` and none of a test's latest runs had read it by then.
    fn unread(&self, runs: &[&RunRow], end: DateTime<Utc>) -> bool {
        self.added_at < end
            && self.removed_at.is_none_or(|at| at >= end)
            && !runs
                .iter()
                .any(|run| run.subject.target_id == self.account_id)
    }
}

/// A repository a member took out of scope and back. A test that passes on the others does not speak
/// for it until a run reads it again (`checks::repository_unread`). Only the latest time it was out
/// of scope is known.
#[derive(FromRow)]
struct ReturnedRepository {
    provider: String,
    repository_id: String,
    returned_at: DateTime<Utc>,
    dropped_at: Option<DateTime<Utc>>,
}

impl ReturnedRepository {
    /// Whether `run` read it. A pull request's target is its repository's ID, a mark and its number.
    fn is_read_by(&self, run: &RunRow) -> bool {
        run.subject.target_id.split('#').next() == Some(self.repository_id.as_str())
    }

    /// Whether it was back in scope at `end`, in the account the connector read then, and the latest
    /// of a test's `runs` on it was before it came back.
    fn unread(&self, provider: &str, runs: &[&RunRow], end: DateTime<Utc>) -> bool {
        self.provider == provider
            && self.returned_at < end
            && self.dropped_at.is_none_or(|at| at >= end)
            && runs
                .iter()
                .filter(|run| self.is_read_by(run))
                .map(|run| run.checked_at)
                .max()
                .is_some_and(|read_at| read_at <= self.returned_at)
    }
}

/// A repository the workspace listed, and since when it is selected, or a subscription or project,
/// since when it is to be read and until when it was. A test that passes on the others does not speak
/// for a selected one while no run has read it (`checks::target_never_read`).
#[derive(FromRow)]
struct ChosenTarget {
    provider: String,
    target_id: String,
    since: Option<DateTime<Utc>>,
    removed_at: Option<DateTime<Utc>>,
}

impl ChosenTarget {
    /// Whether the connector was to read it at `end`.
    fn is_chosen(&self, end: DateTime<Utc>) -> bool {
        self.since.is_some_and(|since| since < end) && self.removed_at.is_none_or(|at| at >= end)
    }
}

/// Whether a target chosen at `end` is in none of a test's latest `runs`, while another one is.
fn misses_target(
    chosen: &[ChosenTarget],
    provider: &str,
    runs: &[&RunRow],
    end: DateTime<Utc>,
) -> bool {
    let read: HashSet<&str> = runs
        .iter()
        .filter_map(|run| run.subject.target_id.split('#').next())
        .collect();
    let is_read = |target: &ChosenTarget| read.contains(target.target_id.as_str());
    let mut own = chosen.iter().filter(|target| target.provider == provider);
    own.clone().any(is_read) && own.any(|target| target.is_chosen(end) && !is_read(target))
}

/// The latest connector run on every target, by the subject's place: a test's targets follow each
/// other.
type LatestRuns<'a> = BTreeMap<usize, &'a RunRow>;

/// What each connector test said at the end of a step, by the rule a control's own tests follow
/// (`evidence_schedule::control_test_results`): the worst across the latest run on every target,
/// leaving out the passes that no longer counted then and a run that was not applicable.
/// A pull request's pass reads as insufficient evidence while a repository's window was `unread`,
/// a pass on AWS while one of the `accounts` was not read, any pass while one of the `chosen`
/// targets was never read, and any pass while one of the `repositories` was not read again, for the
/// pull requests by the `scheduled` runs. That repository's own old result reads the same.
#[allow(clippy::too_many_arguments)]
fn recorded_tests(
    latest: &LatestRuns<'_>,
    followed: &HashSet<(String, String)>,
    position: usize,
    unread: bool,
    accounts: &[AwsAccount],
    repositories: &[ReturnedRepository],
    chosen: &[ChosenTarget],
    scheduled: &BTreeMap<&str, &RunRow>,
    end: DateTime<Utc>,
) -> Vec<RecordedTest> {
    let latest: Vec<&RunRow> = latest.values().copied().collect();
    latest
        .chunk_by(|one, other| {
            (&one.subject.provider, &one.subject.rule_id)
                == (&other.subject.provider, &other.subject.rule_id)
        })
        .filter_map(|targets| {
            let subject = &targets.first()?.subject;
            let (provider, rule) = (subject.provider.as_deref()?, subject.rule_id.as_str());
            if !followed.contains(&(provider.to_owned(), rule.to_owned())) {
                return None;
            }
            let accounts = if provider == Provider::Aws.as_str() {
                accounts
            } else {
                &[]
            };
            let read: Vec<&RunRow> = targets
                .iter()
                .copied()
                .filter(|run| !accounts.iter().any(|account| account.left(run, end)))
                .collect();
            let is_custom = read.iter().any(|run| run.subject.kind == CUSTOM_RUN);
            let returned: Vec<&ReturnedRepository> = repositories
                .iter()
                .filter(|known| {
                    !is_custom
                        && match scheduled.get(known.repository_id.as_str()) {
                            Some(run) if rule == PULL_REQUESTS => {
                                known.unread(provider, &[*run], end)
                            }
                            _ => known.unread(provider, &read, end),
                        }
                })
                .collect();
            // The schedule reads a repository for the pull requests, not each of them.
            let is_missing = !is_custom
                && if rule == PULL_REQUESTS {
                    let runs: Vec<&RunRow> = scheduled.values().copied().collect();
                    let from = end - Duration::days(i64::from(PASS_COUNTS_DAYS));
                    runs.iter().any(|run| run.checked_at >= from)
                        && misses_target(chosen, provider, &runs, end)
                } else {
                    misses_target(chosen, provider, &read, end)
                };
            let is_doubted = (unread && rule == PULL_REQUESTS)
                || is_missing
                || (!is_custom && accounts.iter().any(|account| account.unread(&read, end)))
                || !returned.is_empty();
            let standing: Vec<&RunRow> = read
                .into_iter()
                .filter(|run| match run.result {
                    CheckStatus::NotApplicable => false,
                    _ => {
                        run.counts_in(position)
                            || returned.iter().any(|known| known.is_read_by(run))
                    }
                })
                .collect();
            let judged = |run: &RunRow| {
                if !run.counts_in(position) || (is_doubted && run.result == CheckStatus::Passed) {
                    CheckStatus::InsufficientEvidence
                } else {
                    run.result
                }
            };
            let worst = standing
                .iter()
                .max_by_key(|run| (severity(judged(run)), run.checked_at))?;
            Some(RecordedTest {
                provider: provider.to_owned(),
                rule_id: rule.to_owned(),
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
    let (providers, rules): (Vec<&str>, Vec<&str>) =
        rows.iter()
            .filter_map(|row| {
                Some((
                    row.subject.provider.as_deref()?,
                    row.subject.rule_id.as_str(),
                ))
            })
            .chain(deleted.iter().filter_map(|result| {
                Some((result.provider.as_deref()?, result.rule_id.as_deref()?))
            }))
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
/// today's results follow (`checks::result_counts`), and on every other result the steps in which
/// its repository was out of scope. A pass that has lapsed never counts again, so each step asks
/// about the others only. A step that ends today is judged at `now`.
async fn mark_lapsed_results(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &mut [RunRow],
    ends: &[DateTime<Utc>],
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let rule = format!(
        "SELECT run.row FROM unnest($2::text[], $3::bigint[], $4::timestamptz[], $6::text[], $7::check_status[])
             AS run(provider, row, checked_at, target, result)
         WHERE NOT {}",
        result_counts_at(
            "$1",
            "run.provider",
            "run.target",
            "run.result::text",
            "run.checked_at",
            "$5::timestamptz"
        )
    );
    // The rows are in the order of their steps: the latest on every target so far, by its place.
    let mut latest: HashMap<usize, usize> = HashMap::new();
    let mut next = 0;
    for (position, end) in ends.iter().enumerate() {
        while let Some(row) = rows
            .get(next)
            .filter(|row| usize::try_from(row.step).is_ok_and(|step| step <= position + 1))
        {
            if row.subject.provider.is_some() {
                latest.insert(row.place, next);
            }
            next += 1;
        }
        let (mut providers, mut places, mut checked) = (Vec::new(), Vec::new(), Vec::new());
        let (mut targets, mut results) = (Vec::new(), Vec::new());
        for (place, row) in latest
            .values()
            .filter_map(|place| Some((*place, rows.get(*place)?)))
        {
            if row.result != CheckStatus::NotApplicable && row.lapsed_in.is_none() {
                providers.push(row.subject.provider.as_deref());
                places.push(i64::try_from(place).unwrap_or(i64::MAX));
                checked.push(row.checked_at);
                // A scheduled run says what its pull requests do, so its failure counts as theirs.
                targets.push(if row.subject.kind == SCHEDULE_RUN {
                    format!("{}#", row.subject.target_id)
                } else {
                    row.subject.target_id.clone()
                });
                results.push(row.result);
            }
        }
        let lapsed: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(rule.as_str()))
            .bind(workspace)
            .bind(&providers)
            .bind(&places)
            .bind(&checked)
            .bind((*end).min(now))
            .bind(&targets)
            .bind(&results)
            .fetch_all(&mut *connection)
            .await?;
        for place in lapsed {
            if let Some(row) = usize::try_from(place)
                .ok()
                .and_then(|place| rows.get_mut(place))
            {
                if row.result == CheckStatus::Passed {
                    row.lapsed_in = Some(position);
                } else {
                    row.left_in.push(position);
                }
            }
        }
    }
    Ok(())
}

/// The custom tests that were not reported at the end of a step, by the rule the Tests page
/// follows: the latest result was older than the cadence in force then, or its source was gone.
/// A pass of theirs does not count there. A step that ends today is judged at `now`.
async fn unreported_tests(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[RunRow],
    ends: &[DateTime<Utc>],
    now: DateTime<Utc>,
) -> Result<Unreported, sqlx::Error> {
    let mut latest: BTreeMap<&str, Vec<Option<DateTime<Utc>>>> = BTreeMap::new();
    for row in rows
        .iter()
        .filter(|row| matches!(row.subject.kind.as_str(), CUSTOM_RUN | PUSHED_RUN))
    {
        let reported = latest
            .entry(row.subject.rule_id.as_str())
            .or_insert_with(|| vec![None; ends.len()]);
        // A run in a step counts from that step's end on; one before the period from the first.
        let from = usize::try_from(row.step).unwrap_or_default().max(1) - 1;
        for known in reported.iter_mut().skip(from) {
            *known = (*known).max(Some(row.checked_at));
        }
    }
    let (mut rules, mut positions, mut moments, mut reported) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (rule, steps) in latest {
        for (position, (at, end)) in steps.into_iter().zip(ends).enumerate() {
            let Some(at) = at else { continue };
            rules.push(rule);
            positions.push(i64::try_from(position).unwrap_or(i64::MAX));
            moments.push((*end).min(now));
            reported.push(at);
        }
    }
    let unreported: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT rule.id, step.position
         FROM unnest($2::text[], $3::bigint[], $4::timestamptz[], $5::timestamptz[])
             AS step(rule_id, position, at, reported_at)
         JOIN custom_rules rule ON (rule.workspace_id, rule.id) = ($1, step.rule_id)
         WHERE NOT {} OR {}",
        reported_at("step.reported_at", &cadence_in_force("step.at"), "step.at"),
        source_gone(
            "$1",
            &Source::provider_sql("rule.conditions"),
            "step.reported_at",
            "step.at",
        ),
    )))
    .bind(workspace)
    .bind(&rules)
    .bind(&positions)
    .bind(&moments)
    .bind(&reported)
    .fetch_all(connection)
    .await?;
    Ok(unreported
        .into_iter()
        .filter_map(|(rule, position)| Some((rule, usize::try_from(position).ok()?)))
        .collect())
}

async fn active_packs(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(PackRow, Activations)>, sqlx::Error> {
    let packs: Vec<PackRow> = sqlx::query_as(
        "SELECT p.id, p.origin, p.framework, p.edition, p.name FROM framework_packs p
         WHERE p.workspace_id = $1 AND NOT p.superseded AND COALESCE((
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

/// A result deleted since, and how long it could count.
#[derive(FromRow)]
struct DeletedResult {
    /// The connector that read it; none for a result a script reported.
    provider: Option<String>,
    /// `None` for one deleted before its test was kept.
    rule_id: Option<String>,
    checked_at: DateTime<Utc>,
    /// Until when a control's own test counted it.
    counted_until: DateTime<Utc>,
    /// Until when the test counts did: a custom test's pass counts for its cadence there.
    shown_until: DateTime<Utc>,
}

impl DeletedResult {
    /// Whether it was its target's latest result at `end`, and a control's own test counted it.
    fn counted_at(&self, end: DateTime<Utc>) -> bool {
        self.checked_at < end && self.counted_until >= end
    }

    /// What the test counts miss of it at the `ends` of the steps; nothing where its test is not
    /// one of the `followed` ones, or is read from the schedule's runs instead.
    fn missing(
        &self,
        followed: &HashSet<(String, String)>,
        ends: &[DateTime<Utc>],
    ) -> Option<MissingResult> {
        let key = match (&self.provider, &self.rule_id) {
            (_, None) => None,
            (_, Some(rule)) if rule.starts_with(RULE_ID_PREFIX) => Some((None, rule.clone())),
            (None, Some(_)) => return None,
            (Some(provider), Some(rule)) => {
                let is_shown = followed.contains(&(provider.clone(), rule.clone()))
                    && find(SHIPPED, rule).is_some_and(|rule| !rule.scheduled());
                Some((
                    Some(Provider::parse(provider).filter(|_| is_shown)?),
                    rule.clone(),
                ))
            }
        };
        let counted: Vec<bool> = ends
            .iter()
            .map(|end| self.checked_at < *end && self.shown_until >= *end)
            .collect();
        counted.contains(&true).then_some((key, counted))
    }
}

/// The results deleted since that could count in the period: until a later run on the target
/// replaced them or they were deleted, and a pass no longer than [`PASS_COUNTS_DAYS`] or, in a
/// custom test's counts, its cadence.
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
                               THEN checks.checked_at + make_interval(days => $4) END) AS counted_until,
                    least(deleted.replaced_at, checks.tombstoned_at,
                          CASE WHEN checks.status = 'passed'
                               THEN checks.checked_at + COALESCE(
                                        make_interval(hours => custom.cadence_hours),
                                        make_interval(days => $4)) END) AS shown_until
             FROM deleted_connector_results deleted
             JOIN checks ON (checks.workspace_id, checks.id) = (deleted.workspace_id, deleted.check_id)
             LEFT JOIN custom_rules custom
               ON (custom.workspace_id, custom.id) = (deleted.workspace_id, deleted.rule_id)
             WHERE deleted.workspace_id = $1 AND checks.tombstoned_at IS NOT NULL
               AND checks.status <> 'not_applicable' AND checks.checked_at < $3
         ) result WHERE greatest(result.counted_until, result.shown_until) > $2",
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
            // A result a script reported is no control's own test.
            (None, Some(_)) => {}
            (_, None) => return Ok(packs.iter().copied().collect()),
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

/// Waits for one of the [`REPORTS`], before the request takes a database connection.
async fn turn() -> Result<SemaphorePermit<'static>, AppError> {
    REPORTS
        .acquire()
        .await
        // The semaphore is never closed.
        .map_err(|_| database_unavailable(sqlx::Error::PoolClosed))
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
    let (step, spans) = steps(from, to);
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
    mark_lapsed_results(&mut *tx, workspace, &mut rows, &ends, now)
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
    let is_followed = |subject: &Subject| {
        subject
            .provider
            .as_ref()
            .is_some_and(|provider| followed.contains(&(provider.clone(), subject.rule_id.clone())))
    };
    let counted = |subject: &Subject| match subject.kind.as_str() {
        CONNECTOR_RUN => {
            find(SHIPPED, &subject.rule_id).is_some_and(|rule| !rule.scheduled())
                && is_followed(subject)
        }
        SCHEDULE_RUN => is_followed(subject),
        _ => true,
    };
    let accounts: Vec<AwsAccount> = sqlx::query_as(
        "SELECT account_id, added_at, removed_at FROM aws_accounts WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable)?;
    let unreported = unreported_tests(&mut *tx, workspace, &rows, &ends, now)
        .await
        .map_err(database_unavailable)?;
    let repositories: Vec<ReturnedRepository> = sqlx::query_as(
        "SELECT provider, repository_id, returned_at, dropped_at FROM connector_repositories_left
         WHERE workspace_id = $1 AND returned_at IS NOT NULL",
    )
    .bind(workspace)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable)?;
    let chosen: Vec<ChosenTarget> = sqlx::query_as(
        "SELECT asked.provider, known.target_id, chosen.since, NULL::timestamptz AS removed_at
         FROM unnest($2::text[]) AS asked(provider)
         CROSS JOIN LATERAL connector_known_targets($1, asked.provider) known
         LEFT JOIN LATERAL connector_chosen_targets($1, asked.provider) chosen USING (target_id)
         UNION ALL
         -- A past day keeps what it said of a never read subscription or project taken off since.
         SELECT provider, target_id, since, removed_at FROM connector_read_targets
         WHERE workspace_id = $1 AND removed_at IS NOT NULL",
    )
    .bind(workspace)
    .bind(
        crate::checks::CHOSEN_TARGET_PROVIDERS
            .map(Provider::as_str)
            .to_vec(),
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable)?;
    let tests = history(
        &rows,
        &ends,
        counted,
        &retired,
        &unreported,
        &accounts,
        &repositories,
        &chosen,
    );
    let missing: Vec<MissingResult> = deleted
        .iter()
        .filter_map(|result| result.missing(&followed, &ends))
        .collect();
    let packs = active_packs(&mut *tx, workspace)
        .await
        .map_err(database_unavailable)?;

    // The packs and steps without a figure because a result has been deleted.
    let mut gaps: HashSet<(i64, usize)> = HashSet::new();

    // Walk the steps once, carrying the latest run on every target forward.
    let mut requirements: HashMap<i64, Vec<Option<RequirementCount>>> = HashMap::new();
    let mut latest = LatestRuns::new();
    let mut scheduled: BTreeMap<&str, &RunRow> = BTreeMap::new();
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
        .filter(|row| {
            matches!(
                row.subject.kind.as_str(),
                CONNECTOR_RUN | CUSTOM_RUN | SCHEDULE_RUN
            )
        })
        .collect();
    let mut pending = connector_runs.into_iter().peekable();
    for (index, (span, end)) in spans.iter().zip(&ends).enumerate() {
        while let Some(row) =
            pending.next_if(|row| usize::try_from(row.step).is_ok_and(|step| step <= index + 1))
        {
            if row.subject.kind == SCHEDULE_RUN {
                scheduled.insert(row.subject.target_id.as_str(), row);
            } else if row.subject.provider.is_some() {
                latest.insert(row.place, row);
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
                    &repositories,
                    &chosen,
                    &scheduled,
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
                count(&tests, &missing, spans.len(), supports)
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
        tests: count(&tests, &missing, spans.len(), |_| true),
        connectors: providers
            .into_iter()
            .map(|provider| ConnectorTrend {
                provider,
                tests: count(&tests, &missing, spans.len(), |(of, _)| *of == provider),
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
    let report = turn().await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let window = window.map(|Extension(window)| window);
    let trends = compute(&mut tx, &member, window, &query).await?;
    tx.commit().await.map_err(database_unavailable)?;
    drop(report);
    Ok(Json(trends))
}

#[utoipa::path(
    get,
    path = "/api/workspace/trends/pdf",
    operation_id = "downloadTrendsPdf",
    params(
        ("from" = Option<NaiveDate>, Query, description = "First day of the period (UTC), 90 days by default"),
        ("to" = Option<NaiveDate>, Query, description = "Last day of the period (UTC), today by default and at the latest"),
        ("allowMissingCharacters" = Option<bool>, Query, description = "Take the file with a mark in the place of each character it cannot show")
    ),
    responses(
        (status = 200, description = "The period's figures as a PDF report for a management review", content_type = "application/pdf", body = Vec<u8>),
        (status = 400, description = "The period is not a range of days up to today of at most two years", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 422, description = "The PDF cannot show some characters of the text", body = MissingCharacters),
        (status = 500, description = "The report could not be read or written as PDF", body = ApiError)
    )
)]
pub async fn pdf(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<TrendsPdfQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let report = turn().await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let window = window.map(|Extension(window)| window);
    let period = TrendsQuery {
        from: query.from,
        to: query.to,
    };
    let trends = compute(&mut tx, &member, window, &period).await?;
    let logo = open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    drop(report);
    report::respond(&trends, logo, query.allow_missing_characters).await
}
