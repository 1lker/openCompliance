//! What the controls' own tests said at a past moment, from the runs the workspace still has: a past
//! day's readiness ([`super::readiness`]) and the Trends report read it here, so both follow the one
//! rule of today's results (`evidence_schedule::control_test_results`).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use chrono::{DateTime, NaiveTime, Utc};
use open_compliance_connectors::past_targets::{PastTargets, TargetRun};
use sqlx::{FromRow, PgConnection};

use super::readiness::{RecordedTest, last_day, packs_reading, packs_with_lost_evidence};
use crate::{
    AppError,
    checks::{CheckStatus, PASS_COUNTS_DAYS, result_counts_at},
    control_register::evidence_schedule::unread_github_window,
    custom_tests::RULE_ID_PREFIX,
    errors::database_unavailable,
};

/// What the tests said just before a past moment.
pub(super) struct PastTests {
    pub tests: Vec<RecordedTest>,
    /// The packs asked about of which a control read a result that counted then and has been deleted
    /// since: without it their figure can read too low, and too high where it was a failure.
    pub missing: HashSet<i64>,
}

/// The result every test the workspace followed then had just before `before`, a past moment, and which of
/// `packs` miss one.
pub(super) async fn tests_before(
    connection: &mut PgConnection,
    workspace: &str,
    packs: &[i64],
    before: DateTime<Utc>,
) -> Result<PastTests, AppError> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    // One step: the day the moment falls on, with every target's latest run before it.
    let start = last_day(before).and_time(NaiveTime::MIN).and_utc();
    let ends = [before];
    let mut rows = runs(connection, workspace, &[start], before)
        .await
        .map_err(database_unavailable)?;
    mark_lapsed_results(connection, workspace, &mut rows, &ends, now)
        .await
        .map_err(database_unavailable)?;
    let deleted = deleted_results(connection, workspace, start, before)
        .await
        .map_err(database_unavailable)?;
    let followed = followed_tests(connection, workspace, &rows, &deleted, Some(before))
        .await
        .map_err(database_unavailable)?;
    let targets = PastTargets::load(connection, workspace)
        .await
        .map_err(database_unavailable)?;
    let unread = unread_windows(connection, workspace, &ends)
        .await
        .map_err(database_unavailable)?;
    let mut latest = LatestRuns::new();
    let mut scheduled: BTreeMap<&str, &RunRow> = BTreeMap::new();
    for row in &rows {
        match row.subject.kind.as_str() {
            SCHEDULE_RUN => {
                scheduled.insert(row.subject.target_id.as_str(), row);
            }
            CONNECTOR_RUN | CUSTOM_RUN if row.subject.provider.is_some() => {
                latest.insert(row.place, row);
            }
            _ => {}
        }
    }
    let tests = recorded_tests(
        &latest,
        &followed,
        0,
        unread.first().copied().unwrap_or_default(),
        &targets,
        &scheduled,
        before,
    );
    let missing =
        packs_missing_results(connection, workspace, &deleted, &followed, packs, before).await?;
    Ok(PastTests { tests, missing })
}

/// Whether a GitHub repository's pull requests had not all been read at each of `ends`, in order.
pub async fn unread_windows(
    connection: &mut PgConnection,
    workspace: &str,
    ends: &[DateTime<Utc>],
) -> Result<Vec<bool>, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM unnest($2::timestamptz[]) WITH ORDINALITY AS step(at, position)
         ORDER BY step.position",
        unread_github_window("$1", "step.at")
    )))
    .bind(workspace)
    .bind(ends)
    .fetch_all(connection)
    .await
}

/// A test on one target. Its runs share it: a period can hold hundreds of thousands of them. In
/// order, the targets of one test follow each other.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, FromRow)]
pub struct Subject {
    pub provider: Option<String>,
    pub rule_id: String,
    pub target_id: String,
    pub kind: String,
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
pub struct RunRow {
    /// 1 for the first step of the period; 0 for the latest run before it.
    pub step: i32,
    pub subject: Arc<Subject>,
    /// The subject's place among all of them, in order.
    pub place: usize,
    pub check_id: Option<String>,
    pub result: CheckStatus,
    pub checked_at: DateTime<Utc>,
    /// The position of the first step at whose end the run, a pass, no longer counted.
    pub lapsed_in: Option<usize>,
    /// The steps at whose end the run, which did not pass, did not count: its repository was out of
    /// scope, or back in scope and not read again. A GitHub pull request's counts again after that.
    pub left_in: Vec<usize>,
}

impl RunRow {
    /// Whether the run still counted at the end of the step at `position`.
    pub fn counts_in(&self, position: usize) -> bool {
        self.lapsed_in.is_none_or(|lapsed| position < lapsed) && !self.left_in.contains(&position)
    }
}

/// A connector's run, which also decides whether a control's own test held.
pub const CONNECTOR_RUN: &str = "connector";
/// A run of a custom test on connected data: the same, listed with the custom tests.
pub const CUSTOM_RUN: &str = "custom";
/// A custom test's result a script pushed.
pub const PUSHED_RUN: &str = "pushed";
/// A scheduled run of the GitHub change approval test, which the Tests page reads in place of its
/// results per pull request.
pub const SCHEDULE_RUN: &str = "schedule";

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
pub async fn runs(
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

/// How bad a result is: the worst target decides a test.
pub fn severity(result: CheckStatus) -> u8 {
    match result {
        CheckStatus::Failed => 3,
        CheckStatus::InsufficientEvidence => 2,
        CheckStatus::Passed => 1,
        CheckStatus::NotApplicable => 0,
    }
}

/// The GitHub change approval test, whose results are read per pull request.
const PULL_REQUESTS: &str = crate::connector_contract::github::RULE.id;

impl TargetRun for RunRow {
    fn target_id(&self) -> &str {
        &self.subject.target_id
    }

    fn checked_at(&self) -> DateTime<Utc> {
        self.checked_at
    }
}

/// The latest connector run on every target, by the subject's place: a test's targets follow each
/// other.
pub type LatestRuns<'a> = BTreeMap<usize, &'a RunRow>;

/// What each connector test said at the end of a step, by the rule a control's own tests follow
/// (`evidence_schedule::control_test_results`): the worst across the latest run on every target,
/// leaving out the passes that no longer counted then and a run that was not applicable.
/// A pull request's pass reads as insufficient evidence while a repository's window was `unread`,
/// and any pass while one of the `targets` was not read ([`PastTargets::leaves_unread`]), for the
/// pull requests by the `scheduled` runs. That repository's own old result reads the same.
#[allow(clippy::too_many_arguments)]
pub fn recorded_tests(
    latest: &LatestRuns<'_>,
    followed: &HashSet<(String, String)>,
    position: usize,
    unread: bool,
    targets: &PastTargets,
    scheduled: &BTreeMap<&str, &RunRow>,
    end: DateTime<Utc>,
) -> Vec<RecordedTest> {
    let latest: Vec<&RunRow> = latest.values().copied().collect();
    latest
        .chunk_by(|one, other| {
            (&one.subject.provider, &one.subject.rule_id)
                == (&other.subject.provider, &other.subject.rule_id)
        })
        .filter_map(|test_runs| {
            let subject = &test_runs.first()?.subject;
            let (provider, rule) = (subject.provider.as_deref()?, subject.rule_id.as_str());
            if !followed.contains(&(provider.to_owned(), rule.to_owned())) {
                return None;
            }
            let read: Vec<&RunRow> = test_runs
                .iter()
                .copied()
                .filter(|run| !targets.account_left(provider, *run, end))
                .collect();
            let is_custom = read.iter().any(|run| run.subject.kind == CUSTOM_RUN);
            let returned = if is_custom {
                Vec::new()
            } else {
                targets.returned_unread(provider, rule, &read, scheduled, end)
            };
            let is_doubted = (unread && rule == PULL_REQUESTS)
                || (!is_custom && targets.leaves_unread(provider, rule, &read, scheduled, end));
            let standing: Vec<&RunRow> = read
                .into_iter()
                .filter(|run| match run.result {
                    CheckStatus::NotApplicable => false,
                    _ => {
                        run.counts_in(position)
                            || returned.iter().any(|known| known.is_read_by(*run))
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

/// Every connector test and custom test that has a run, or had one deleted since, and that the
/// workspace followed just before `before`, or follows today when it is `None`.
pub async fn followed_tests(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[RunRow],
    deleted: &[DeletedResult],
    before: Option<DateTime<Utc>>,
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
         WHERE test_rule_needed($1, rule.provider, rule.id, $4)",
    )
    .bind(workspace)
    .bind(&providers)
    .bind(&rules)
    .bind(before)
    .fetch_all(connection)
    .await?;
    Ok(followed.into_iter().collect())
}

/// Notes on every connector's pass the first step at whose end it no longer counted, by the rule
/// today's results follow (`checks::result_counts`), and on every other result the steps in which
/// its repository was out of scope. A pass that has lapsed never counts again, so each step asks
/// about the others only. A step that ends today is judged at `now`.
pub async fn mark_lapsed_results(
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

/// A result deleted since, and how long it could count.
#[derive(FromRow)]
pub struct DeletedResult {
    /// The connector that read it; none for a result a script reported.
    pub provider: Option<String>,
    /// `None` for one deleted before its test was kept.
    pub rule_id: Option<String>,
    pub checked_at: DateTime<Utc>,
    /// Until when a control's own test counted it.
    pub counted_until: DateTime<Utc>,
    /// Until when the test counts did: a custom test's pass counts for its cadence there.
    pub shown_until: DateTime<Utc>,
}

impl DeletedResult {
    /// Whether it was its target's latest result at `end`, and a control's own test counted it.
    pub fn counted_at(&self, end: DateTime<Utc>) -> bool {
        self.checked_at < end && self.counted_until >= end
    }
}

/// The results deleted since that could count in the period: until a later run on the target
/// replaced them or they were deleted, and a pass no longer than [`PASS_COUNTS_DAYS`] or, in a
/// custom test's counts, its cadence.
pub async fn deleted_results(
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
               AND checks.checked_at < $3
               -- A run with nothing to test counts for nothing, but it kept an older result from counting.
               AND (checks.status <> 'not_applicable' OR EXISTS (
                        SELECT 1 FROM connector_check_records older
                        JOIN checks kept ON (kept.workspace_id, kept.id) = (older.workspace_id, older.check_id)
                        WHERE (older.workspace_id, older.provider, older.rule_id)
                            = (deleted.workspace_id, deleted.provider, deleted.rule_id)
                          AND kept.tombstoned_at IS NULL AND kept.status <> 'not_applicable'
                          AND kept.checked_at < checks.checked_at))
         ) result WHERE greatest(result.counted_until, result.shown_until) > $2",
    )
    .bind(workspace)
    .bind(from)
    .bind(end)
    .bind(PASS_COUNTS_DAYS)
    .fetch_all(connection)
    .await
}

/// The packs that have no figure as of the past moment `end`: a control of theirs
/// read a test of which a result that counted then has been deleted since, or its attached evidence of
/// that moment has lost something since ([`packs_with_lost_evidence`]). Every pack, where
/// the deleted result's test is not known. A deleted result keeps its test, not its target or what
/// it failed on, so the figure cannot be read from what is left.
pub async fn packs_missing_results(
    connection: &mut PgConnection,
    workspace: &str,
    deleted: &[DeletedResult],
    followed: &HashSet<(String, String)>,
    packs: &[i64],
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
    let mut missing = packs_with_lost_evidence(connection, workspace, packs, end).await?;
    if !rules.is_empty() {
        let rules: Vec<&str> = rules.into_iter().collect();
        missing.extend(packs_reading(connection, workspace, packs, &rules, end).await?);
    }
    Ok(missing)
}
