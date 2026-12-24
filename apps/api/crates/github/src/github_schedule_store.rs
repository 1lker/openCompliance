use std::{collections::HashSet, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Row, Transaction, types::Json};
use utoipa::ToSchema;

use crate::{
    access::DEMO_WORKSPACE,
    checks::CheckSummary,
    collection_catch_up::{CoverageLag, Resume, coverage_state},
    connector_contract::{
        Outcome as ContractOutcome, Provider,
        github::pull_request_number_sql,
        schedule::{FIRST_INTERVAL_HOURS, INTERVAL_HOURS, LEASE_SECONDS, may_claim},
        store::{CheckAlertSubject, check_failed_dedupe_key, emit_check_failed_if_eligible},
    },
    github_approval::{Outcome, RULE_VERSION},
};

use open_compliance_core::limits::PAGE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub installation_id: NonZeroU64,
    pub repository_id: NonZeroU64,
}

/// One claimed due time of a workspace's schedule. The job collects every selected
/// repository of the installation in turn, each under its own lease.
#[derive(Debug)]
pub struct Job {
    pub(crate) workspace: String,
    pub(crate) installation_id: NonZeroU64,
    pub(crate) from: DateTime<Utc>,
    pub(crate) due_at: DateTime<Utc>,
    pub fence: i64,
}

impl Job {
    /// Shared `check_failed` outbox batch key for every PR capture window and settings check
    /// recorded by this scheduled GitHub run (Decision 8).
    pub(crate) fn alert_batch_key(&self) -> String {
        format!(
            "check_failed:github:schedule:{}:{}",
            self.installation_id,
            self.due_at.timestamp_micros()
        )
    }
}

pub(crate) struct Completion {
    pub(crate) window_from: DateTime<Utc>,
    pub(crate) outcome: Outcome,
    pub(crate) complete: bool,
    pub(crate) reason: Option<&'static str>,
    pub(crate) check_ids: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScheduleSettings {
    pub(crate) enabled: bool,
    pub(crate) interval_hours: i32,
    pub(crate) next_run_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScheduledSourceScope {
    /// Immutable GitHub App installation ID, represented as a decimal string.
    pub(crate) installation_id: String,
    /// Immutable GitHub repository ID, represented as a decimal string.
    pub(crate) repository_id: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleRun {
    pub id: String,
    /// Compare source scope across runs even when the repository display name changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) source_scope: Option<ScheduledSourceScope>,
    pub(crate) due_at: DateTime<Utc>,
    pub(crate) observed_at: DateTime<Utc>,
    pub window_from: DateTime<Utc>,
    pub(crate) window_until: DateTime<Utc>,
    pub(crate) rule_version: String,
    pub result: Outcome,
    pub complete: bool,
    pub reason: Option<String>,
    pub check_ids: Vec<String>,
    /// Recorded metadata for checks linked to this run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) checks: Vec<CheckSummary>,
}

#[derive(Debug)]
pub struct ScheduleHistory {
    pub(crate) schedule: Option<ScheduleSettings>,
    pub coverage: Option<CoverageLag>,
    pub(crate) installation_id: Option<NonZeroU64>,
    /// A run holds the schedule's lease now.
    pub running: bool,
    pub runs: Vec<ScheduleRun>,
    pub(crate) next_before: Option<String>,
}

/// Serialize the default with operator saves even before a workspace has a schedule row.
/// Check Activity in a separate statement so a waiting transaction sees the committed choice.
async fn lock_schedule(
    database: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('github-schedule:' || $1::text, 0))",
    )
    .bind(workspace)
    .execute(database)
    .await?;
    Ok(())
}

/// The workspace clock covers every selection on the active installation. As in configure,
/// its first repository identifies the scope and its first window starts now.
pub(crate) async fn schedule_selected(
    database: &mut sqlx::PgConnection,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<(), sqlx::Error> {
    lock_schedule(database, workspace).await?;
    // Without a row, a prior opt-out lives only in Activity. Purged history is inconclusive.
    // An existing row is authoritative: move it only on reinstall and fence the old worker.
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, interval_hours, enabled, start_at, next_due_at)
         SELECT repo.workspace_id, repo.installation_id, repo.repository_id, $3, true,
                statement_timestamp(), statement_timestamp() + make_interval(hours => $3)
         FROM github_repositories repo
         LEFT JOIN github_check_schedules saved ON saved.workspace_id = repo.workspace_id
         WHERE repo.workspace_id = $1 AND repo.installation_id = $2::text::numeric
           AND repo.decision = 'selected'
           AND (saved.installation_id <> repo.installation_id OR (
               saved.workspace_id IS NULL
               AND NOT EXISTS (SELECT 1 FROM access_events WHERE workspace_id = $1 AND kind = $4)
               AND NOT EXISTS (SELECT 1 FROM evidence_retention_tombstones
                               WHERE workspace_id = $1 AND evidence_class = 'activity_log')
           ))
         ORDER BY repo.decided_at, repo.repository_id LIMIT 1
         ON CONFLICT (workspace_id) DO UPDATE SET
             installation_id = EXCLUDED.installation_id, repository_id = EXCLUDED.repository_id,
             start_at = EXCLUDED.start_at,
             next_due_at = EXCLUDED.start_at + make_interval(hours => github_check_schedules.interval_hours),
             lease_expires_at = NULL, claim_fence = github_check_schedules.claim_fence + 1
         WHERE github_check_schedules.installation_id <> EXCLUDED.installation_id",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(FIRST_INTERVAL_HOURS)
    .bind(crate::github_schedule::SCHEDULE_CONFIGURED)
    .execute(database)
    .await?;
    Ok(())
}

pub async fn configure(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    scope: Option<Scope>,
    interval_hours: i32,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    if workspace == DEMO_WORKSPACE
        || !INTERVAL_HOURS.contains(&interval_hours)
        || (enabled && scope.is_none())
    {
        return Err(sqlx::Error::Protocol(
            "invalid GitHub schedule configuration".into(),
        ));
    }

    lock_schedule(transaction, workspace).await?;
    if let Some(scope) = scope {
        sqlx::query(
            "INSERT INTO github_check_schedules
                (workspace_id, installation_id, repository_id, interval_hours, enabled, start_at, next_due_at)
             VALUES ($1, $2::text::numeric, $3::text::numeric, $4, $5,
                     statement_timestamp(), statement_timestamp() + make_interval(hours => $4))
             ON CONFLICT (workspace_id) DO UPDATE SET
                start_at = CASE
                    WHEN github_check_schedules.installation_id = EXCLUDED.installation_id
                    THEN github_check_schedules.start_at ELSE EXCLUDED.start_at END,
                installation_id = EXCLUDED.installation_id,
                repository_id = EXCLUDED.repository_id,
                interval_hours = EXCLUDED.interval_hours,
                enabled = EXCLUDED.enabled,
                next_due_at = EXCLUDED.next_due_at,
                lease_expires_at = NULL,
                claim_fence = github_check_schedules.claim_fence + 1
             WHERE (github_check_schedules.installation_id, github_check_schedules.repository_id,
                    github_check_schedules.interval_hours, github_check_schedules.enabled)
                 IS DISTINCT FROM (EXCLUDED.installation_id, EXCLUDED.repository_id, EXCLUDED.interval_hours, EXCLUDED.enabled)",
        )
        .bind(workspace)
        .bind(scope.installation_id.to_string())
        .bind(scope.repository_id.to_string())
        .bind(interval_hours)
        .bind(enabled)
        .execute(&mut **transaction)
        .await?;
    } else {
        sqlx::query(
            "UPDATE github_check_schedules
             SET enabled = false, lease_expires_at = NULL, claim_fence = claim_fence + 1
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

pub async fn claim(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<Option<Job>, sqlx::Error> {
    let row: Option<(DateTime<Utc>, DateTime<Utc>, i64)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "UPDATE github_check_schedules
         SET claim_fence = claim_fence + 1,
             lease_expires_at = statement_timestamp() + make_interval(secs => $3)
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND enabled
           AND next_due_at <= statement_timestamp()
           AND {}
         RETURNING start_at, next_due_at, claim_fence",
            may_claim("lease_expires_at")
        )))
        .bind(workspace)
        .bind(installation.to_string())
        .bind(f64::from(LEASE_SECONDS))
        .fetch_optional(&mut **transaction)
        .await?;
    Ok(row.map(|(from, due_at, fence)| Job {
        workspace: workspace.to_owned(),
        installation_id: installation,
        from,
        due_at,
        fence,
    }))
}

/// Claims a run now, for Run again. It stands in for the next scheduled run, which is due one
/// interval later, and collects also while the schedule is off. `None` while a run is under way,
/// or when the schedule belongs to another installation.
pub(crate) async fn claim_now(
    database: &mut sqlx::PgConnection,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<Option<Job>, sqlx::Error> {
    lock_schedule(database, workspace).await?;
    // Turned off before the first selection, the schedule has no row yet to hold the run.
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, interval_hours, enabled, start_at, next_due_at)
         SELECT $1, $2::text::numeric, (array_agg(repository_id ORDER BY decided_at, repository_id))[1],
                $3, false, min(COALESCE(decided_at, observed_at)), statement_timestamp()
         FROM github_repositories
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND decision = 'selected'
         HAVING min(COALESCE(decided_at, observed_at)) < statement_timestamp()
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(FIRST_INTERVAL_HOURS)
    .execute(&mut *database)
    .await?;
    let row: Option<(DateTime<Utc>, DateTime<Utc>, i64)> = sqlx::query_as(
        "UPDATE github_check_schedules
         SET claim_fence = claim_fence + 1,
             next_due_at = statement_timestamp(),
             lease_expires_at = statement_timestamp() + make_interval(secs => $3)
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND start_at < statement_timestamp()
           AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())
         RETURNING start_at, next_due_at, claim_fence",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(database)
    .await?;
    Ok(row.map(|(from, due_at, fence)| Job {
        workspace: workspace.to_owned(),
        installation_id: installation,
        from,
        due_at,
        fence,
    }))
}

/// Gives the next repository of a claimed job, or its settings tests, a full lease of its own.
/// False when the claim was lost.
pub(crate) async fn renew_lease(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
) -> Result<bool, sqlx::Error> {
    if !lock_claim(transaction, job).await? {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE github_check_schedules
         SET lease_expires_at = statement_timestamp() + make_interval(secs => $2)
         WHERE workspace_id = $1",
    )
    .bind(&job.workspace)
    .bind(f64::from(LEASE_SECONDS))
    .execute(&mut **transaction)
    .await?;
    Ok(true)
}

/// Whether a repository's run for the job's due time is already recorded, by a worker whose
/// claim lapsed after recording it.
pub(crate) async fn recorded(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
    repository_id: NonZeroU64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM github_scheduled_check_runs
                        WHERE workspace_id = $1 AND installation_id = $2::text::numeric
                          AND repository_id = $3::text::numeric AND due_at = $4)",
    )
    .bind(&job.workspace)
    .bind(job.installation_id.to_string())
    .bind(repository_id.to_string())
    .bind(job.due_at)
    .fetch_one(&mut **transaction)
    .await
}

/// Holds the claim until the transaction ends. Turning the schedule off, or saving it anew, moves
/// the fence, so a claim on a schedule that was already off stands.
pub(crate) async fn lock_claim(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM github_check_schedules
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND start_at = $3 AND next_due_at = $4 AND claim_fence = $5
           AND next_due_at <= statement_timestamp() AND lease_expires_at > statement_timestamp()
         FOR UPDATE",
    )
    .bind(&job.workspace)
    .bind(job.installation_id.to_string())
    .bind(job.from)
    .bind(job.due_at)
    .bind(job.fence)
    .fetch_optional(&mut **transaction)
    .await
    .map(|current| current.is_some())
}

/// Records one repository's run of a claimed job, and raises a collection alert when it makes
/// that repository's incomplete streak reach `alert_after` runs. Returns the run ID.
pub(crate) async fn record_run(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
    repository_id: NonZeroU64,
    completion: Completion,
    alert_after: u32,
) -> Result<i64, sqlx::Error> {
    if !lock_claim(transaction, job).await? {
        return Err(sqlx::Error::RowNotFound);
    }
    let outcome = match completion.outcome {
        Outcome::Passed => "passed",
        Outcome::Failed => "failed",
        Outcome::InsufficientEvidence => "insufficient_evidence",
    };
    // The schedule row is locked, so run IDs of one workspace are assigned in order.
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO github_scheduled_check_runs
            (workspace_id, id, installation_id, repository_id, due_at, window_from, rule_version, outcome, complete, reason)
         SELECT $1, COALESCE(max(existing.id), 0) + 1, $2::text::numeric, $3::text::numeric, $4, $5, $6,
                $7::text::check_status, $8, $9
         FROM github_scheduled_check_runs existing WHERE existing.workspace_id = $1
         RETURNING id",
    )
    .bind(&job.workspace)
    .bind(job.installation_id.to_string())
    .bind(repository_id.to_string())
    .bind(job.due_at)
    .bind(completion.window_from)
    .bind(RULE_VERSION)
    .bind(outcome)
    .bind(completion.complete)
    .bind(completion.reason)
    .fetch_one(&mut **transaction)
    .await?;

    sqlx::query(
        "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
         SELECT $1, $2, check_id FROM unnest($3::text[]) AS checks(check_id)
         ON CONFLICT DO NOTHING",
    )
    .bind(&job.workspace)
    .bind(run_id)
    .bind(&completion.check_ids)
    .execute(&mut **transaction)
    .await?;

    if !completion.check_ids.is_empty() && job.workspace != DEMO_WORKSPACE {
        emit_scheduled_run_check_alerts(transaction, job, &completion.check_ids).await?;
    }

    if !completion.complete {
        sqlx::query(
            "INSERT INTO collection_alerts (workspace_id, source, kind, run_id, incomplete_runs, reason)
             SELECT $1, 'github', 'consecutive_incomplete_runs', $2, streak.runs, $4
             FROM (SELECT count(*)::integer AS runs FROM github_scheduled_check_runs run
                   WHERE run.workspace_id = $1 AND run.repository_id = $5::text::numeric AND NOT run.complete
                     AND run.id > COALESCE((SELECT max(done.id) FROM github_scheduled_check_runs done
                                            WHERE done.workspace_id = $1 AND done.complete
                                              AND done.repository_id = $5::text::numeric), 0)) streak
             WHERE streak.runs = $3",
        )
        .bind(&job.workspace)
        .bind(run_id)
        .bind(i32::try_from(alert_after).unwrap_or(i32::MAX))
        .bind(completion.reason)
        .bind(repository_id.to_string())
        .execute(&mut **transaction)
        .await?;
    }
    Ok(run_id)
}

#[derive(FromRow)]
struct ScheduledRunCheckRow {
    id: String,
    title: String,
    repository: String,
    status: String,
    provider: Option<String>,
    rule_id: Option<String>,
    target_id: Option<String>,
    target_name: Option<String>,
    pull_request: Option<String>,
}

/// Emits `check_failed` outbox events for eligible newly failed or insufficient-evidence checks
/// linked to this scheduled run that do not already have a `notification_events` row. Checks
/// emitted during scheduled window capture already carry `job.alert_batch_key()`, and pre-existing
/// events are never rewritten or re-evaluated.
async fn emit_scheduled_run_check_alerts(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
    check_ids: &[String],
) -> Result<(), sqlx::Error> {
    let mut seen = HashSet::with_capacity(check_ids.len());
    let mut unique_ids = Vec::with_capacity(check_ids.len());
    let mut dedupe_keys = Vec::with_capacity(check_ids.len());
    for check_id in check_ids {
        if seen.insert(check_id.as_str()) {
            unique_ids.push(check_id.clone());
            dedupe_keys.push(check_failed_dedupe_key(check_id));
        }
    }
    if unique_ids.is_empty() {
        return Ok(());
    }

    let batch_key = job.alert_batch_key();
    let pull_request_sql = pull_request_number_sql("rec");
    let query = format!(
        "SELECT c.id, c.title, c.repository, c.status::text AS status,
                rec.provider, rec.rule_id, rec.target_id, rec.target_name,
                CASE WHEN rec.provider = 'github' AND rec.rule_id = 'github.change-approval'
                     THEN {pull_request_sql}
                END AS pull_request
         FROM unnest($2::text[], $3::text[]) AS candidate(check_id, dedupe_key)
         JOIN checks c
           ON (c.workspace_id, c.id) = ($1, candidate.check_id)
         LEFT JOIN connector_check_records rec
           ON (rec.workspace_id, rec.check_id) = (c.workspace_id, c.id)
         WHERE c.tombstoned_at IS NULL
           AND c.status IN ('failed', 'insufficient_evidence')
           AND NOT EXISTS (
               SELECT 1
               FROM notification_events existing
               WHERE existing.workspace_id = $1
                 AND existing.dedupe_key = candidate.dedupe_key
           )
         ORDER BY c.checked_at, c.id"
    );
    let rows: Vec<ScheduledRunCheckRow> = sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
        .bind(&job.workspace)
        .bind(&unique_ids)
        .bind(&dedupe_keys)
        .fetch_all(&mut **transaction)
        .await?;

    for row in rows {
        let outcome = match row.status.as_str() {
            "failed" => ContractOutcome::Failed,
            "insufficient_evidence" => ContractOutcome::InsufficientEvidence,
            _ => continue,
        };
        let subject = match (
            row.provider.as_deref().and_then(Provider::parse),
            row.rule_id.as_deref(),
            row.target_id.as_deref(),
            row.target_name.as_deref(),
        ) {
            (Some(provider), Some(rule_id), Some(target_id), Some(target_name)) => {
                CheckAlertSubject::Connector {
                    provider,
                    rule_id,
                    target_id,
                    target_name,
                    pull_request: row.pull_request.as_deref().and_then(|n| n.parse().ok()),
                }
            }
            _ => CheckAlertSubject::Standalone {
                provider: Some(Provider::Github),
                target_name: &row.repository,
            },
        };
        emit_check_failed_if_eligible(
            transaction,
            &job.workspace,
            &row.id,
            &row.title,
            outcome,
            &batch_key,
            subject,
        )
        .await?;
    }
    Ok(())
}

/// Ends a claimed job: the next due time is one interval later, or once the wait a
/// catch-up asked for has passed, never sooner.
pub(crate) async fn advance(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
    resume: Resume,
) -> Result<(), sqlx::Error> {
    if !lock_claim(transaction, job).await? {
        return Err(sqlx::Error::RowNotFound);
    }
    let resume_after = match resume {
        Resume::Interval => None,
        Resume::After(wait) => Some(wait.as_secs_f64()),
    };
    sqlx::query(
        "UPDATE github_check_schedules
         SET next_due_at = CASE WHEN $2::double precision IS NULL
                 THEN next_due_at + make_interval(hours => interval_hours)
                 ELSE statement_timestamp() + make_interval(secs => $2)
             END,
             lease_expires_at = NULL
         WHERE workspace_id = $1",
    )
    .bind(&job.workspace)
    .bind(resume_after)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub async fn read(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    before: Option<i64>,
) -> Result<ScheduleHistory, sqlx::Error> {
    let settings = sqlx::query(
        "SELECT enabled, interval_hours, CASE WHEN enabled THEN next_due_at END AS next_run_at,
                installation_id::text AS installation_id,
                COALESCE(lease_expires_at > statement_timestamp(), false) AS running
         FROM github_check_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .try_map(|row: sqlx::postgres::PgRow| {
        let installation_id = row
            .try_get::<String, _>("installation_id")?
            .parse()
            .map_err(|_| sqlx::Error::Protocol("invalid scheduled installation ID".into()))?;
        Ok((
            ScheduleSettings::from_row(&row)?,
            installation_id,
            row.try_get("running")?,
        ))
    })
    .fetch_optional(&mut **transaction)
    .await?;
    let (schedule, installation_id, running) = match settings {
        Some((schedule, installation_id, running)) => {
            (Some(schedule), Some(installation_id), running)
        }
        None => (None, None, false),
    };
    let coverage = read_coverage(transaction, workspace).await?;
    let mut runs = sqlx::query(
        "SELECT run.id::text AS id, run.due_at, run.recorded_at, run.window_from, run.rule_version,
                run.installation_id::text AS installation_id, run.repository_id::text AS repository_id,
                to_jsonb(run.outcome) AS result, run.complete, run.reason,
                COALESCE(linked.check_ids, ARRAY[]::text[]) AS check_ids,
                COALESCE(linked.checks, '[]'::jsonb) AS checks
         FROM github_scheduled_check_runs run
         CROSS JOIN LATERAL (
            SELECT array_agg(link.check_id ORDER BY link.check_id) AS check_ids,
                   jsonb_agg(jsonb_build_object(
                       'id', c.id, 'title', c.title, 'repository', c.repository,
                       'checkedAt', c.checked_at, 'status', c.status
                   ) ORDER BY link.check_id) AS checks
            FROM github_scheduled_check_run_checks link
            JOIN checks c ON (c.workspace_id, c.id) = (link.workspace_id, link.check_id)
            WHERE link.workspace_id = run.workspace_id AND link.run_id = run.id
         ) linked
         WHERE run.workspace_id = $1 AND ($2::bigint IS NULL OR run.id < $2)
         ORDER BY run.id DESC LIMIT $3",
    )
    .bind(workspace)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .try_map(|row: sqlx::postgres::PgRow| {
        let due_at = row.try_get("due_at")?;
        let Json(result) = row.try_get("result")?;
        let Json(checks) = row.try_get("checks")?;
        Ok(ScheduleRun {
            id: row.try_get("id")?,
            source_scope: Some(ScheduledSourceScope {
                installation_id: row.try_get("installation_id")?,
                repository_id: row.try_get("repository_id")?,
            }),
            due_at,
            observed_at: row.try_get("recorded_at")?,
            window_from: row.try_get("window_from")?,
            window_until: due_at,
            rule_version: row.try_get("rule_version")?,
            result,
            complete: row.try_get("complete")?,
            reason: row.try_get("reason")?,
            check_ids: row.try_get("check_ids")?,
            checks,
        })
    })
    .fetch_all(&mut **transaction)
    .await?;

    let has_more = runs.len() > PAGE_SIZE;
    runs.truncate(PAGE_SIZE);
    let next_before = if has_more {
        runs.last().map(|run| run.id.clone())
    } else {
        None
    };
    Ok(ScheduleHistory {
        schedule,
        coverage,
        installation_id,
        running,
        runs,
        next_before,
    })
}

#[derive(FromRow)]
struct CoverageRow {
    as_of: DateTime<Utc>,
    start_at: DateTime<Utc>,
    interval_hours: i32,
    checkpoint: Option<DateTime<Utc>>,
    incomplete_runs: i64,
    reason: Option<String>,
}

async fn read_coverage(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
) -> Result<Option<CoverageLag>, sqlx::Error> {
    // Collection is as current as its least current selected repository. While nothing in
    // the installation is decided, the repository the schedule was configured for is the one
    // collected.
    let row: Option<CoverageRow> = sqlx::query_as(
        "WITH schedule AS (
            SELECT * FROM github_check_schedules WHERE workspace_id = $1 AND enabled
         ), repos AS (
            SELECT repo.repository_id FROM github_repositories repo
            JOIN schedule ON repo.workspace_id = schedule.workspace_id
                         AND repo.installation_id = schedule.installation_id
            WHERE repo.decision = 'selected'
            UNION ALL
            SELECT schedule.repository_id FROM schedule
            WHERE schedule.repository_id IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM github_repositories repo
                              WHERE repo.workspace_id = schedule.workspace_id
                                AND repo.installation_id = schedule.installation_id
                                AND repo.decision IS NOT NULL)
         ), per_repo AS (
            SELECT scope.checkpoint, streak.incomplete_runs, streak.reason
            FROM repos CROSS JOIN schedule
            LEFT JOIN github_collection_checkpoints scope
              ON (scope.workspace_id, scope.installation_id, scope.repository_id) =
                 (schedule.workspace_id, schedule.installation_id, repos.repository_id)
            CROSS JOIN LATERAL (
               SELECT count(*) AS incomplete_runs,
                      (array_agg(run.reason ORDER BY run.id DESC))[1] AS reason
               FROM github_scheduled_check_runs run
               WHERE run.workspace_id = schedule.workspace_id AND NOT run.complete
                 AND run.repository_id = repos.repository_id
                 AND run.id > COALESCE((SELECT max(done.id) FROM github_scheduled_check_runs done
                                        WHERE done.workspace_id = schedule.workspace_id AND done.complete
                                          AND done.repository_id = repos.repository_id), 0)
            ) streak
         )
         SELECT statement_timestamp() AS as_of, schedule.start_at, schedule.interval_hours,
                CASE WHEN bool_or(per_repo.checkpoint IS NULL) THEN NULL
                     ELSE min(per_repo.checkpoint) END AS checkpoint,
                COALESCE(max(per_repo.incomplete_runs), 0) AS incomplete_runs,
                (array_agg(per_repo.reason ORDER BY per_repo.incomplete_runs DESC)
                     FILTER (WHERE per_repo.reason IS NOT NULL))[1] AS reason
         FROM schedule LEFT JOIN per_repo ON true
         GROUP BY schedule.start_at, schedule.interval_hours",
    )
    .bind(workspace)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(row.map(|row| CoverageLag {
        state: coverage_state(
            row.checkpoint,
            row.start_at,
            row.as_of,
            chrono::TimeDelta::hours(i64::from(row.interval_hours)),
        ),
        covered_through: row.checkpoint,
        behind_since: row.checkpoint.unwrap_or(row.start_at),
        as_of: row.as_of,
        incomplete_runs: row.incomplete_runs,
        last_incomplete_reason: row.reason,
    }))
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;

    /// Records one repository's run of a claimed job and advances the schedule, as a job of
    /// one repository does.
    async fn finish(
        transaction: &mut Transaction<'_, Postgres>,
        job: &Job,
        repository_id: NonZeroU64,
        completion: Completion,
        resume: Resume,
        alert_after: u32,
    ) -> Result<(), sqlx::Error> {
        record_run(transaction, job, repository_id, completion, alert_after).await?;
        advance(transaction, job, resume).await
    }

    async fn claim_committed(
        pool: &PgPool,
        workspace: &str,
        installation: NonZeroU64,
    ) -> Result<Option<Job>, sqlx::Error> {
        let mut transaction = pool.begin().await?;
        let job = claim(&mut transaction, workspace, installation).await?;
        transaction.commit().await?;
        Ok(job)
    }

    async fn force_due(pool: &PgPool, workspace: &str) {
        sqlx::query(
            "UPDATE github_check_schedules SET start_at = statement_timestamp() - interval '2 hours',
             next_due_at = statement_timestamp() - interval '1 hour' WHERE workspace_id = $1",
        )
        .bind(workspace)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_schedule_leases_scope_and_history() {
        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let workspace = crate::access::random_token().unwrap();
        let other = crate::access::random_token().unwrap();
        let scope = Scope {
            installation_id: NonZeroU64::new(u64::MAX).unwrap(),
            repository_id: NonZeroU64::new(u64::MAX - 1).unwrap(),
        };
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1), ($2)")
            .bind(&workspace)
            .bind(&other)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, 'local-check', 'Fixture check', 'Synthetic', 'example/scope', statement_timestamp(), 'passed', 'Fixture'),
                    ($1, 'local-failed', 'Older failure', 'Synthetic', 'example/scope', statement_timestamp(), 'failed', 'Fixture'),
                    ($1, 'unlinked-check', 'Unlinked', 'Synthetic', 'example/scope', statement_timestamp(), 'failed', 'Fixture'),
                    ($2, 'local-check', 'Foreign check with same ID', 'Synthetic', 'foreign/scope', statement_timestamp(), 'failed', 'Fixture'),
                    ($2, 'foreign-check', 'Fixture check', 'Synthetic', 'example/scope', statement_timestamp(), 'passed', 'Fixture')",
        )
        .bind(&workspace)
        .bind(&other)
        .execute(&mut *tx)
        .await
        .unwrap();
        configure(&mut tx, &workspace, Some(scope), 24, true)
            .await
            .unwrap();
        let history = read(&mut tx, &workspace, None).await.unwrap();
        assert_eq!(history.installation_id, Some(scope.installation_id));
        let schedule = history.schedule.unwrap();
        let start: DateTime<Utc> = sqlx::query_scalar(
            "SELECT start_at FROM github_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            schedule.next_run_at,
            Some(start + chrono::Duration::hours(24))
        );
        tx.commit().await.unwrap();
        assert!(
            claim_committed(&pool, &workspace, scope.installation_id)
                .await
                .unwrap()
                .is_none()
        );

        force_due(&pool, &workspace).await;
        let mut abandoned = pool.begin().await.unwrap();
        assert!(
            claim(&mut abandoned, &workspace, scope.installation_id)
                .await
                .unwrap()
                .is_some()
        );
        abandoned.rollback().await.unwrap();
        assert!(
            claim_committed(&pool, &workspace, NonZeroU64::new(1).unwrap())
                .await
                .unwrap()
                .is_none()
        );
        let (first, competing) = tokio::join!(
            claim_committed(&pool, &workspace, scope.installation_id),
            claim_committed(&pool, &workspace, scope.installation_id),
        );
        let initial = match (first.unwrap(), competing.unwrap()) {
            (Some(job), None) | (None, Some(job)) => job,
            _ => panic!("expected just one worker to claim the due slot"),
        };
        assert_eq!(initial.installation_id, scope.installation_id);
        let mut tx = pool.begin().await.unwrap();
        configure(&mut tx, &workspace, Some(scope), 24, true)
            .await
            .unwrap();
        assert!(lock_claim(&mut tx, &initial).await.unwrap());
        tx.commit().await.unwrap();
        sqlx::query("UPDATE github_check_schedules SET lease_expires_at = statement_timestamp() - interval '1 hour' WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let job = claim_committed(&pool, &workspace, scope.installation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.due_at, initial.due_at);
        assert!(job.fence > initial.fence);

        let mut tx = pool.begin().await.unwrap();
        assert!(!lock_claim(&mut tx, &initial).await.unwrap());
        assert!(lock_claim(&mut tx, &job).await.unwrap());
        let outside_scope = finish(
            &mut tx,
            &job,
            scope.repository_id,
            Completion {
                window_from: job.from,
                outcome: Outcome::Passed,
                complete: true,
                reason: None,
                check_ids: vec!["foreign-check".into()],
            },
            Resume::Interval,
            1,
        )
        .await
        .unwrap_err();
        assert!(
            outside_scope
                .as_database_error()
                .unwrap()
                .is_foreign_key_violation()
        );
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let invalid = finish(
            &mut tx,
            &job,
            scope.repository_id,
            Completion {
                window_from: job.from,
                outcome: Outcome::Passed,
                complete: false,
                reason: Some("source_unavailable"),
                check_ids: vec![],
            },
            Resume::Interval,
            1,
        )
        .await
        .unwrap_err();
        assert_eq!(
            invalid.as_database_error().unwrap().code().as_deref(),
            Some("23514")
        );
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        finish(
            &mut tx,
            &job,
            scope.repository_id,
            Completion {
                window_from: job.from,
                outcome: Outcome::Failed,
                complete: false,
                reason: Some("source_unavailable"),
                check_ids: vec!["local-check".into(), "local-failed".into()],
            },
            Resume::Interval,
            1,
        )
        .await
        .unwrap();
        assert!(!lock_claim(&mut tx, &job).await.unwrap());
        let history = read(&mut tx, &workspace, None).await.unwrap();
        assert!(history.coverage.is_some());
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].id, "1", "the workspace's first run");
        assert_eq!(history.runs[0].result, Outcome::Failed);
        assert_eq!(
            history.runs[0].reason.as_deref(),
            Some("source_unavailable")
        );
        assert_eq!(history.runs[0].rule_version, RULE_VERSION);
        assert_eq!(history.runs[0].check_ids, ["local-check", "local-failed"]);
        let linked = serde_json::to_value(&history.runs[0].checks).unwrap();
        assert_eq!(linked.as_array().unwrap().len(), 2);
        assert_eq!(linked[0]["id"], "local-check");
        assert_eq!(linked[0]["title"], "Fixture check");
        assert_eq!(linked[0]["repository"], "example/scope");
        assert_eq!(linked[0]["status"], "passed");
        assert_eq!(linked[1]["id"], "local-failed");
        assert_eq!(linked[1]["status"], "failed");
        assert_eq!(
            history.schedule.unwrap().next_run_at,
            Some(job.due_at + chrono::Duration::hours(24))
        );
        // Nothing comes before the workspace's first run.
        assert!(
            read(&mut tx, &workspace, Some(1))
                .await
                .unwrap()
                .runs
                .is_empty()
        );
        assert!(read(&mut tx, &other, None).await.unwrap().runs.is_empty());
        tx.commit().await.unwrap();

        force_due(&pool, &workspace).await;
        let invalidated = claim_committed(&pool, &workspace, scope.installation_id)
            .await
            .unwrap()
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        configure(&mut tx, &workspace, None, 1, false)
            .await
            .unwrap();
        assert!(!lock_claim(&mut tx, &invalidated).await.unwrap());
        let disabled = read(&mut tx, &workspace, None).await.unwrap();
        assert_eq!(disabled.runs.len(), 1);
        assert!(
            disabled.coverage.is_none(),
            "a disabled schedule is unscheduled"
        );
        let schedule = disabled.schedule.unwrap();
        assert!(!schedule.enabled);
        assert_eq!(schedule.interval_hours, 24);
        assert_eq!(schedule.next_run_at, None);
        tx.rollback().await.unwrap();

        // An opt-out before the first selection has no row to lock. Selection must wait
        // for the save to commit and then see its Activity event.
        let mut saving = pool.begin().await.unwrap();
        configure(&mut saving, &other, None, FIRST_INTERVAL_HOURS, false)
            .await
            .unwrap();
        let mut selecting = pool.begin().await.unwrap();
        {
            let selection = crate::github_repositories::select_at_upgrade(
                &mut selecting,
                &other,
                scope.installation_id,
                scope.repository_id,
                "example/scope",
                Some("operator"),
            );
            tokio::pin!(selection);
            /// Allow a competing selection to reach the schedule lock.
            const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(200);
            assert!(
                tokio::time::timeout(LOCK_WAIT, &mut selection)
                    .await
                    .is_err()
            );
            crate::access::event(
                &mut saving,
                &other,
                "operator",
                crate::github_schedule::SCHEDULE_CONFIGURED,
                None,
            )
            .await
            .unwrap();
            saving.commit().await.unwrap();
            assert!(selection.await.unwrap());
        }
        assert!(
            read(&mut selecting, &other, None)
                .await
                .unwrap()
                .schedule
                .is_none()
        );

        // After Activity retention, only the tombstone warns of a possible opt-out.
        sqlx::query(
            "WITH purged AS (
                 DELETE FROM access_events WHERE workspace_id = $1 AND kind = $2
                 RETURNING workspace_id, id, occurred_at
             )
             INSERT INTO evidence_retention_tombstones
                 (workspace_id, evidence_class, record_id, original_digest, recorded_at,
                  deleted_by_member_id, deletion_trigger, deletion_reason)
             SELECT workspace_id, 'activity_log', id::text, 'sha256:' || repeat('0', 64), occurred_at,
                    'operator', 'manual', 'Expired activity' FROM purged",
        )
        .bind(&other)
        .bind(crate::github_schedule::SCHEDULE_CONFIGURED)
        .execute(&mut *selecting)
        .await
        .unwrap();
        schedule_selected(&mut selecting, &other, scope.installation_id)
            .await
            .unwrap();
        assert!(
            read(&mut selecting, &other, None)
                .await
                .unwrap()
                .schedule
                .is_none()
        );

        // A real schedule is authoritative even after Activity retention. A reinstall
        // carries its settings forward and invalidates any lease from the old installation.
        let old = Scope {
            installation_id: NonZeroU64::MIN,
            ..scope
        };
        /// Use a non-default cadence so a reset on reinstall is visible.
        const CUSTOM_HOURS: i32 = 12;
        for enabled in [true, false] {
            configure(&mut selecting, &other, Some(old), CUSTOM_HOURS, enabled)
                .await
                .unwrap();
            schedule_selected(&mut selecting, &other, scope.installation_id)
                .await
                .unwrap();
            let moved = read(&mut selecting, &other, None).await.unwrap();
            assert_eq!(moved.installation_id, Some(scope.installation_id));
            let schedule = moved.schedule.unwrap();
            assert_eq!(schedule.interval_hours, CUSTOM_HOURS);
            assert_eq!(schedule.enabled, enabled);
            assert_eq!(schedule.next_run_at.is_some(), enabled);
        }
        selecting.rollback().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn a_finishing_job_waits_for_a_new_claim_instead_of_deadlocking_with_it() {
        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let workspace = crate::access::random_token().unwrap();
        let scope = Scope {
            installation_id: NonZeroU64::new(u64::MAX).unwrap(),
            repository_id: NonZeroU64::new(u64::MAX - 1).unwrap(),
        };
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
             VALUES ($1, 'github', ARRAY[]::text[], 'operator')",
        )
        .bind(&workspace)
        .execute(&mut *tx)
        .await
        .unwrap();
        configure(&mut tx, &workspace, Some(scope), 24, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        force_due(&pool, &workspace).await;
        let finishing_job = std::sync::Arc::new(
            claim_committed(&pool, &workspace, scope.installation_id)
                .await
                .unwrap()
                .unwrap(),
        );

        // A new claim holds the inventory row as `gate` does.
        let mut claiming = pool.begin().await.unwrap();
        sqlx::query(
            "SELECT 1 FROM connector_inventory WHERE workspace_id = $1 AND provider = 'github' FOR SHARE",
        )
        .bind(&workspace)
        .execute(&mut *claiming)
        .await
        .unwrap();

        // The finishing job takes the inventory row before its claim, so it waits here and holds
        // no schedule row the claim needs.
        let finishing = tokio::spawn({
            let pool = pool.clone();
            let workspace = workspace.clone();
            let job = std::sync::Arc::clone(&finishing_job);
            async move {
                let mut tx = pool.begin().await.unwrap();
                crate::github_inventory::lock_for_finish(&mut tx, &workspace)
                    .await
                    .unwrap();
                let still_claimed = lock_claim(&mut tx, &job).await.unwrap();
                tx.rollback().await.unwrap();
                still_claimed
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !finishing.is_finished(),
            "the finishing job waits for the claim"
        );

        // Its lease runs out meanwhile; the claim takes the job over without waiting.
        sqlx::query(
            "UPDATE github_check_schedules SET lease_expires_at = statement_timestamp() - interval '1 hour'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let taken = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            claim(&mut claiming, &workspace, scope.installation_id),
        )
        .await
        .expect("the claim never waits on the finishing job")
        .unwrap()
        .expect("the expired job is claimed again");
        assert!(taken.fence > finishing_job.fence);
        claiming.commit().await.unwrap();

        // The finishing job then finds its claim gone and records nothing.
        assert!(!finishing.await.unwrap());
    }
}
