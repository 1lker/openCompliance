use std::num::NonZeroU64;

use chrono::NaiveDate;
use open_compliance_core::workspace_periods;
use sqlx::{Postgres, Transaction};

use super::{
    models::{RemediationClosureWithoutProof, RemediationTask, TaskFinding},
    sql::{CLOSED_WITHOUT_PROOF, task_select},
    types::{
        DueDateDefaults, Error, Filter, PAGE_SIZE, RemediationListStatus, Severity,
        SeverityDueDate, SourceKind,
    },
};
use crate::{
    access::Member,
    checks::{TASK_OPEN, follows_check, left_behind, on_earlier_failure, settles_until},
    control_register::TODAY_UTC,
    external_findings, github_inventory,
    people::person_json,
};

/// A page of the workspace's tasks; with `owner`, only the tasks that member owns. GitHub
/// organization check tasks appear only while their check was read through `github_installation`,
/// matching the Tests catalog rule.
pub(crate) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    owner: Option<&str>,
    before: Option<i64>,
    filter: Filter<'_>,
    status: Option<RemediationListStatus>,
    github_installation: Option<NonZeroU64>,
) -> Result<(Vec<RemediationTask>, Option<String>), Error> {
    let (check, kind, source) = match filter {
        Filter::All => (None, None, None),
        Filter::Check(check) => (Some(check), None, None),
        Filter::Source(kind, source) => (None, Some(kind), Some(source)),
    };
    let status_clause = match status {
        None => String::new(),
        Some(RemediationListStatus::Open) => format!(" AND ({TASK_OPEN})"),
        Some(RemediationListStatus::Closed) => format!(" AND NOT ({TASK_OPEN})"),
    };
    let organization_rules = github_inventory::organization_rule_ids();
    let mut tasks = sqlx::query_as::<_, RemediationTask>(sqlx::AssertSqlSafe(format!(
        "{} AND ($2::bigint IS NULL OR task.id < $2)
           AND ($4::text IS NULL OR ({follows}
                AND NOT EXISTS (
                    SELECT 1 FROM checks named
                    WHERE (named.workspace_id, named.id) = ($1, $4)
                      AND (named.checked_at > task.closed_resources_left_out_at
                           OR (closure.proof_id IS NULL AND {earlier}
                               AND (task.verified_at IS NULL OR named.checked_at <= task.verified_at))))))
           AND ($5::text IS NULL OR (task.source_kind = $5 AND task.source_id =
                CASE WHEN $5 = 'connector_check' THEN connector_check_subject($1, $6) ELSE $6 END))
           AND ($7::text IS NULL OR task.owner_member_id = $7)
           AND ($5::text IS NOT NULL OR task.source_kind <> 'control_review'
                OR EXISTS (
                    SELECT 1 FROM program_controls rc
                    WHERE (rc.workspace_id, rc.id) = (control_review.workspace_id, control_review.control_id)
                      AND rc.retired_at IS NULL
                ))
           {status_clause}
           AND {current_org}
         ORDER BY task.id DESC LIMIT $3",
        task_select(),
        follows = follows_check("$4"),
        earlier = on_earlier_failure("task", "$4"),
        current_org = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            "$8",
            "$9",
        ),
    )))
    .bind(workspace)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(check)
    .bind(kind)
    .bind(source)
    .bind(owner)
    .bind(&organization_rules)
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_all(&mut **tx)
    .await?;
    let next = if tasks.len() > PAGE_SIZE {
        tasks.truncate(PAGE_SIZE);
        tasks.last().map(|task| task.id.clone())
    } else {
        None
    };
    Ok((tasks, next))
}

/// A source that can take a task now: its subject key and the UTC day it was discovered.
pub(super) struct Source {
    pub(super) subject: String,
    pub(super) discovered_on: NaiveDate,
    /// For a connector check, the first failing run of its rule and target since the last
    /// complete pass: where the problem was found, which may be before the run the task is
    /// opened from.
    pub(super) first_failure: Option<String>,
    /// The account or repository the failure was found in is no longer read ([`left_behind`]): no
    /// run could prove a fix, so nothing opens on it. A task that is already open can change hands.
    pub(super) left_behind: bool,
}

/// SQL: whether the task `closed` was closed in a way that settles the failures of its test.
const SETTLES: &str = "((closed.closure_note IS NOT NULL OR closed.proof_check_id IS NOT NULL
      OR closed.fix_document_id IS NOT NULL) AND closed.verified_at IS NOT NULL)";

/// SQL: whether the failed connector check `check_alias` (whose subject is `subject_sql`) in
/// workspace `$1` is already covered by a persisted closed task (`closed_without_proof` or a
/// persisted proof closure whose proving check may have been tombstoned) — matched directly by
/// `failure_check_id` (so minor app-vs-DB clock skew never reopens a settled check) or by subject
/// with `checked_at <= verified_at`.
fn settled_without_proof(check_alias: &str, subject_sql: &str, current_org_sql: &str) -> String {
    format!(
        "EXISTS (
             SELECT 1 FROM remediation_tasks closed
             WHERE closed.workspace_id = $1
               AND closed.source_kind IN ('connector_check', 'github_scheduled_check')
               AND {SETTLES}
               AND (
                   closed.failure_check_id = {check_alias}.id
                   OR (
                       closed.source_kind = 'connector_check'
                       AND closed.source_id = {subject_sql}
                       AND {check_alias}.checked_at <= {settled}
                       AND NOT {earlier}
                   )
               )
               AND {current_org_sql}
         )",
        settled = settles_until("closed"),
        earlier = on_earlier_failure("closed", &format!("{check_alias}.id")),
    )
}

/// Whether a connector check can take a task now, without the search for its first failure.
#[derive(sqlx::FromRow)]
struct CheckEligibility {
    subject: String,
    /// The UTC day of the check itself.
    failed_on: NaiveDate,
    /// It failed, no later run proved it fixed and no closed task settled it.
    eligible: bool,
    /// See [`Source::left_behind`].
    left_behind: bool,
}

/// The eligibility of the connector check `check`, or none when it is missing here. `lock` is the
/// row lock to take on the check, empty for a read that opens nothing.
async fn check_eligibility(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check: &str,
    github_installation: Option<NonZeroU64>,
    lock: &str,
) -> Result<Option<CheckEligibility>, Error> {
    let subject_sql = "COALESCE(connector_check_subject($1, c.id), jsonb_build_array('github', 'github.change-approval', c.id)::text)";
    let current_closed = github_inventory::current_organization_check(
        "closed.workspace_id",
        "closed.failure_check_id",
        "$3",
        "$4",
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {subject_sql} AS subject, (c.checked_at AT TIME ZONE 'UTC')::date AS failed_on,
                c.status = 'failed' AND connector_check_fixed_by($1, c.id) IS NULL
                AND NOT {settled}
                AND (record.check_id IS NULL OR {current_record}) AS eligible,
                COALESCE({left}, FALSE) AS left_behind
         FROM checks c
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (c.workspace_id, c.id)
         WHERE c.workspace_id = $1 AND c.id = $2
           AND c.tombstoned_at IS NULL
           AND (record.check_id IS NOT NULL
                OR EXISTS (
                    SELECT 1 FROM remediation_tasks legacy
                    WHERE (legacy.workspace_id, legacy.failure_check_id) = (c.workspace_id, c.id)
                      AND legacy.failure_run_id IS NOT NULL
                ))
         {lock}",
        settled = settled_without_proof("c", subject_sql, &current_closed),
        current_record = github_inventory::current_organization_record("record", "$3", "$4"),
        left = left_behind(
            "record.workspace_id",
            "record.provider",
            "record.target_id",
            "c.checked_at"
        ),
    )))
    .bind(workspace)
    .bind(check)
    .bind(github_inventory::organization_rule_ids())
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_optional(&mut **tx)
    .await?)
}

/// SQL: whether the run `pass` ended the failure `failure` before the run `run`, the rule of
/// `connector_check_fixed_before` (migration 0684). Both name rows with `id` and `checked_at`.
fn ended_before(failure: &str, run: &str) -> String {
    format!(
        "(pass.checked_at > {failure}.checked_at AND pass.checked_at < {run}.checked_at
          AND (pass.proves OR connector_check_ended_without_test($1, pass.id, {failure}.id))
          AND NOT (pass.leaves_out
                   AND connector_check_leaves_out_more($1, pass.id, {failure}.id)
                   AND connector_check_leaves_out_more($1, pass.id, {run}.id)))"
    )
}

/// The day and ID of the first failing run of the check's rule and target that nothing ended
/// before the check: no later run fixed it ([`ended_before`], `connector_check_fixed_by`) and no
/// closed task settled it ([`settled_without_proof`]). None for a check without a connector record.
///
/// The functions read every run of the test for one failure, so asking them for each of N failing
/// runs costs N times N. This reads the runs once and applies the first and the last rule to them
/// itself. Of the runs that left out the same resources it asks one: the last before the check, or
/// the first after a closed task's failure. Only a run those two rules leave is asked
/// `connector_check_fixed_by`.
async fn first_failure(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<Option<(NaiveDate, String)>, Error> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH runs AS MATERIALIZED (
             SELECT run.id, run.checked_at, run.status, run.tombstoned_at, record.workspace_id,
                    record.check_id, record.provider, record.rule_id, record.target_id, record.coverage
             FROM connector_check_records named
             JOIN connector_check_records record
               ON (record.workspace_id, record.provider, record.rule_id, record.target_id)
                = (named.workspace_id, named.provider, named.rule_id, named.target_id)
             JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
             WHERE (named.workspace_id, named.check_id) = ($1, $2)
         ), passes AS MATERIALIZED (
             SELECT run.id, run.checked_at, run.status = 'passed' AS proves, skipped.resources,
                    COALESCE(skipped.leaves_out, FALSE) AS leaves_out
             FROM runs run
             CROSS JOIN LATERAL (
                 SELECT jsonb_agg(to_jsonb(left_out) - 'workspace_id' - 'check_id' - 'event_id'
                                  ORDER BY left_out.asset_id) AS resources,
                        bool_or(NOT left_out.gone) AS leaves_out
                 FROM connector_check_left_out left_out
                 WHERE (left_out.workspace_id, left_out.check_id) = ($1, run.id)
             ) skipped
             WHERE (run.status = 'passed' AND run.coverage = 'complete')
                OR (run.status = 'not_applicable' AND skipped.resources IS NOT NULL)
         ), last_passes AS MATERIALIZED (
             SELECT DISTINCT ON (pass.proves, pass.resources) pass.*
             FROM passes pass
             JOIN runs named ON named.id = $2 AND pass.checked_at < named.checked_at
             ORDER BY pass.proves DESC, pass.resources, pass.checked_at DESC
         ), closures AS MATERIALIZED (
             SELECT closed.failure_check_id, closed.source_kind, closed.proof_check_id,
                    {settled_until} AS settled_until, failure.id, failure.checked_at
             FROM remediation_tasks closed
             LEFT JOIN runs failure ON failure.id = closed.failure_check_id
             WHERE closed.workspace_id = $1
               AND closed.source_kind IN ('connector_check', 'github_scheduled_check')
               AND {settles}
               AND (failure.id IS NOT NULL
                    OR (closed.source_kind = 'connector_check'
                        AND closed.source_id = (SELECT connector_check_subject($1, $2))))
               AND {current_closed}
         ), closure_passes AS MATERIALIZED (
             SELECT closed.id AS failure, pass.*
             FROM (SELECT DISTINCT id, checked_at FROM closures WHERE proof_check_id IS NULL) closed
             CROSS JOIN LATERAL (
                 SELECT DISTINCT ON (pass.proves, pass.resources) pass.*
                 FROM passes pass
                 WHERE pass.checked_at > closed.checked_at
                 ORDER BY pass.proves DESC, pass.resources, pass.checked_at
             ) pass
         )
         SELECT (earlier.checked_at AT TIME ZONE 'UTC')::date, earlier.id
         FROM (
             SELECT earlier.id, earlier.checked_at, named.id AS named_id, named.checked_at AS named_at
             FROM runs earlier
             JOIN runs named ON named.id = $2
             WHERE earlier.status = 'failed' AND earlier.tombstoned_at IS NULL
               AND earlier.checked_at <= named.checked_at
               AND {current_earlier}
               AND NOT {left_earlier}
             ORDER BY earlier.checked_at, earlier.id
             -- The rules below then run oldest first and stop at the first run they leave.
             OFFSET 0
         ) earlier
         CROSS JOIN LATERAL (SELECT earlier.named_id AS id, earlier.named_at AS checked_at) named
         WHERE CASE
             WHEN EXISTS (SELECT 1 FROM last_passes pass WHERE {ended}) THEN FALSE
             WHEN EXISTS (
                 SELECT 1 FROM closures closed
                 WHERE closed.failure_check_id = earlier.id
                    OR (closed.source_kind = 'connector_check'
                        AND earlier.checked_at <= closed.settled_until
                        AND NOT (closed.proof_check_id IS NULL
                                 AND EXISTS (SELECT 1 FROM closure_passes pass
                                             WHERE pass.failure = closed.id AND {closed_ended})))
             ) THEN FALSE
             ELSE connector_check_fixed_by($1, earlier.id) IS NULL END
         ORDER BY earlier.checked_at, earlier.id
         LIMIT 1",
        settled_until = settles_until("closed"),
        settles = SETTLES,
        current_closed = github_inventory::current_organization_check(
            "closed.workspace_id",
            "closed.failure_check_id",
            "$3",
            "$4",
        ),
        current_earlier =
            github_inventory::current_organization_record("earlier", "$3", "$4"),
        left_earlier = left_behind(
            "earlier.workspace_id",
            "earlier.provider",
            "earlier.target_id",
            "earlier.checked_at"
        ),
        ended = ended_before("earlier", "named"),
        closed_ended = ended_before("closed", "earlier"),
    )))
    .bind(workspace)
    .bind(check)
    .bind(github_inventory::organization_rule_ids())
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_optional(&mut **tx)
    .await?)
}

/// The subject key of a source, the day it was discovered and whether it can take a task now: a
/// failed connector check that no later run has proved fixed and no closed-without-proof task has
/// already settled, on no AWS account the workspace stopped reading (discovered on the first failing run of its rule and target since the last
/// complete pass or closed-without-proof closure, whichever run the task is opened from), a
/// check whose newest disposition notes an exception (discovered when that disposition was
/// recorded), a finding whose newest report does not say it is resolved (discovered on the
/// assessment date of its first report, or the day it was recorded before any report), or a
/// vendor finding that opened no task yet or whose task is still open (discovered on the review
/// date; a closed task stays closed).
pub(super) async fn source(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    kind: SourceKind,
    source: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<Source, Error> {
    if kind == SourceKind::ConnectorCheck {
        // Removing an AWS account marks its open tasks. Hold the account, so that a task being
        // opened is either seen by the removal or refused after it.
        sqlx::query(
            "SELECT 1 FROM aws_accounts account
             JOIN connector_check_records record
               ON (record.workspace_id, record.target_id) = (account.workspace_id, account.account_id)
             WHERE (record.workspace_id, record.check_id) = ($1, $2) AND record.provider = 'aws'
             FOR SHARE OF account",
        )
        .bind(workspace)
        .bind(source)
        .execute(&mut **tx)
        .await?;
        let found = check_eligibility(tx, workspace, source, github_installation, "FOR SHARE OF c")
            .await?
            .ok_or(Error::NotFound)?;
        if !found.eligible {
            return Err(Error::NotEligible);
        }
        let (discovered_on, first_failure) =
            first_failure(tx, workspace, source, github_installation)
                .await?
                .unwrap_or_else(|| (found.failed_on, source.to_owned()));
        return Ok(Source {
            subject: found.subject,
            discovered_on,
            first_failure: Some(first_failure),
            left_behind: found.left_behind,
        });
    }
    let vendor_finding;
    let sql = match kind {
        SourceKind::GithubScheduledCheck
        | SourceKind::ConnectorCheck
        | SourceKind::Nonconformity
        | SourceKind::DataSubjectRequest => {
            return Err(Error::NotEligible);
        }
        SourceKind::ReviewDisposition => {
            "SELECT d.check_id, (d.recorded_at AT TIME ZONE 'UTC')::date, NULL::text,
                    d.disposition = 'exception_noted'
             FROM review_dispositions d
             JOIN checks c
               ON (c.workspace_id, c.id) = (d.workspace_id, d.check_id)
             WHERE d.workspace_id = $1 AND d.check_id = $2
               AND c.tombstoned_at IS NULL
             ORDER BY d.revision_number DESC LIMIT 1
             FOR SHARE OF c"
        }
        SourceKind::ExternalFinding => {
            "SELECT finding.id, COALESCE((
                 SELECT report.assessed_on FROM external_finding_reports report
                 WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
                   AND report.outcome = 'finding_confirmed'
                 ORDER BY report.revision_number LIMIT 1
             ), (finding.created_at AT TIME ZONE 'UTC')::date), NULL::text, COALESCE((
                 SELECT report.outcome <> 'resolved' FROM external_finding_reports report
                 WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
                 ORDER BY report.revision_number DESC LIMIT 1
             ), true)
             FROM external_findings finding
             WHERE finding.workspace_id = $1 AND finding.id = $2
             FOR SHARE OF finding"
        }
        SourceKind::VendorFinding => {
            let finding = source.parse::<i64>().map_err(|_| Error::NotFound)?;
            // Every write to a finding's task takes the finding row first and the task row after.
            // The lock is its own statement: the eligibility below is read after it, so it sees
            // what the previous holder of the lock committed, such as a close.
            sqlx::query(
                "SELECT 1 FROM vendor_findings WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
            )
            .bind(workspace)
            .bind(finding)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::NotFound)?;
            vendor_finding = format!(
                "SELECT finding.id::text, review.reviewed_on, NULL::text,
                        finding.remediation_task_id IS NULL OR EXISTS (
                            SELECT 1 FROM remediation_tasks task
                            WHERE (task.workspace_id, task.id) = (finding.workspace_id, finding.remediation_task_id)
                              AND {TASK_OPEN})
                 FROM vendor_findings finding
                 JOIN vendor_reviews review ON (review.workspace_id, review.id) = (finding.workspace_id, finding.review_id)
                 WHERE finding.workspace_id = $1 AND finding.id = $2::bigint"
            );
            vendor_finding.as_str()
        }
        // A review that found the control needs work, discovered on the review day; it opens one
        // task, and a closed task stays closed.
        SourceKind::ControlReview => {
            source.parse::<i64>().map_err(|_| Error::NotFound)?;
            "SELECT review.id::text, (review.reviewed_at AT TIME ZONE 'UTC')::date, NULL::text,
                    c.retired_at IS NULL AND review.outcome = 'needs_work' AND NOT EXISTS (
                        SELECT 1 FROM remediation_tasks task
                        WHERE (task.workspace_id, task.source_kind, task.source_id)
                            = (review.workspace_id, 'control_review', review.id::text)
                          AND task.verified_at IS NOT NULL)
             FROM program_control_reviews review
             JOIN program_controls c
               ON (c.workspace_id, c.id) = (review.workspace_id, review.control_id)
             WHERE review.workspace_id = $1 AND review.id = $2::bigint
             FOR SHARE OF review, c"
        }
    };
    let (subject, discovered_on, first_failure, eligible) =
        sqlx::query_as::<_, (String, NaiveDate, Option<String>, bool)>(sqlx::AssertSqlSafe(sql))
            .bind(workspace)
            .bind(source)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::NotFound)?;
    if eligible {
        Ok(Source {
            subject,
            discovered_on,
            first_failure,
            left_behind: false,
        })
    } else {
        Err(Error::NotEligible)
    }
}

/// Whether the failed connector check `check` can take a new task now, by the rule that opens one.
/// A check that is missing here takes none.
pub(crate) async fn takes_task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<bool, Error> {
    Ok(
        check_eligibility(tx, workspace, check, github_installation, "")
            .await?
            .is_some_and(|found| found.eligible && !found.left_behind),
    )
}

/// The default due date of every severity for a source that can take a task now.
pub(crate) async fn due_date_defaults(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    kind: SourceKind,
    id: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<DueDateDefaults, Error> {
    let found = source(tx, workspace, kind, id, github_installation).await?;
    if found.left_behind {
        return Err(Error::NotEligible);
    }
    let today =
        sqlx::query_scalar::<_, NaiveDate>(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
            .fetch_one(&mut **tx)
            .await?;
    let periods = workspace_periods::read(tx, workspace).await?;
    let defaults = Severity::ALL
        .into_iter()
        .map(|severity| {
            Ok(SeverityDueDate {
                severity,
                due_on: severity.default_due_on(found.discovered_on, &periods)?,
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(DueDateDefaults {
        discovered_on: found.discovered_on,
        today,
        defaults,
    })
}

/// The task `id` as `member` may read it: any task of the workspace with contribution across it,
/// otherwise only a task assigned to them.
pub(crate) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    // A task whose assignee left has no owner: only a member who reads every task reads it.
    let owner = sqlx::query_scalar::<_, Option<String>>(
        "SELECT owner_member_id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if member
        .contribution_scope()
        .is_some_and(|own| owner.as_deref() != Some(own))
    {
        return Err(Error::NotAssigned);
    }
    let mut task = task(tx, workspace, id).await?;
    task.finding_detail = finding_for_owner(tx, member, id).await?;
    Ok(task)
}

/// The external finding the task `id` was opened from, for the member who owns the task until it
/// closes. Anyone else, a former owner included, reads none of it here. The read is recorded like
/// opening the finding.
async fn finding_for_owner(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<Option<TaskFinding>, Error> {
    let detail: Option<TaskFinding> = sqlx::query_as(
        "SELECT finding.id, finding.scope, latest.summary AS report_summary, latest.assessed_on
         FROM remediation_tasks task
         JOIN external_findings finding
           ON (finding.workspace_id, finding.id) = (task.workspace_id, task.source_id)
         LEFT JOIN LATERAL (
             SELECT report.summary, report.assessed_on FROM external_finding_reports report
             WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
             ORDER BY report.revision_number DESC LIMIT 1
         ) latest ON true
         WHERE task.workspace_id = $1 AND task.id = $2 AND task.owner_member_id = $3
           AND task.source_kind = 'external_finding' AND task.verified_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(finding) = &detail {
        external_findings::record_read(tx, member, &finding.id).await?;
    }
    Ok(detail)
}

/// Closed-without-proof connector remediation tasks following `check_id` in `workspace`, oldest
/// first.
pub async fn closures_without_proof(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check_id: &str,
) -> Result<Vec<RemediationClosureWithoutProof>, sqlx::Error> {
    let sql = format!(
        "SELECT task.id::text AS task_id,
                task.failure_check_id,
                COALESCE(first_failure.checked_at, failure.checked_at, task.opened_at) AS failed_at,
                task.opened_at,
                task.due_on,
                task.closed_connector_disconnected_at AS connector_disconnected_at,
                task.closed_resources_left_out_at AS resources_left_out_at,
                task.verified_at AS closed_at,
                {closed_by} AS closed_by,
                task.closure_note AS reason
         FROM remediation_tasks task
         JOIN checks selected
           ON (selected.workspace_id, selected.id) = (task.workspace_id, $2)
         LEFT JOIN checks failure
           ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_check_id)
         LEFT JOIN checks first_failure
           ON (first_failure.workspace_id, first_failure.id) = (task.workspace_id, task.first_failure_check_id)
         WHERE task.workspace_id = $1
           AND task.source_kind IN ('connector_check', 'github_scheduled_check')
           AND task.closure_note IS NOT NULL
           AND {CLOSED_WITHOUT_PROOF}
           AND task.verified_at IS NOT NULL
           AND task.failure_check_id IS NOT NULL
           AND (
               task.failure_check_id = $2
               OR task.first_failure_check_id = $2
               OR (
                   task.source_kind = 'connector_check'
                   AND task.source_id = connector_check_subject($1, $2)
                   AND selected.status = 'failed'
                   AND NOT {earlier}
                   AND (
                       selected.checked_at <= {settled}
                       OR (failure.checked_at IS NOT NULL AND selected.checked_at <= failure.checked_at)
                   )
                   AND (first_failure.checked_at IS NULL OR selected.checked_at >= first_failure.checked_at)
               )
           )
         ORDER BY task.verified_at, task.id",
        closed_by = person_json("$1", "task.verified_by"),
        settled = settles_until("task"),
        earlier = on_earlier_failure("task", "$2"),
    );
    sqlx::query_as::<_, RemediationClosureWithoutProof>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace)
        .bind(check_id)
        .fetch_all(&mut **tx)
        .await
}

pub(super) async fn task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<RemediationTask, Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} AND task.id = $2",
        task_select()
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)
}
