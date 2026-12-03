use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    access::{self, Member},
    control_register::{
        date_overdue,
        needs_attention::{OPERATOR_MEMBER, person_json},
    },
};

/// Tasks per page; matches the GitHub remediation history page.
const PAGE_SIZE: usize = 20;

pub(crate) enum Error {
    NotFound,
    NotEligible,
    InvalidOwner,
    DueDateFixed,
    InvalidDueDate,
    Conflict,
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

/// The record a task is opened from. Other modules open tasks for their own findings by adding
/// a kind here (and to the `remediation_tasks_source` constraint) and calling [`open`].
#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum SourceKind {
    /// A failed GitHub scheduled check; assigned through the GitHub remediation routes.
    GithubScheduledCheck,
    /// A failed connector check; the task belongs to its rule and target.
    ConnectorCheck,
    /// A check an auditor recorded "exception noted" on.
    ReviewDisposition,
    /// A tester's external finding.
    ExternalFinding,
}

impl SourceKind {
    /// Automated sources close by a later complete passing run, never by a recorded fix.
    fn automated(self) -> bool {
        matches!(self, Self::GithubScheduledCheck | Self::ConnectorCheck)
    }
}

pub(crate) struct Opening {
    pub(crate) request_id: String,
    pub(crate) source_kind: SourceKind,
    /// The failed check, the check with the noted exception, or the finding.
    pub(crate) source_id: String,
    pub(crate) owner_member_id: String,
    pub(crate) due_on: NaiveDate,
}

pub(crate) enum Filter<'a> {
    All,
    /// Tasks of a check's subject, of the check itself, or of a disposition on it.
    Check(&'a str),
    Source(SourceKind, &'a str),
}

#[derive(Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum RemediationTaskStatus {
    Open,
    Verified,
}

#[derive(Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum ClosedBy {
    /// A later complete passing run of the same subject.
    Run,
    /// An operator recorded the fix with an evidence document.
    Evidence,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationTask {
    id: String,
    source_kind: SourceKind,
    /// The record the task was opened from: a check or a finding.
    source_id: String,
    /// The check to open for this task, when the source is a check.
    check_id: Option<String>,
    title: String,
    target_name: Option<String>,
    /// `github` for GitHub checks; otherwise the connector; absent for findings.
    provider: Option<String>,
    failed_at: DateTime<Utc>,
    /// Kept when the owner loses the operator role, cleared when the owner leaves the
    /// workspace; either way `unowned` says the task needs a new owner.
    #[sqlx(json)]
    owner: Option<RemediationPerson>,
    unowned: bool,
    /// Fixed when the task is first recorded; absent on GitHub tasks recorded before due dates.
    due_on: Option<NaiveDate>,
    overdue: bool,
    /// Verified once a later complete passing run of the subject exists (automated sources)
    /// or an operator recorded the fix with evidence (other sources).
    status: RemediationTaskStatus,
    closed_by: Option<ClosedBy>,
    proof_check_id: Option<String>,
    proof_checked_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    fix_document: Option<FixDocument>,
    verified_at: Option<DateTime<Utc>>,
    /// The operator who recorded the closure; absent when a run closed the task.
    #[sqlx(json)]
    verified_by: Option<RemediationPerson>,
    /// Assignments, owner changes and recorded closures, oldest first.
    #[sqlx(json)]
    history: Vec<RemediationHistoryEntry>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FixDocument {
    id: String,
    version: i32,
    title: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HistoryKind {
    Assigned,
    Verified,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationHistoryEntry {
    kind: HistoryKind,
    actor: Option<RemediationPerson>,
    owner: Option<RemediationPerson>,
    recorded_at: DateTime<Utc>,
}

/// A member by name; `active` is false once they left the workspace or its operator role.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationPerson {
    id: String,
    display_name: String,
    active: bool,
}

/// SQL: the first check that proves the connector task `task` fixed, or null.
const FIXED_BY: &str = "CASE WHEN task.source_kind = 'connector_check'
    THEN connector_check_fixed_by(task.workspace_id, task.failure_check_id) END";

/// SQL: whether the task `task` is still open; connector tasks close at their proving run.
pub(crate) const TASK_OPEN: &str =
    "(task.verified_at IS NULL AND (task.source_kind <> 'connector_check'
    OR connector_check_fixed_by(task.workspace_id, task.failure_check_id) IS NULL))";

/// Task columns for the workspace `$1`; the overdue and owner rules are the program's own.
fn task_select() -> String {
    format!(
        "SELECT task.id::text AS id, task.source_kind,
                COALESCE(task.failure_check_id, task.source_id) AS source_id, subject.id AS check_id,
                COALESCE(subject.title, finding.title, task.source_id) AS title,
                subject.repository AS target_name,
                COALESCE(record.provider, CASE WHEN subject.id IS NOT NULL THEN 'github' END) AS provider,
                COALESCE(subject.checked_at, finding.created_at, task.opened_at) AS failed_at,
                {owner} AS owner, NOT {OPERATOR_MEMBER} AS unowned, task.due_on,
                COALESCE(closure.proof_id IS NULL AND task.verified_at IS NULL AND {overdue}, false) AS overdue,
                CASE WHEN task.verified_at IS NULL AND closure.proof_id IS NULL THEN 'open' ELSE 'verified' END AS status,
                CASE WHEN task.fix_document_id IS NOT NULL THEN 'evidence'
                     WHEN task.verified_at IS NOT NULL OR closure.proof_id IS NOT NULL THEN 'run' END AS closed_by,
                proof.id AS proof_check_id, proof.checked_at AS proof_checked_at,
                COALESCE((
                    SELECT jsonb_build_object('id', document.id::text, 'version', task.fix_document_version,
                                              'title', document.title)
                    FROM evidence_documents document
                    WHERE (document.workspace_id, document.id) = (task.workspace_id, task.fix_document_id)
                ), 'null'::jsonb) AS fix_document,
                COALESCE(task.verified_at, proof.checked_at) AS verified_at,
                {verifier} AS verified_by,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'kind', entry.kind, 'actor', {actor}, 'owner', {entry_owner}, 'recordedAt', entry.recorded_at
                    ) ORDER BY entry.recorded_at, entry.id)
                    FROM remediation_task_history entry
                    WHERE (entry.workspace_id, entry.task_id) = (task.workspace_id, task.id)
                ), '[]'::jsonb) AS history
         FROM remediation_tasks task
         CROSS JOIN LATERAL (SELECT {FIXED_BY} AS proof_id) closure
         LEFT JOIN checks subject
           ON (subject.workspace_id, subject.id) = (task.workspace_id, COALESCE(task.failure_check_id,
               CASE WHEN task.source_kind = 'review_disposition' THEN task.source_id END))
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (subject.workspace_id, subject.id)
         LEFT JOIN external_findings finding
           ON task.source_kind = 'external_finding' AND (finding.workspace_id, finding.id) = (task.workspace_id, task.source_id)
         LEFT JOIN checks proof
           ON (proof.workspace_id, proof.id) = (task.workspace_id, COALESCE(task.proof_check_id, closure.proof_id))
         WHERE task.workspace_id = $1",
        owner = person_json("task.owner_member_id"),
        verifier = person_json("task.verified_by"),
        actor = person_json("entry.actor_member_id"),
        entry_owner = person_json("entry.owner_member_id"),
        overdue = date_overdue("task.due_on"),
    )
}

pub(crate) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    before: Option<i64>,
    filter: Filter<'_>,
) -> Result<(Vec<RemediationTask>, Option<String>), Error> {
    let (check, kind, source) = match filter {
        Filter::All => (None, None, None),
        Filter::Check(check) => (Some(check), None, None),
        Filter::Source(kind, source) => (None, Some(kind), Some(source)),
    };
    let mut tasks = sqlx::query_as::<_, RemediationTask>(&format!(
        "{} AND ($2::bigint IS NULL OR task.id < $2)
           AND ($4::text IS NULL OR task.failure_check_id = $4
                OR (task.source_kind = 'review_disposition' AND task.source_id = $4)
                OR (task.source_kind = 'connector_check' AND task.source_id = connector_check_subject($1, $4)))
           AND ($5::text IS NULL OR (task.source_kind = $5 AND task.source_id =
                CASE WHEN $5 = 'connector_check' THEN connector_check_subject($1, $6) ELSE $6 END))
         ORDER BY task.id DESC LIMIT $3",
        task_select()
    ))
    .bind(workspace)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(check)
    .bind(kind)
    .bind(source)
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

/// The subject key of a source and whether it can take a task now: a failed connector check
/// that no later run has proved fixed, a check whose newest disposition notes an exception, or
/// a finding whose newest report does not say it is resolved.
async fn subject(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    kind: SourceKind,
    source: &str,
) -> Result<String, Error> {
    let sql = match kind {
        SourceKind::GithubScheduledCheck => return Err(Error::NotEligible),
        SourceKind::ConnectorCheck => {
            "SELECT connector_check_subject($1, c.id),
                    c.status = 'failed' AND connector_check_fixed_by($1, c.id) IS NULL
             FROM checks c
             JOIN connector_check_records record ON (record.workspace_id, record.check_id) = (c.workspace_id, c.id)
             WHERE c.workspace_id = $1 AND c.id = $2
             FOR SHARE OF c"
        }
        SourceKind::ReviewDisposition => {
            "SELECT d.check_id, d.disposition = 'exception_noted'
             FROM review_dispositions d
             WHERE d.workspace_id = $1 AND d.check_id = $2
             ORDER BY d.revision_number DESC LIMIT 1"
        }
        SourceKind::ExternalFinding => {
            "SELECT finding.id, COALESCE((
                 SELECT report.outcome <> 'resolved' FROM external_finding_reports report
                 WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
                 ORDER BY report.revision_number DESC LIMIT 1
             ), true)
             FROM external_findings finding
             WHERE finding.workspace_id = $1 AND finding.id = $2
             FOR SHARE OF finding"
        }
    };
    let (subject, eligible) = sqlx::query_as::<_, (String, bool)>(sql)
        .bind(workspace)
        .bind(source)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if eligible {
        Ok(subject)
    } else {
        Err(Error::NotEligible)
    }
}

/// Opens the task of a source's subject, or returns the subject's open task. A later failure of
/// the same subject never opens a second task; a different owner reassigns it, and its due date
/// stays fixed.
pub(crate) async fn open(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    input: Opening,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    let actor = member.member_id.as_str();
    // Serialize reuse of a request ID before comparing its original payload.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('remediation-assignment'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await?;
    let prior = sqlx::query_as::<_, (i64, SourceKind, String, String, Option<NaiveDate>)>(
        "SELECT entry.task_id, task.source_kind, task.source_id, entry.owner_member_id, task.due_on
         FROM remediation_task_requests entry
         JOIN remediation_tasks task ON (task.workspace_id, task.id) = (entry.workspace_id, entry.task_id)
         WHERE entry.workspace_id = $1 AND entry.actor_member_id = $2 AND entry.request_id = $3",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((id, kind, source, owner, due_on)) = prior {
        let requested = sqlx::query_scalar::<_, Option<String>>(
            "SELECT CASE WHEN $2 = 'connector_check' THEN connector_check_subject($1, $3) ELSE $3 END",
        )
        .bind(workspace)
        .bind(input.source_kind)
        .bind(&input.source_id)
        .fetch_one(&mut **tx)
        .await?;
        return if kind == input.source_kind
            && requested.as_deref() == Some(source.as_str())
            && owner == input.owner_member_id
            && due_on == Some(input.due_on)
        {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    let subject = subject(tx, workspace, input.source_kind, &input.source_id).await?;
    if access::require_workspace_role(
        tx,
        workspace,
        &input.owner_member_id,
        access::Role::Operator,
    )
    .await
    .is_err()
    {
        return Err(Error::InvalidOwner);
    }
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('remediation-subject'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(input.source_kind)
    .bind(&subject)
    .execute(&mut **tx)
    .await?;
    let existing = sqlx::query_as::<_, (i64, Option<NaiveDate>, Option<String>)>(&format!(
        "SELECT task.id, task.due_on, task.owner_member_id FROM remediation_tasks task
         WHERE task.workspace_id = $1 AND task.source_kind = $2 AND task.source_id = $3 AND {TASK_OPEN}
         ORDER BY task.id DESC LIMIT 1 FOR UPDATE"
    ))
    .bind(workspace)
    .bind(input.source_kind)
    .bind(&subject)
    .fetch_optional(&mut **tx)
    .await?;
    let id = match existing {
        None => {
            let failure =
                (input.source_kind == SourceKind::ConnectorCheck).then_some(&input.source_id);
            let id = sqlx::query_scalar::<_, i64>(&format!(
                "INSERT INTO remediation_tasks
                     (workspace_id, source_kind, source_id, failure_check_id, owner_member_id, opened_by,
                      assigned_by, due_on)
                 SELECT $1, $2, $3, $4, $5, $6, $6, $7 WHERE NOT {} RETURNING id",
                date_overdue("$7::date")
            ))
            .bind(workspace)
            .bind(input.source_kind)
            .bind(&subject)
            .bind(failure)
            .bind(&input.owner_member_id)
            .bind(actor)
            .bind(input.due_on)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::InvalidDueDate)?;
            assigned(tx, workspace, id, actor, &input.owner_member_id).await?;
            id
        }
        Some((_, due_on, _)) if due_on != Some(input.due_on) => return Err(Error::DueDateFixed),
        Some((id, _, owner)) => {
            if owner.as_deref() != Some(input.owner_member_id.as_str()) {
                sqlx::query(
                    "UPDATE remediation_tasks SET owner_member_id = $3, assigned_by = $4,
                         assigned_at = statement_timestamp()
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace)
                .bind(id)
                .bind(&input.owner_member_id)
                .bind(actor)
                .execute(&mut **tx)
                .await?;
                assigned(tx, workspace, id, actor, &input.owner_member_id).await?;
            }
            id
        }
    };
    sqlx::query(
        "INSERT INTO remediation_task_requests (workspace_id, task_id, actor_member_id, owner_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(&input.owner_member_id)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await?;
    task(tx, workspace, id).await
}

async fn assigned(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    actor: &str,
    owner: &str,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', $3, $4)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(owner)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Closes a task of a source no run can verify, with the evidence document of the fix. An
/// automated source closes only by a later complete passing run, never by a recorded fix.
pub(crate) async fn fix(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    document_id: i64,
    document_version: i32,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    let (kind, recorded_id, recorded_version) =
        sqlx::query_as::<_, (SourceKind, Option<i64>, Option<i32>)>(
            "SELECT source_kind, fix_document_id, fix_document_version
         FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if let Some(recorded) = recorded_id.zip(recorded_version) {
        return if recorded == (document_id, document_version) {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    if kind.automated() {
        return Err(Error::NotEligible);
    }
    sqlx::query_scalar::<_, i32>(
        "SELECT version FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3 FOR KEY SHARE",
    )
    .bind(workspace)
    .bind(document_id)
    .bind(document_version)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    sqlx::query(
        "UPDATE remediation_tasks SET fix_document_id = $3, fix_document_version = $4, verified_by = $5,
             verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(document_id)
    .bind(document_version)
    .bind(&member.member_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, fix_document_id, fix_document_version)
         VALUES ($1, $2, 'verified', $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(document_id)
    .bind(document_version)
    .execute(&mut **tx)
    .await?;
    task(tx, workspace, id).await
}

async fn task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<RemediationTask, Error> {
    sqlx::query_as(&format!("{} AND task.id = $2", task_select()))
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)
}
