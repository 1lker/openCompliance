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
    InvalidProof,
    Conflict,
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

pub(crate) struct Assignment {
    pub(crate) request_id: String,
    pub(crate) check_id: String,
    pub(crate) owner_member_id: String,
    pub(crate) due_on: NaiveDate,
}

#[derive(Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum RemediationTaskStatus {
    Open,
    Verified,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationTask {
    id: String,
    /// `github` for GitHub scheduled checks and GitHub connector checks; otherwise the connector.
    provider: String,
    check_id: String,
    check_title: String,
    target_name: String,
    failed_at: DateTime<Utc>,
    /// Kept when the owner loses the operator role, cleared when the owner leaves the
    /// workspace; either way `unowned` says the task needs a new owner.
    #[sqlx(json)]
    owner: Option<RemediationPerson>,
    unowned: bool,
    /// Fixed when the task is first recorded; absent on GitHub tasks recorded before due dates.
    due_on: Option<NaiveDate>,
    overdue: bool,
    status: RemediationTaskStatus,
    proof_check_id: Option<String>,
    proof_checked_at: Option<DateTime<Utc>>,
    verified_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    verified_by: Option<RemediationPerson>,
    /// Newest later complete passing run of the same rule and target, while the task is open.
    #[sqlx(json)]
    proof_candidate: Option<ProofCandidate>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofCandidate {
    check_id: String,
    checked_at: DateTime<Utc>,
}

/// A member by name; `active` is false once they left the workspace or its operator role.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationPerson {
    id: String,
    display_name: String,
    active: bool,
}

/// Task columns for the workspace `$1`; the overdue and owner rules are the program's own.
fn task_select() -> String {
    format!(
        "SELECT task.id::text AS id, COALESCE(record.provider, 'github') AS provider,
                task.failure_check_id AS check_id, failure.title AS check_title,
                failure.repository AS target_name, failure.checked_at AS failed_at,
                {owner} AS owner, NOT {OPERATOR_MEMBER} AS unowned, task.due_on,
                COALESCE(task.verified_at IS NULL AND {overdue}, false) AS overdue,
                CASE WHEN task.verified_at IS NULL THEN 'open' ELSE 'verified' END AS status,
                task.proof_check_id, proof.checked_at AS proof_checked_at, task.verified_at,
                {verifier} AS verified_by,
                COALESCE((
                    SELECT jsonb_build_object('checkId', candidate.id, 'checkedAt', candidate.checked_at)
                    FROM checks candidate
                    WHERE task.verified_at IS NULL AND (candidate.workspace_id, candidate.id)
                        = (task.workspace_id, connector_check_latest_proof(task.workspace_id, task.failure_check_id))
                ), 'null'::jsonb) AS proof_candidate
         FROM remediation_tasks task
         JOIN checks failure ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_check_id)
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (task.workspace_id, task.failure_check_id)
         LEFT JOIN checks proof ON (proof.workspace_id, proof.id) = (task.workspace_id, task.proof_check_id)
         WHERE task.workspace_id = $1",
        owner = person_json("task.owner_member_id"),
        verifier = person_json("task.verified_by"),
        overdue = date_overdue("task.due_on"),
    )
}

pub(crate) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    before: Option<i64>,
    check: Option<&str>,
) -> Result<(Vec<RemediationTask>, Option<String>), Error> {
    let mut tasks = sqlx::query_as::<_, RemediationTask>(&format!(
        "{} AND ($2::bigint IS NULL OR task.id < $2)
           AND ($4::text IS NULL OR task.failure_check_id = $4)
         ORDER BY task.id DESC LIMIT $3",
        task_select()
    ))
    .bind(workspace)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(check)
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

pub(crate) async fn assign(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    input: Assignment,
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
    let prior = sqlx::query_as::<_, (i64, bool)>(
        "SELECT entry.task_id, (task.failure_check_id, entry.owner_member_id, task.due_on) = ($4, $5, $6)
         FROM remediation_task_requests entry
         JOIN remediation_tasks task ON (task.workspace_id, task.id) = (entry.workspace_id, entry.task_id)
         WHERE entry.workspace_id = $1 AND entry.actor_member_id = $2 AND entry.request_id = $3",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .bind(&input.check_id)
    .bind(&input.owner_member_id)
    .bind(input.due_on)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((id, matches)) = prior {
        return if matches {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    let failed = sqlx::query_scalar::<_, bool>(
        "SELECT c.status = 'failed' AND record.check_id IS NOT NULL
         FROM checks c
         LEFT JOIN connector_check_records record ON (record.workspace_id, record.check_id) = (c.workspace_id, c.id)
         WHERE c.workspace_id = $1 AND c.id = $2
         FOR SHARE OF c",
    )
    .bind(workspace)
    .bind(&input.check_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if !failed {
        return Err(Error::NotEligible);
    }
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
    let existing = sqlx::query_as::<_, (i64, Option<NaiveDate>, Option<String>, bool)>(
        "SELECT id, due_on, owner_member_id, verified_at IS NOT NULL FROM remediation_tasks
         WHERE workspace_id = $1 AND failure_check_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(&input.check_id)
    .fetch_optional(&mut **tx)
    .await?;
    let id = match existing {
        None => {
            let id = sqlx::query_scalar::<_, i64>(&format!(
                "INSERT INTO remediation_tasks
                     (workspace_id, failure_check_id, owner_member_id, opened_by, assigned_by, due_on)
                 SELECT $1, $2, $3, $4, $4, $5 WHERE NOT {} RETURNING id",
                date_overdue("$5::date")
            ))
            .bind(workspace)
            .bind(&input.check_id)
            .bind(&input.owner_member_id)
            .bind(actor)
            .bind(input.due_on)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::InvalidDueDate)?;
            assigned(tx, workspace, id, actor, &input.owner_member_id).await?;
            id
        }
        Some((_, _, _, true)) => return Err(Error::Conflict),
        Some((_, due_on, _, _)) if due_on != Some(input.due_on) => return Err(Error::DueDateFixed),
        Some((id, _, owner, _)) => {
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

/// Closes a connector task with a later complete passing check of the same rule and target.
pub(crate) async fn prove(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    proof_check_id: &str,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    let (failure_check_id, connector, proved) =
        sqlx::query_as::<_, (String, bool, Option<String>)>(
            "SELECT failure_check_id, failure_run_id IS NULL, proof_check_id FROM remediation_tasks
             WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if let Some(proved) = proved {
        return if proved == proof_check_id {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    if !connector {
        // GitHub scheduled-check tasks are proved by a later scheduled run.
        return Err(Error::NotEligible);
    }
    let proof = sqlx::query_scalar::<_, bool>(
        "SELECT connector_check_proves($1, $3, proof.id) FROM checks proof
         WHERE proof.workspace_id = $1 AND proof.id = $2 FOR SHARE",
    )
    .bind(workspace)
    .bind(proof_check_id)
    .bind(&failure_check_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if !proof {
        return Err(Error::InvalidProof);
    }
    sqlx::query(
        "UPDATE remediation_tasks SET proof_check_id = $3, verified_by = $4, verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(proof_check_id)
    .bind(&member.member_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, proof_check_id)
         VALUES ($1, $2, 'verified', $3, $4)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(proof_check_id)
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
