use chrono::NaiveDate;
use sqlx::{PgConnection, Postgres, Transaction};

use super::types::Error;
use crate::{
    control_register::TODAY_UTC,
    notices::{self, Change},
};

/// What a notice calls the task: a request's reference can point to the person who made it.
const NOTICE_TITLE: &str = "Data subject request task";

async fn tell_owner(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    task: i64,
    owner: &str,
) -> Result<(), sqlx::Error> {
    notices::assigned(
        connection,
        Change {
            workspace,
            actor: Some(actor),
            kind: "remediation_task",
            id: &task.to_string(),
            title: NOTICE_TITLE,
            link: &format!("/my-work?peek=remediation_task%3A{task}"),
        },
        owner,
    )
    .await
}

/// Locks the parent data subject request pointing at task `id` before the task row itself,
/// matching the `data_subject_requests -> dsr_affected_systems / remediation_tasks` lock order
/// taken by DSR writers so concurrent task closure and DSR response/updates never deadlock.
/// A no-op for non-DSR tasks.
pub(super) async fn lock_dsr_parent(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<(), Error> {
    sqlx::query(
        "SELECT 1
         FROM data_subject_requests d
         JOIN dsr_affected_systems s
           ON (s.workspace_id, s.dsr_id) = (d.workspace_id, d.id)
         WHERE s.workspace_id = $1 AND s.remediation_task_id = $2
         FOR UPDATE OF d",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(())
}

/// Updates the linked `dsr_affected_systems` row to `completed` and appends a non-PII
/// `system_task_closed` audit event when a DSR remediation task closes (by verified fix evidence
/// or by operator decision with a note).
pub(super) async fn complete_dsr_system_on_task_close(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    actor_member_id: &str,
    task_id: i64,
    closed_by: &str,
    note: Option<&str>,
    overwrite_note: bool,
) -> Result<(), Error> {
    let updated = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
        "UPDATE dsr_affected_systems s
         SET execution_status = 'completed',
             completed_on = GREATEST(d.received_on, {TODAY_UTC}),
             note = CASE WHEN $4 THEN $3 ELSE COALESCE(s.note, $3) END
         FROM data_subject_requests d
         WHERE (d.workspace_id, d.id) = (s.workspace_id, s.dsr_id)
           AND s.workspace_id = $1
           AND s.remediation_task_id = $2
         RETURNING s.dsr_id, s.scope_entry_id"
    )))
    .bind(workspace)
    .bind(task_id)
    .bind(note)
    .bind(overwrite_note)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((dsr_id, scope_entry_id)) = updated {
        sqlx::query(
            "UPDATE data_subject_requests
             SET updated_by_member_id = $3,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(dsr_id)
        .bind(actor_member_id)
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO dsr_events (workspace_id, dsr_id, kind, actor_member_id, detail)
             VALUES (
                 $1,
                 $2,
                 'system_task_closed',
                 $3,
                 jsonb_build_object(
                     'taskId', $4::text,
                     'scopeEntryId', $5::text,
                     'closedBy', $6::text
                 )
             )",
        )
        .bind(workspace)
        .bind(dsr_id)
        .bind(actor_member_id)
        .bind(task_id.to_string())
        .bind(scope_entry_id.to_string())
        .bind(closed_by)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Outcome of reassigning an open DSR affected-system remediation task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassignDsrTaskResult {
    Updated,
    Unchanged,
    AlreadyClosed,
    FixRecorded,
    NotFound,
}

/// Opens a remediation task for one affected system of an accepted data subject request inside
/// the caller's transaction. Uses the DSR's GDPR statutory deadline as `due_on` with no invented
/// CVSS severity.
pub async fn open_dsr_system_task(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    dsr_id: i64,
    scope_entry_id: i64,
    owner_member_id: &str,
    due_on: NaiveDate,
) -> Result<i64, sqlx::Error> {
    let source_id = format!("{dsr_id}:{scope_entry_id}");
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by, due_on)
         VALUES ($1, 'data_subject_request', $2, $3, $4, $4, $5)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&source_id)
    .bind(owner_member_id)
    .bind(actor)
    .bind(due_on)
    .fetch_one(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, due_on)
         VALUES ($1, $2, 'assigned', $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(owner_member_id)
    .bind(due_on)
    .execute(&mut *connection)
    .await?;
    tell_owner(connection, workspace, actor, id, owner_member_id).await?;
    Ok(id)
}

/// Reassigns an open DSR affected-system remediation task whose fix has not yet been recorded.
pub async fn reassign_dsr_system_task(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    task_id: i64,
    owner_member_id: &str,
) -> Result<ReassignDsrTaskResult, sqlx::Error> {
    let Some((current_owner, fixed, closed)) = sqlx::query_as::<_, (Option<String>, bool, bool)>(
        "SELECT owner_member_id, fixed_at IS NOT NULL, verified_at IS NOT NULL
             FROM remediation_tasks
             WHERE workspace_id = $1 AND id = $2 AND source_kind = 'data_subject_request'
             FOR UPDATE",
    )
    .bind(workspace)
    .bind(task_id)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(ReassignDsrTaskResult::NotFound);
    };
    if closed {
        return Ok(ReassignDsrTaskResult::AlreadyClosed);
    }
    if current_owner.as_deref() == Some(owner_member_id) {
        return Ok(ReassignDsrTaskResult::Unchanged);
    }
    if fixed {
        return Ok(ReassignDsrTaskResult::FixRecorded);
    }
    sqlx::query(
        "UPDATE remediation_tasks
         SET owner_member_id = $3,
             assigned_by = $4,
             assigned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(owner_member_id)
    .bind(actor)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', $3, $4)",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(actor)
    .bind(owner_member_id)
    .execute(&mut *connection)
    .await?;
    tell_owner(connection, workspace, actor, task_id, owner_member_id).await?;
    Ok(ReassignDsrTaskResult::Updated)
}

/// Updates `due_on` on every still-open remediation task linked to a data subject request when
/// its statutory deadline changes (e.g. Art. 12(3) extension or resumed ID-verification pause).
pub async fn sync_dsr_task_due_dates(
    connection: &mut PgConnection,
    workspace: &str,
    dsr_id: i64,
    due_on: NaiveDate,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH locked AS MATERIALIZED (
             SELECT t.id
             FROM dsr_affected_systems s
             JOIN remediation_tasks t
               ON (t.workspace_id, t.id) = (s.workspace_id, s.remediation_task_id)
             WHERE s.workspace_id = $1
               AND s.dsr_id = $2
               AND t.source_kind = 'data_subject_request'
               AND t.verified_at IS NULL
             ORDER BY t.id ASC
             FOR UPDATE OF t
         )
         UPDATE remediation_tasks t
         SET due_on = $3
         FROM locked
         WHERE t.workspace_id = $1 AND t.id = locked.id",
    )
    .bind(workspace)
    .bind(dsr_id)
    .bind(due_on)
    .execute(&mut *connection)
    .await?;
    Ok(())
}
