use chrono::NaiveDate;
use sqlx::{Postgres, Transaction};

use super::types::Severity;
use crate::access::Member;

/// Parameters for opening a remediation task backing a nonconformity.
pub struct NonconformityTaskInput<'a> {
    pub nonconformity_id: i64,
    pub owner_member_id: &'a str,
    pub severity: Severity,
    pub default_due_on: NaiveDate,
    pub due_on: NaiveDate,
    pub due_reason: Option<&'a str>,
}

/// Opens the backing remediation task for a nonconformity inside the caller's transaction.
pub async fn open_nonconformity(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    input: NonconformityTaskInput<'_>,
) -> Result<i64, sqlx::Error> {
    let workspace = member.workspace_id.as_str();
    let actor = member.member_id.as_str();
    let source_id = input.nonconformity_id.to_string();
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
              severity, default_due_on, due_on, due_reason)
         VALUES ($1, 'nonconformity', $2, $3, $4, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&source_id)
    .bind(input.owner_member_id)
    .bind(actor)
    .bind(input.severity)
    .bind(input.default_due_on)
    .bind(input.due_on)
    .bind(input.due_reason)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, severity,
              default_due_on, due_on, due_reason)
         VALUES ($1, $2, 'assigned', $3, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(input.owner_member_id)
    .bind(input.severity)
    .bind(input.default_due_on)
    .bind(input.due_on)
    .bind(input.due_reason)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

/// Syncs owner and due date changes from a nonconformity revision onto its backing remediation task.
pub async fn update_nonconformity_task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    actor: &str,
    task_id: i64,
    owner_member_id: &str,
    due_on: NaiveDate,
    due_reason: Option<&str>,
) -> Result<(), sqlx::Error> {
    let previous_owner = sqlx::query_scalar::<_, Option<String>>(
        "SELECT owner_member_id FROM remediation_tasks
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(task_id)
    .fetch_optional(&mut **tx)
    .await?
    .flatten();
    let owner_changed = previous_owner.as_deref() != Some(owner_member_id);
    sqlx::query(
        "UPDATE remediation_tasks
         SET owner_member_id = $3,
             due_on = $4,
             due_reason = $5,
             assigned_by = CASE WHEN $6 THEN $7 ELSE assigned_by END,
             assigned_at = CASE WHEN $6 THEN statement_timestamp() ELSE assigned_at END
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(owner_member_id)
    .bind(due_on)
    .bind(due_reason)
    .bind(owner_changed)
    .bind(actor)
    .execute(&mut **tx)
    .await?;
    if owner_changed {
        sqlx::query(
            "INSERT INTO remediation_task_history
                 (workspace_id, task_id, kind, actor_member_id, owner_member_id, due_on, due_reason)
             VALUES ($1, $2, 'assigned', $3, $4, $5, $6)",
        )
        .bind(workspace)
        .bind(task_id)
        .bind(actor)
        .bind(owner_member_id)
        .bind(due_on)
        .bind(due_reason)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Closes the backing remediation task when an independent effectiveness review confirms closure.
pub async fn close_nonconformity_task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    reviewer_member_id: &str,
    task_id: i64,
    closure_note: &str,
) -> Result<(), sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE remediation_tasks
         SET closure_note = $3, verified_by = $4, verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2 AND verified_at IS NULL",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(closure_note)
    .bind(reviewer_member_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if updated > 0 {
        sqlx::query(
            "INSERT INTO remediation_task_history
                 (workspace_id, task_id, kind, actor_member_id, note)
             VALUES ($1, $2, 'verified', $3, $4)",
        )
        .bind(workspace)
        .bind(task_id)
        .bind(reviewer_member_id)
        .bind(closure_note)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
