use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};

use super::{
    dsr::{complete_dsr_system_on_task_close, lock_dsr_parent},
    models::RemediationTask,
    queries::task,
    sql::another_verifier,
    types::{Error, SourceKind},
};
use crate::{
    access::Member,
    evidence_documents::is_readable,
    external_findings::tell_retest_ready,
    notices::{self, Change},
};

/// Locks the vendor finding pointing at task `id` before the task row itself, matching the
/// finding-then-task order `open` takes them in. A no-op for non-vendor tasks.
pub(super) async fn lock_vendor_finding(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<(), Error> {
    sqlx::query(
        "SELECT 1 FROM vendor_findings WHERE workspace_id = $1 AND remediation_task_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(())
}

/// Refuses a fix step on a task of the source `kind` by a member other than its assignee (`owner`,
/// none once the assignee left). Another member's task reads as not found to a member whose
/// contribution reaches only their own work. A source no fix closes is refused as such; on any
/// other, a member who reads every task is told only the assignee records the fix, and reassigns
/// the task to themselves first.
fn require_assignee(
    member: &Member,
    owner: Option<&str>,
    kind: SourceKind,
    source_id: &str,
) -> Result<(), Error> {
    if member
        .contribution_scope()
        .is_some_and(|own| owner != Some(own))
    {
        Err(Error::NotAssigned)
    } else if !kind.supports_fix_document_for(source_id) {
        Err(Error::NotEligible)
    } else if owner != Some(member.member_id.as_str()) {
        Err(Error::NotAssignee)
    } else {
        Ok(())
    }
}

async fn proven_by_connector_run(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    kind: SourceKind,
    failure_check_id: Option<&str>,
) -> Result<bool, Error> {
    if kind != SourceKind::ConnectorCheck {
        return Ok(false);
    }
    let Some(check_id) = failure_check_id else {
        return Ok(false);
    };
    let proven = sqlx::query_scalar::<_, Option<String>>("SELECT connector_check_fixed_by($1, $2)")
        .bind(workspace)
        .bind(check_id)
        .fetch_one(&mut **tx)
        .await?;
    Ok(proven.is_some())
}

/// Who owns a fix document `member` uploads for task `id`: the member who assigned the task. The
/// task must be assigned to them, of a source that closes by a fix document, and still open
/// (unverified, so the assignee can record a first fix or replace one before verification).
pub(crate) async fn fix_document_owner(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<String, Error> {
    let (kind, source_id, owner, assigned_by, failure_check_id, closed) = sqlx::query_as::<
        _,
        (
            SourceKind,
            String,
            Option<String>,
            String,
            Option<String>,
            bool,
        ),
    >(
        "SELECT source_kind, source_id, owner_member_id, assigned_by, failure_check_id,
                    verified_at IS NOT NULL OR closure_note IS NOT NULL
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    require_assignee(member, owner.as_deref(), kind, &source_id)?;
    if closed
        || proven_by_connector_run(tx, &member.workspace_id, kind, failure_check_id.as_deref())
            .await?
    {
        return Err(Error::Conflict);
    }
    Ok(assigned_by)
}

/// Records or replaces the fix of a task whose source supports fix documents (findings, noted
/// exceptions, and retrospective PR-scoped `github.change-approval` tasks), with its evidence
/// document. The task stays open until a member with program management verifies the fix
/// ([`verify`]); until then, its assignee may replace the recorded fix with another document
/// version, keeping every earlier fix in history. Other automated sources close only by a later
/// complete passing run, never by a recorded fix. Only the task's assignee records or replaces it;
/// a member whose contribution reaches only their own work names a version they uploaded.
/// A document the member may not read answers like a missing one.
pub(crate) async fn fix(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    document_id: i64,
    document_version: i32,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let (kind, source_id, recorded_id, recorded_version, verified, owner, failure_check_id) =
        sqlx::query_as::<
            _,
            (
                SourceKind,
                String,
                Option<i64>,
                Option<i32>,
                bool,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT source_kind, source_id, fix_document_id, fix_document_version,
                    verified_at IS NOT NULL, owner_member_id, failure_check_id
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    require_assignee(member, owner.as_deref(), kind, &source_id)?;
    if let Some(recorded) = recorded_id.zip(recorded_version)
        && recorded == (document_id, document_version)
    {
        return task(tx, workspace, id).await;
    }
    if verified || proven_by_connector_run(tx, workspace, kind, failure_check_id.as_deref()).await?
    {
        return Err(Error::Conflict);
    }
    if !is_readable(&mut *tx, member, document_id).await? {
        return Err(Error::NotFound);
    }
    sqlx::query_scalar::<_, i32>(
        "SELECT version FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3
           AND ($4::text IS NULL OR uploaded_by_member_id = $4)
         FOR KEY SHARE",
    )
    .bind(workspace)
    .bind(document_id)
    .bind(document_version)
    .bind(member.contribution_scope())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    sqlx::query(
        "UPDATE remediation_tasks SET fix_document_id = $3, fix_document_version = $4, fixed_by = $5,
             fixed_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(document_id)
    .bind(document_version)
    .bind(&member.member_id)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, fix_document_id, fix_document_version)
         VALUES ($1, $2, 'fixed', $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(document_id)
    .bind(document_version)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    task(tx, workspace, id).await
}

/// Refuses a decision that does not name the fix it was made on, or names one that was replaced since.
fn require_fix_read(
    fixed_at: Option<DateTime<Utc>>,
    expected: Option<DateTime<Utc>>,
) -> Result<(), Error> {
    let expected = expected.ok_or(Error::FixVersionRequired)?;
    if fixed_at != Some(expected) {
        return Err(Error::FixChanged);
    }
    Ok(())
}

/// Sends a recorded fix back to the assignee with a reason so the task returns to open and the
/// assignee can record another fix. The returned fix document and reason stay in the task's
/// history. Refuses tasks that do not close by a fix document, have no recorded fix, or are
/// already verified.
pub(crate) async fn send_back(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    reason: &str,
    expected_fixed_at: Option<DateTime<Utc>>,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let (kind, source_id, document, version, verified, fixed_at, failure_check_id) =
        sqlx::query_as::<
            _,
            (
                SourceKind,
                String,
                Option<i64>,
                Option<i32>,
                bool,
                Option<DateTime<Utc>>,
                Option<String>,
            ),
        >(
            "SELECT source_kind, source_id, fix_document_id, fix_document_version,
                    verified_at IS NOT NULL, fixed_at, failure_check_id
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if !kind.supports_fix_document_for(&source_id) {
        return Err(Error::NotEligible);
    }
    if verified || proven_by_connector_run(tx, workspace, kind, failure_check_id.as_deref()).await?
    {
        return Err(Error::Conflict);
    }
    let (Some(document), Some(version)) = (document, version) else {
        return Err(Error::NotFixed);
    };
    require_fix_read(fixed_at, expected_fixed_at)?;
    sqlx::query(
        "UPDATE remediation_tasks
         SET fix_document_id = NULL, fix_document_version = NULL, fixed_by = NULL, fixed_at = NULL
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, fix_document_id, fix_document_version, note)
         VALUES ($1, $2, 'returned', $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(document)
    .bind(version)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    let task = task(tx, workspace, id).await?;
    if let Some(fixed_at) = fixed_at {
        let link = format!("/my-work?peek=remediation_task%3A{id}");
        let change = Change {
            workspace,
            actor: Some(&member.member_id),
            kind: "remediation_task",
            id: &task.id,
            title: &task.title,
            link: &link,
        };
        let occurrence = fixed_at.timestamp_micros().to_string();
        match &task.owner {
            Some(owner) if !task.unowned => {
                notices::returned(tx, change, &occurrence, &owner.id).await?;
            }
            _ => notices::returned_unassigned(tx, change, &occurrence).await?,
        }
    }
    Ok(task)
}

/// Verifies the fix recorded on a task, which closes it: the separate step after its assignee
/// recorded the fix, by another member than the one who recorded it. The member who recorded it
/// verifies it only while no other member holds program management, and the task then reads as
/// self-verified. A task already verified is returned as it is; a task whose fix is not recorded
/// yet, or of a source that closes by a run or a decision, is refused.
pub(crate) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    expected_fixed_at: Option<DateTime<Utc>>,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let (kind, source_id, document, version, verified, fixer, fixed_at, failure_check_id) =
        sqlx::query_as::<
            _,
            (
                SourceKind,
                String,
                Option<i64>,
                Option<i32>,
                bool,
                Option<String>,
                Option<DateTime<Utc>>,
                Option<String>,
            ),
        >(
            "SELECT source_kind, source_id, fix_document_id, fix_document_version,
                    verified_at IS NOT NULL, fixed_by, fixed_at, failure_check_id
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if !kind.supports_fix_document_for(&source_id) {
        return Err(Error::NotEligible);
    }
    if verified {
        return if document.is_some() {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    if proven_by_connector_run(tx, workspace, kind, failure_check_id.as_deref()).await? {
        return Err(Error::Conflict);
    }
    let (Some(document), Some(version)) = (document, version) else {
        return Err(Error::NotFixed);
    };
    require_fix_read(fixed_at, expected_fixed_at)?;
    if fixer.as_deref() == Some(member.member_id.as_str())
        && sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
            "SELECT {}",
            another_verifier("$2")
        )))
        .bind(workspace)
        .bind(&member.member_id)
        .fetch_one(&mut **tx)
        .await?
    {
        return Err(Error::SelfVerification);
    }
    sqlx::query(
        "UPDATE remediation_tasks SET verified_by = $3, verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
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
    .bind(document)
    .bind(version)
    .execute(&mut **tx)
    .await?;
    if kind == SourceKind::DataSubjectRequest {
        let doc_note = sqlx::query_scalar::<_, String>(
            "SELECT title FROM evidence_documents WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(document)
        .fetch_optional(&mut **tx)
        .await?
        .map(|title| format!("Verified fix document: {title}"));
        complete_dsr_system_on_task_close(
            tx,
            workspace,
            &member.member_id,
            id,
            "evidence",
            doc_note.as_deref(),
            false,
        )
        .await?;
    }
    if kind == SourceKind::ExternalFinding {
        tell_retest_ready(tx, member, &source_id, id).await?;
    }
    task(tx, workspace, id).await
}
