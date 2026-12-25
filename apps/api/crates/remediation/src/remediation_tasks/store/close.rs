use chrono::{DateTime, Utc};
use sqlx::{FromRow, Postgres, Transaction};

use super::{
    dsr::{complete_dsr_system_on_task_close, lock_dsr_parent},
    fix::lock_vendor_finding,
    models::RemediationTask,
    queries::task,
    sql::another_verifier,
    types::{ClosedBy, Error, SourceKind},
};
use crate::access::{self, Member};

#[derive(FromRow)]
struct CloseTask {
    source_kind: SourceKind,
    source_id: String,
    closure_note: Option<String>,
    failure_run_id: Option<i64>,
    failure_check_id: Option<String>,
    verified_at: Option<DateTime<Utc>>,
    proof_check_id: Option<String>,
    fix_document_id: Option<i64>,
    owner_member_id: Option<String>,
    closed_not_relevant: bool,
}

/// Closes a task whose source closes by decision, or a connector task whose connector is
/// disconnected (without proof), with the operator's written reason. A replay with the same note
/// returns the task; a different note, an already-proven connector task, a task whose connector is
/// still connected, or a task of any other source is refused.
///
/// `not_relevant` closes the task as not relevant, with the note as its justification: only a
/// source that closes by decision and is not a check (a vendor finding or a data subject
/// request's system), and never by its own assignee while another member manages the program. A
/// control review is not one: its needs-work outcome clears by the work or a new review.
pub(crate) async fn close(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    note: &str,
    not_relevant: bool,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let CloseTask {
        source_kind: kind,
        source_id,
        closure_note: recorded,
        failure_run_id,
        failure_check_id,
        verified_at,
        proof_check_id,
        fix_document_id,
        owner_member_id,
        closed_not_relevant,
    } = sqlx::query_as::<_, CloseTask>(
        "SELECT source_kind, source_id, closure_note, failure_run_id, failure_check_id, verified_at,
                proof_check_id, fix_document_id, owner_member_id, closed_not_relevant
         FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if let Some(recorded) = recorded {
        return if recorded == note && closed_not_relevant == not_relevant {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    if not_relevant {
        if !kind.may_be_not_relevant() {
            return Err(Error::NotEligible);
        }
        if owner_member_id.as_deref() == Some(member.member_id.as_str())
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
    }
    if kind.supports_decision_close_for(&source_id) {
        if fix_document_id.is_some() && verified_at.is_none() {
            return Err(Error::FixRecorded);
        }
        if verified_at.is_some() || proof_check_id.is_some() {
            return Err(Error::Conflict);
        }
        if kind == SourceKind::ConnectorCheck
            && let Some(check_id) = failure_check_id.as_deref()
        {
            let proven =
                sqlx::query_scalar::<_, Option<String>>("SELECT connector_check_fixed_by($1, $2)")
                    .bind(workspace)
                    .bind(check_id)
                    .fetch_one(&mut **tx)
                    .await?;
            if proven.is_some() {
                return Err(Error::Conflict);
            }
        }
        sqlx::query(
            "UPDATE remediation_tasks SET closure_note = $3, verified_by = $4, verified_at = statement_timestamp(),
                    closed_not_relevant = $5
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(id)
        .bind(note)
        .bind(&member.member_id)
        .bind(not_relevant)
        .execute(&mut **tx)
        .await
        .map_err(Error::InputStorage)?;
        if not_relevant {
            access::event(
                tx,
                workspace,
                &member.member_id,
                "work_marked_not_relevant",
                None,
            )
            .await?;
        }
        sqlx::query(
            "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, note)
             VALUES ($1, $2, 'verified', $3, $4)",
        )
        .bind(workspace)
        .bind(id)
        .bind(&member.member_id)
        .bind(note)
        .execute(&mut **tx)
        .await
        .map_err(Error::InputStorage)?;
        if kind == SourceKind::DataSubjectRequest {
            complete_dsr_system_on_task_close(
                tx,
                workspace,
                &member.member_id,
                id,
                "decision",
                Some(note),
                true,
            )
            .await?;
        }
        return task(tx, workspace, id).await;
    }
    match kind.closed_by() {
        ClosedBy::Run => {
            if verified_at.is_some() || proof_check_id.is_some() {
                return Err(Error::Conflict);
            }
            if kind == SourceKind::ConnectorCheck
                && let Some(check_id) = failure_check_id.as_deref()
            {
                let proven = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT connector_check_fixed_by($1, $2)",
                )
                .bind(workspace)
                .bind(check_id)
                .fetch_one(&mut **tx)
                .await?;
                if proven.is_some() {
                    return Err(Error::Conflict);
                }
            }
            let provider = match kind {
                SourceKind::GithubScheduledCheck => Some("github".to_owned()),
                SourceKind::ConnectorCheck => {
                    let recorded_provider = match failure_check_id.as_deref() {
                        Some(check_id) => {
                            sqlx::query_scalar::<_, String>(
                                "SELECT provider FROM connector_check_records
                                 WHERE workspace_id = $1 AND check_id = $2
                                   AND target_id NOT LIKE 'prowler:%'",
                            )
                            .bind(workspace)
                            .bind(check_id)
                            .fetch_optional(&mut **tx)
                            .await?
                        }
                        None => None,
                    };
                    recorded_provider.or_else(|| failure_run_id.map(|_| "github".to_owned()))
                }
                _ => None,
            };
            // A connector removed from Open Compliance (Heroku, migration 0573) listed the task's
            // failing check in `removed_connector_check_records`: it counts as disconnected since
            // the removal. So does the failing check of an AWS account a member stopped reading
            // or of a repository a member took out of scope, also once the connector left its account.
            // One whose test passed with resources left out since is listed too: its connector is
            // not disconnected, so the closure says what happened instead.
            let marker = match (kind, failure_check_id.as_deref()) {
                (SourceKind::ConnectorCheck | SourceKind::GithubScheduledCheck, Some(check_id)) => {
                    sqlx::query_as::<_, (DateTime<Utc>, bool)>(
                        "SELECT removed_at, left_out FROM removed_connector_check_records
                         WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(workspace)
                    .bind(check_id)
                    .fetch_optional(&mut **tx)
                    .await?
                }
                _ => None,
            };
            let removed_at = marker.and_then(|(at, left_out)| (!left_out).then_some(at));
            let left_out_at = marker.and_then(|(at, left_out)| left_out.then_some(at));
            let disconnected_at = if removed_at.is_some() {
                removed_at
            } else if let Some(provider) = provider {
                if provider == "slack" {
                    // Disconnecting Slack deletes its `slack_connections` row, so locking
                    // `slack_connections` acquires no lock while disconnected. Serialize against
                    // `slack_connector::store::{connect, disconnect}` on the `workspaces` row, which
                    // always exists: `FOR SHARE` conflicts with the `FOR NO KEY UPDATE` lock taken on
                    // Slack connect/disconnect, and under Read Committed the following
                    // `connector_disconnected_at` query reads a fresh statement snapshot after any
                    // concurrent reconnect commits (PostgreSQL Explicit Locking & Read Committed docs:
                    // https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-ROWS
                    // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED).
                    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR SHARE")
                        .bind(workspace)
                        .execute(&mut **tx)
                        .await?;
                    sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
                        "SELECT connector_disconnected_at($1, 'slack')",
                    )
                    .bind(workspace)
                    .fetch_one(&mut **tx)
                    .await?
                } else {
                    // Hold the connector inventory row FOR SHARE so a concurrent reconnect serializes
                    // with closing a task without proof.
                    sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
                        "SELECT disconnected_at FROM connector_inventory
                     WHERE workspace_id = $1 AND provider = $2 FOR SHARE",
                    )
                    .bind(workspace)
                    .bind(&provider)
                    .fetch_optional(&mut **tx)
                    .await?
                    .flatten()
                }
            } else {
                return Err(Error::ConnectorConnected);
            };
            let left_out_at = left_out_at.filter(|_| disconnected_at.is_none());
            if disconnected_at.is_none() && left_out_at.is_none() {
                return Err(Error::ConnectorConnected);
            }
            sqlx::query(
                "UPDATE remediation_tasks
                 SET closure_note = $3, closed_connector_disconnected_at = $4,
                     closed_resources_left_out_at = $6,
                     verified_by = $5, verified_at = statement_timestamp()
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(id)
            .bind(note)
            .bind(disconnected_at)
            .bind(&member.member_id)
            .bind(left_out_at)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            sqlx::query(
                "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, note)
                 VALUES ($1, $2, 'closed_without_proof', $3, $4)",
            )
            .bind(workspace)
            .bind(id)
            .bind(&member.member_id)
            .bind(note)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            access::event(
                tx,
                workspace,
                &member.member_id,
                "remediation_closed_without_proof",
                failure_check_id.as_deref(),
            )
            .await?;
            task(tx, workspace, id).await
        }
        _ => Err(Error::NotEligible),
    }
}
