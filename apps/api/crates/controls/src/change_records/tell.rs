//! Notices about a change's approval.

use sqlx::PgConnection;

use super::model::{ChangeState, ChangeType};
use crate::{
    AppError,
    access::Member,
    errors::database_unavailable,
    notices::{self, Approvers, Change},
    notification_events::NotificationEventKind,
    route_guard::APPROVE_IN_PROGRAM,
};

#[derive(sqlx::FromRow)]
struct Told {
    title: String,
    requester_member_id: String,
    change_type: ChangeType,
    state: ChangeState,
    approved: bool,
}

async fn read(connection: &mut PgConnection, workspace: &str, id: i64) -> Result<Told, AppError> {
    sqlx::query_as(
        "SELECT title, requester_member_id, change_type, state, approved_at IS NOT NULL AS approved
         FROM change_records WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)
}

/// Asks the approvers when the change now waits for them: it was submitted, or it is an emergency that
/// was implemented first. `occurrence` is the request that brought it there.
pub(super) async fn approvers(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    id: i64,
    occurrence: &str,
) -> Result<(), AppError> {
    let change = read(connection, workspace, id).await?;
    let waits = !change.approved
        && (change.state == ChangeState::AwaitingApproval
            || (change.change_type == ChangeType::Emergency
                && change.state == ChangeState::Implemented));
    if !waits {
        return Ok(());
    }
    notices::approval_asked(
        connection,
        Change {
            workspace,
            actor: Some(actor),
            kind: "change_record",
            id: &id.to_string(),
            title: &change.title,
            link: &format!("/changes/{id}"),
        },
        NotificationEventKind::ApprovalRequested,
        occurrence,
        Approvers::All(APPROVE_IN_PROGRAM),
        &[&change.requester_member_id],
    )
    .await
    .map_err(database_unavailable)
}

/// Tells the requester that the change was approved or rejected.
pub(super) async fn requester(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    occurrence: &str,
) -> Result<(), AppError> {
    let change = read(connection, &member.workspace_id, id).await?;
    notices::decided(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "change_record",
            id: &id.to_string(),
            title: &change.title,
            link: &format!("/changes/{id}"),
        },
        occurrence,
        &change.requester_member_id,
    )
    .await
    .map_err(database_unavailable)
}
