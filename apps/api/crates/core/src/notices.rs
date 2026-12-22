//! Tells members about work that became theirs, an approval that is asked of them, and the decision on
//! what they proposed. Each function adds one event to the notification outbox in the caller's
//! transaction, so a change that rolls back tells nobody. The member who acts is never told.

use sqlx::PgConnection;

use crate::{
    access::DEMO_WORKSPACE,
    notification_events::{
        NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
        emit_in_connection,
    },
    route_guard::Admits,
};

/// The record that changed, in the workspace and by the member that changed it.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub workspace: &'a str,
    pub actor: &'a str,
    /// The record's kind and ID, which tell its notices apart from those of other records.
    pub kind: &'a str,
    pub id: &'a str,
    pub title: &'a str,
    pub link: &'a str,
}

impl Change<'_> {
    fn event(
        &self,
        kind: NotificationEventKind,
        occurrence: &str,
        members: Vec<String>,
    ) -> NewNotificationEvent {
        NewNotificationEvent::new(
            self.workspace,
            kind,
            format!("{}:{}:{occurrence}", self.kind, self.id),
            NotificationTarget::new(self.kind, self.id, self.title, self.link),
            RecipientScope::members(members),
        )
        .with_actor(self.actor)
    }
}

/// The record got `owner` as its owner. Everything one transaction assigns to a member reaches them
/// as one notice.
pub async fn assigned(
    connection: &mut PgConnection,
    change: Change<'_>,
    owner: &str,
) -> Result<(), sqlx::Error> {
    if change.workspace == DEMO_WORKSPACE || owner == change.actor {
        return Ok(());
    }
    let moment: i64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM transaction_timestamp()) * 1000000)::bigint",
    )
    .fetch_one(&mut *connection)
    .await?;
    let event = change
        .event(
            NotificationEventKind::Assignment,
            &format!("assigned:{moment}"),
            vec![owner.to_owned()],
        )
        .with_batch_key(format!("assigned:{owner}:{moment}"));
    emit_in_connection(connection, event).await?;
    Ok(())
}

/// Who is asked to decide.
pub enum Approvers {
    Named(Vec<String>),
    /// Every member whose permissions admit the decision.
    All(Admits),
}

/// A decision on the record is asked for. `involved` may not decide on it and is not asked. When that
/// leaves nobody, a single person runs the workspace and nobody is told. `occurrence` is the submission.
pub async fn approval_asked(
    connection: &mut PgConnection,
    change: Change<'_>,
    kind: NotificationEventKind,
    occurrence: &str,
    approvers: Approvers,
    involved: &[&str],
) -> Result<(), sqlx::Error> {
    if change.workspace == DEMO_WORKSPACE {
        return Ok(());
    }
    let approvers = match approvers {
        Approvers::Named(named) => named,
        Approvers::All(admits) => {
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT member.member_id FROM workspace_members member
                 WHERE member.workspace_id = $1 AND member.member_id <> ALL($2) AND {}",
                admits.member_sql("member")
            )))
            .bind(change.workspace)
            .bind(involved)
            .fetch_all(&mut *connection)
            .await?
        }
    };
    if approvers.iter().all(|approver| approver == change.actor) {
        return Ok(());
    }
    let event = change.event(kind, &format!("asked:{occurrence}"), approvers);
    emit_in_connection(connection, event).await?;
    Ok(())
}

/// A decision was recorded on what `proposer` submitted.
pub async fn decided(
    connection: &mut PgConnection,
    change: Change<'_>,
    occurrence: &str,
    proposer: &str,
) -> Result<(), sqlx::Error> {
    if change.workspace == DEMO_WORKSPACE || proposer == change.actor {
        return Ok(());
    }
    let event = change.event(
        NotificationEventKind::ApprovalDecided,
        &format!("decided:{occurrence}"),
        vec![proposer.to_owned()],
    );
    emit_in_connection(connection, event).await?;
    Ok(())
}
