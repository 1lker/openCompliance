//! Tells members about work that became theirs, an approval that is asked of them, the decision on
//! what they proposed, work that came back to them, a finding to test again and the end of a task they
//! asked for. Each function adds one event to the notification outbox in the caller's transaction, so a
//! change that rolls back tells nobody. The member who acts is never told.

use serde_json::{Map, Value};
use sqlx::PgConnection;

use crate::{
    access::DEMO_WORKSPACE,
    canonical_json::sha256_hex,
    capabilities::Capability,
    notification_events::{
        NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
        emit_in_connection,
    },
    route_guard::Admits,
};

/// The payload field that says what a tester's report came to.
pub const REPORT_OUTCOME: &str = "outcome";

/// The payload field of work that came back while nobody is there to change it.
pub const UNASSIGNED: &str = "unassigned";

/// The record that changed, in the workspace and by the member that changed it.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub workspace: &'a str,
    /// Nobody when the server made the change on a schedule.
    pub actor: Option<&'a str>,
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
        let event = NewNotificationEvent::new(
            self.workspace,
            kind,
            format!("{}:{}:{occurrence}", self.kind, self.id),
            NotificationTarget::new(self.kind, self.id, self.title, self.link),
            RecipientScope::members(members),
        );
        match self.actor {
            Some(actor) => event.with_actor(actor),
            None => event,
        }
    }
}

/// The record got `owner` as its owner. Everything one transaction assigns to a member reaches them
/// as one notice, and so does what the schedule opens for them on one day before that notice is sent.
pub async fn assigned(
    connection: &mut PgConnection,
    change: Change<'_>,
    owner: &str,
) -> Result<(), sqlx::Error> {
    if change.actor == Some(owner) {
        return Ok(());
    }
    assigned_to(connection, change, vec![owner.to_owned()], owner).await
}

/// The record was assigned to each of `members`. What one transaction assigns to the same members
/// reaches them as one notice.
pub async fn assigned_to_all(
    connection: &mut PgConnection,
    change: Change<'_>,
    mut members: Vec<String>,
) -> Result<(), sqlx::Error> {
    members.retain(|member| change.actor != Some(member.as_str()));
    if members.is_empty() {
        return Ok(());
    }
    members.sort_unstable();
    members.dedup();
    let group = sha256_hex(members.join("\n").as_bytes());
    assigned_to(connection, change, members, &group).await
}

/// `group` names the members in the key that joins their assignments into one notice.
async fn assigned_to(
    connection: &mut PgConnection,
    change: Change<'_>,
    members: Vec<String>,
    group: &str,
) -> Result<(), sqlx::Error> {
    if change.workspace == DEMO_WORKSPACE {
        return Ok(());
    }
    let moment: i64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM CASE WHEN $1 THEN transaction_timestamp()
                 ELSE date_trunc('day', transaction_timestamp()) END) * 1000000)::bigint",
    )
    .bind(change.actor.is_some())
    .fetch_one(&mut *connection)
    .await?;
    let event = change
        .event(
            NotificationEventKind::Assignment,
            &format!("assigned:{moment}"),
            members,
        )
        .with_batch_key(format!("assigned:{group}:{moment}"));
    emit_in_connection(connection, event).await?;
    Ok(())
}

/// The register record got `owner` as its owner. An owner whose permissions do not admit reading the
/// record, `reads`, is not told: the link would refuse them.
pub async fn became_owner(
    connection: &mut PgConnection,
    change: Change<'_>,
    owner: &str,
    reads: Admits,
) -> Result<(), sqlx::Error> {
    let may_read: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM workspace_members member
                        WHERE member.workspace_id = $1 AND member.member_id = $2 AND {})",
        reads.member_sql("member")
    )))
    .bind(change.workspace)
    .bind(owner)
    .fetch_one(&mut *connection)
    .await?;
    if may_read {
        assigned(connection, change, owner).await?;
    }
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
/// What one member asks of the same approvers in quick succession, as a pipeline does, reaches them as
/// one notice.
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
    let (named, admitted) = match approvers {
        Approvers::Named(named) => (Some(named), "TRUE".to_owned()),
        Approvers::All(admits) => (None, admits.member_sql("member")),
    };
    // A deactivated member cannot decide, so they do not count as someone who could.
    let mut approvers: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id FROM workspace_members member
         LEFT JOIN workspace_member_profiles profile
           ON (profile.workspace_id,profile.member_id)=(member.workspace_id,member.member_id)
         WHERE member.workspace_id = $1 AND CASE WHEN $3::text[] IS NULL
                    THEN member.member_id <> ALL($2) ELSE member.member_id = ANY($3) END
           AND profile.deactivated_at IS NULL AND {admitted}"
    )))
    .bind(change.workspace)
    .bind(involved)
    .bind(named)
    .fetch_all(&mut *connection)
    .await?;
    if approvers
        .iter()
        .all(|approver| change.actor == Some(approver.as_str()))
    {
        return Ok(());
    }
    approvers.sort_unstable();
    let asked_of = sha256_hex(approvers.join("\n").as_bytes());
    let batch = format!(
        "asked:{}:{}:{asked_of}",
        change.kind,
        change.actor.unwrap_or_default()
    );
    let event = change
        .event(kind, &format!("asked:{occurrence}"), approvers)
        .with_batch_key(batch);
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
    let occurrence = format!("decided:{occurrence}");
    let kind = NotificationEventKind::ApprovalDecided;
    tell_one(connection, change, kind, &occurrence, proposer).await
}

/// What `submitter` handed in was sent back to them, and they are asked to change it.
pub async fn returned(
    connection: &mut PgConnection,
    change: Change<'_>,
    occurrence: &str,
    submitter: &str,
) -> Result<(), sqlx::Error> {
    let occurrence = format!("returned:{occurrence}");
    let kind = NotificationEventKind::ReturnedForChanges;
    tell_one(connection, change, kind, &occurrence, submitter).await
}

/// What was handed in was sent back, and the member who was asked for it has left: those who manage the
/// program give it to somebody else.
pub async fn returned_unassigned(
    connection: &mut PgConnection,
    change: Change<'_>,
    occurrence: &str,
) -> Result<(), sqlx::Error> {
    let payload = Map::from_iter([(UNASSIGNED.to_owned(), true.into())]);
    tell_managers(connection, change, occurrence, payload).await
}

/// What was handed in was sent back, and anybody who manages the program may change it.
pub async fn returned_to_managers(
    connection: &mut PgConnection,
    change: Change<'_>,
    occurrence: &str,
) -> Result<(), sqlx::Error> {
    tell_managers(connection, change, occurrence, Map::new()).await
}

/// Tells those who manage the program that something was sent back.
async fn tell_managers(
    connection: &mut PgConnection,
    change: Change<'_>,
    occurrence: &str,
    payload: Map<String, Value>,
) -> Result<(), sqlx::Error> {
    if change.workspace == DEMO_WORKSPACE {
        return Ok(());
    }
    let kind = NotificationEventKind::ReturnedForChanges;
    let mut event = change
        .event(kind, &format!("returned:{occurrence}"), Vec::new())
        .with_payload(payload);
    event.recipient_scope = RecipientScope::capability(Capability::ProgramManagement);
    emit_in_connection(connection, event).await?;
    Ok(())
}

/// The member the task was given to finished it, and `requester` had asked for it.
pub async fn finished(
    connection: &mut PgConnection,
    change: Change<'_>,
    requester: &str,
) -> Result<(), sqlx::Error> {
    let kind = NotificationEventKind::RequestedTaskFinished;
    tell_one(connection, change, kind, "finished", requester).await
}

/// The fix of the finding was verified, so `tester` can test it again. `occurrence` is the fix.
pub async fn retest_ready(
    connection: &mut PgConnection,
    change: Change<'_>,
    occurrence: &str,
    tester: &str,
) -> Result<(), sqlx::Error> {
    let occurrence = format!("retest:{occurrence}");
    let kind = NotificationEventKind::RetestReady;
    tell_one(connection, change, kind, &occurrence, tester).await
}

/// Report `revision` of the finding was recorded and came to `outcome`. Told: `members`, who assigned the
/// finding or answer for its fix, or everyone who manages the program when there are none.
pub async fn finding_reported(
    connection: &mut PgConnection,
    change: Change<'_>,
    revision: i32,
    outcome: &str,
    mut members: Vec<String>,
) -> Result<(), sqlx::Error> {
    members.retain(|member| change.actor != Some(member.as_str()));
    members.sort_unstable();
    members.dedup();
    if change.workspace == DEMO_WORKSPACE {
        return Ok(());
    }
    let scope = if members.is_empty() {
        RecipientScope::capability(Capability::ProgramManagement)
    } else {
        RecipientScope::members(members)
    };
    let mut payload = Map::new();
    payload.insert(REPORT_OUTCOME.to_owned(), Value::from(outcome));
    let kind = NotificationEventKind::FindingReported;
    let mut event = change
        .event(kind, &format!("report:{revision}"), Vec::new())
        .with_payload(payload);
    event.recipient_scope = scope;
    emit_in_connection(connection, event).await?;
    Ok(())
}

/// Tells one member, unless the change is their own.
async fn tell_one(
    connection: &mut PgConnection,
    change: Change<'_>,
    kind: NotificationEventKind,
    occurrence: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    if change.workspace == DEMO_WORKSPACE || change.actor == Some(member) {
        return Ok(());
    }
    let event = change.event(kind, occurrence, vec![member.to_owned()]);
    emit_in_connection(connection, event).await?;
    Ok(())
}
