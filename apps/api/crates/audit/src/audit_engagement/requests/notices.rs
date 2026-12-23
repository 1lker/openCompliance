//! Tells the side an audit request now waits on: its owner, or program management while nobody
//! who may answer owns it, or the audit team once it may work in the engagement.

use open_compliance_core::notices::{self, Change};
use sqlx::PgConnection;

use super::super::{AuditEngagement, team::EngagementState};
use crate::{
    AppError,
    access::{self, Member},
    capabilities::Capability,
    errors,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
};

/// The request a notice is about.
pub(super) struct About<'a> {
    pub(super) engagement: &'a AuditEngagement,
    pub(super) request: i64,
    pub(super) title: &'a str,
    /// The owner, while they may answer the request.
    pub(super) owner: Option<&'a str>,
}

impl About<'_> {
    /// The organization's side: the owner who answers, or everyone who may name one.
    fn organization(&self) -> RecipientScope {
        match self.owner {
            Some(owner) => RecipientScope::members([owner]),
            None => RecipientScope::capability(Capability::ProgramManagement),
        }
    }

    /// The audit team, once it may read the engagement.
    fn audit_team(&self) -> Option<RecipientScope> {
        matches!(
            self.engagement.state,
            EngagementState::Released | EngagementState::InReview
        )
        .then(|| RecipientScope::engagement_reviewers(&self.engagement.id))
    }

    fn event(
        &self,
        actor: &Member,
        kind: NotificationEventKind,
        occurrence: &str,
        recipients: RecipientScope,
    ) -> NewNotificationEvent {
        let request = self.request.to_string();
        NewNotificationEvent::new(
            &actor.workspace_id,
            kind,
            format!("audit_request:{request}:{occurrence}"),
            NotificationTarget::new(
                "audit_request",
                &request,
                self.title,
                link(&self.engagement.id, Some(&request)),
            ),
            recipients,
        )
        .with_actor(&actor.member_id)
    }
}

fn link(engagement: &str, request: Option<&str>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("engagement", engagement)
        .append_pair("section", "requests");
    if let Some(request) = request {
        query.append_pair("request", request);
    }
    format!("/audits/engagements?{}", query.finish())
}

async fn emit(
    connection: &mut PgConnection,
    actor: &Member,
    event: NewNotificationEvent,
) -> Result<(), AppError> {
    if actor.workspace_id != access::DEMO_WORKSPACE {
        notification_events::emit_in_connection(connection, event)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

/// The audit team asked for something. A request the organization records itself tells nobody.
pub(super) async fn asked(
    connection: &mut PgConnection,
    actor: &Member,
    about: &About<'_>,
) -> Result<(), AppError> {
    if actor.is_operator() {
        return Ok(());
    }
    let event = about.event(
        actor,
        NotificationEventKind::AuditRequestAsked,
        "asked",
        about.organization(),
    );
    emit(connection, actor, event).await
}

/// The audit team added several requests at once, with a list or a sample: one notice for all.
/// `first` is the first request added, which names the batch.
pub(super) async fn added(
    connection: &mut PgConnection,
    actor: &Member,
    engagement: &AuditEngagement,
    first: i32,
) -> Result<(), AppError> {
    if actor.is_operator() {
        return Ok(());
    }
    let event = NewNotificationEvent::new(
        &actor.workspace_id,
        NotificationEventKind::AuditRequestsAdded,
        format!("audit_requests:{}:{first}", engagement.id),
        NotificationTarget::new(
            "engagement",
            &engagement.id,
            &engagement.title,
            link(&engagement.id, None),
        ),
        RecipientScope::capability(Capability::ProgramManagement),
    )
    .with_actor(&actor.member_id);
    emit(connection, actor, event).await
}

/// The lead auditor completed the engagement, which ends the audit team's access.
pub(in crate::audit_engagement) async fn completed(
    connection: &mut PgConnection,
    actor: &Member,
    engagement: &AuditEngagement,
) -> Result<(), AppError> {
    if actor.is_operator() {
        return Ok(());
    }
    // An engagement can be reopened and completed again, which is news again.
    let moment: i64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM transaction_timestamp()) * 1000000)::bigint",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let event = NewNotificationEvent::new(
        &actor.workspace_id,
        NotificationEventKind::AuditCompleted,
        format!("audit_completed:{}:{moment}", engagement.id),
        NotificationTarget::new(
            "engagement",
            &engagement.id,
            &engagement.title,
            format!("/audits/engagements?engagement={}", engagement.id),
        ),
        RecipientScope::capability(Capability::ProgramManagement),
    )
    .with_actor(&actor.member_id);
    emit(connection, actor, event).await
}

/// The request got a new owner, who is told each time it becomes theirs.
pub(super) async fn assigned(
    connection: &mut PgConnection,
    actor: &Member,
    about: &About<'_>,
) -> Result<(), AppError> {
    let Some(owner) = about.owner else {
        return Ok(());
    };
    let request = about.request.to_string();
    notices::assigned(
        connection,
        Change {
            workspace: &actor.workspace_id,
            actor: Some(&actor.member_id),
            kind: "audit_request",
            id: &request,
            title: about.title,
            link: &link(&about.engagement.id, Some(&request)),
        },
        owner,
    )
    .await
    .map_err(errors::database_unavailable)
}

/// An answer was sent to the audit team.
pub(super) async fn answered(
    connection: &mut PgConnection,
    actor: &Member,
    about: &About<'_>,
    answer: i64,
) -> Result<(), AppError> {
    let Some(team) = about.audit_team() else {
        return Ok(());
    };
    let event = about.event(
        actor,
        NotificationEventKind::AuditRequestAnswered,
        &format!("answered:{answer}"),
        team,
    );
    emit(connection, actor, event).await
}

/// The audit team returned an answer.
pub(super) async fn returned(
    connection: &mut PgConnection,
    actor: &Member,
    about: &About<'_>,
    answer: i64,
) -> Result<(), AppError> {
    let event = about.event(
        actor,
        NotificationEventKind::AuditRequestReturned,
        &format!("returned:{answer}"),
        about.organization(),
    );
    emit(connection, actor, event).await
}

/// A message to the other side. A note in the internal thread stays with the organization.
pub(super) async fn message(
    connection: &mut PgConnection,
    actor: &Member,
    about: &About<'_>,
    message: i64,
    is_internal: bool,
) -> Result<(), AppError> {
    let recipients = if actor.is_operator() && !is_internal {
        about.audit_team()
    } else {
        Some(about.organization())
    };
    let Some(recipients) = recipients else {
        return Ok(());
    };
    let event = about.event(
        actor,
        NotificationEventKind::AuditRequestMessage,
        &format!("message:{message}"),
        recipients,
    );
    emit(connection, actor, event).await
}
