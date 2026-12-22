//! Whose turn an open access review is, for My work and for the notices sent about it.
//!
//! A review waits on its reviewer while they can still finish an account, then on program
//! management: for the accounts the reviewer may not decide (their own), for a reviewer who left
//! the workspace, and for the sign-off.

use std::time::Duration;

use open_compliance_controls::offboarding::ANNOUNCE_WITHIN_DAYS;
use sqlx::{PgConnection, PgPool};

use crate::{
    capabilities::Capability,
    limits::TITLE_MAX,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM},
};

/// How often overdue reviews are looked for.
const SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// SQL: an account of `account` that still needs a decision, or the recorded removal or change
/// the decision asked for.
pub const OUTSTANDING: &str = "(account.decision IS NULL
    OR (account.decision='revoke' AND account.removed_on IS NULL)
    OR (account.decision='change' AND account.changed_on IS NULL))";

/// SQL: how many outstanding accounts the review `review` has.
pub fn left() -> String {
    format!(
        "(SELECT count(*) FROM access_review_accounts account
          WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id) AND {OUTSTANDING})"
    )
}

/// SQL: how many outstanding accounts of the review `review` the member may finish. Nobody
/// decides on an account linked to them.
pub fn left_for(member: &str) -> String {
    format!(
        "(SELECT count(*) FROM access_review_accounts account
          WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id) AND {OUTSTANDING}
            AND account.member_id IS DISTINCT FROM {member} AND NOT ({member}=ANY(account.linked_members)))"
    )
}

/// SQL: whether the reviewer of `review` is still an active internal member.
pub fn reviewer_active() -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 LEFT JOIN workspace_member_profiles profile
                   ON (profile.workspace_id,profile.member_id)=(member.workspace_id,member.member_id)
                 WHERE (member.workspace_id,member.member_id)=(review.workspace_id,review.reviewer_member_id)
                   AND profile.deactivated_at IS NULL AND {})",
        ANY_INTERNAL_MEMBER.member_sql("member")
    )
}

/// SQL: whether the review `review` waits on its reviewer.
pub fn waits_on_reviewer() -> String {
    format!(
        "({} AND {}>0)",
        reviewer_active(),
        left_for("review.reviewer_member_id")
    )
}

/// SQL: whether the member manages the program of the workspace of `review`.
pub fn manages_program(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE (member.workspace_id,member.member_id)=(review.workspace_id,{member}) AND {})",
        MANAGE_PROGRAM.member_sql("member")
    )
}

fn notice(
    kind: NotificationEventKind,
    workspace: &str,
    review: i64,
    system_name: &str,
    recipients: RecipientScope,
) -> NewNotificationEvent {
    let title: String = system_name.chars().take(TITLE_MAX).collect();
    NewNotificationEvent::new(
        workspace,
        kind,
        format!("{}:{review}", kind.as_str()),
        NotificationTarget::new(
            "access_review",
            review.to_string(),
            title,
            format!("/access-reviews?review={review}"),
        ),
        recipients,
    )
}

/// Tells the reviewer that a new review is theirs. Whoever started a review for themselves is
/// not told.
pub(super) async fn announce(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
    system_name: &str,
    reviewer: &str,
    started_by: &str,
) -> Result<(), sqlx::Error> {
    let event = notice(
        NotificationEventKind::AccessReviewAssigned,
        workspace,
        review,
        system_name,
        RecipientScope::members([reviewer]),
    )
    .with_actor(started_by);
    notification_events::emit_in_connection(connection, event).await?;
    Ok(())
}

/// Announces every review that passed its due date, every ten minutes.
pub async fn run_overdue_sweep(pool: PgPool) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = sweep_overdue(&pool, None).await {
            tracing::warn!(%error, "Overdue access reviews could not be announced");
        }
    }
}

/// One pass of [`run_overdue_sweep`], in one workspace when it is given. Each review is announced
/// once, to its reviewer while it waits on them and to program management otherwise. A review
/// that was already long overdue when the sweep first saw it stays work but is not announced.
pub async fn sweep_overdue(pool: &PgPool, workspace: Option<&str>) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let overdue: Vec<(String, i64, String, String, bool)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT review.workspace_id,review.id,review.system_name,review.reviewer_member_id,{waits}
             FROM access_reviews review
             CROSS JOIN LATERAL (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS day) today
             WHERE review.signed_off_at IS NULL
               AND ($1::text IS NULL OR review.workspace_id=$1)
               AND review.due_on < today.day AND review.due_on >= today.day - $2::int
               AND NOT EXISTS (
                   SELECT 1 FROM notification_events told
                   WHERE told.workspace_id=review.workspace_id
                     AND told.dedupe_key='{kind}:' || review.id
               )
             ORDER BY review.workspace_id,review.id",
            waits = waits_on_reviewer(),
            kind = NotificationEventKind::AccessReviewOverdue.as_str(),
        )))
        .bind(workspace)
        .bind(ANNOUNCE_WITHIN_DAYS as i32)
        .fetch_all(&mut *tx)
        .await?;
    for (workspace, review, system_name, reviewer, waits_on_reviewer) in overdue {
        let recipients = if waits_on_reviewer {
            RecipientScope::members([reviewer])
        } else {
            RecipientScope::capability(Capability::ProgramManagement)
        };
        let event = notice(
            NotificationEventKind::AccessReviewOverdue,
            &workspace,
            review,
            &system_name,
            recipients,
        );
        notification_events::emit(&mut tx, event).await?;
    }
    tx.commit().await
}
