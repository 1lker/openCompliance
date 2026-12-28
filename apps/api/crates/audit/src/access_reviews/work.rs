//! Whose turn an open access review is, for My work and for the notices sent about it.
//!
//! An account waits on its reviewer (the reviewer of its system, or of the whole review) while they
//! can still finish it, then on program management: for the accounts the reviewer may not decide
//! (their own) and for a reviewer who left the workspace. A review whose accounts are all finished
//! waits on program management for the sign-off.

use std::time::Duration;

use open_compliance_controls::offboarding::ANNOUNCE_WITHIN_DAYS;
use sqlx::{PgConnection, PgPool, types::Json};

use super::AccessReviewFormerManager;
use crate::{
    capabilities::Capability,
    limits::TITLE_MAX,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    people::{PersonRef, person_sql},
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

/// SQL: the member who reviews `account` of `review`.
pub const REVIEWER: &str = "COALESCE(account.reviewer_member_id,review.reviewer_member_id)";

/// SQL: whether `account` is linked to the member. Nobody decides on an account linked to them.
fn linked(member: &str) -> String {
    format!(
        "(account.member_id IS NOT DISTINCT FROM {member} OR {member}=ANY(account.linked_members))"
    )
}

/// SQL: whether the member is still an active internal member of the workspace of `review`. Ending a
/// membership deletes its row, whatever the member's profile says.
pub fn active(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE (member.workspace_id,member.member_id)=(review.workspace_id,{member}) AND {})",
        ANY_INTERNAL_MEMBER.member_sql("member")
    )
}

/// SQL: whether the outstanding `account` waits on its reviewer.
fn waits_on_reviewer() -> String {
    format!("({} AND NOT {})", active(REVIEWER), linked(REVIEWER))
}

/// SQL: how many outstanding accounts of the review `review` ask the member: those they review,
/// and for program management those that wait on nobody else.
pub fn left_for(member: &str) -> String {
    format!(
        "(SELECT count(*) FROM access_review_accounts account
          WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id) AND {OUTSTANDING}
            AND NOT {linked}
            AND ({REVIEWER}={member} OR (NOT {waits} AND {manages})))",
        linked = linked(member),
        waits = waits_on_reviewer(),
        manages = manages_program(member),
    )
}

/// SQL: whom the open review `review` names as its owner: its reviewer, or once they finished
/// their part, a reviewer who has not.
pub fn owner() -> String {
    format!(
        "COALESCE((SELECT {REVIEWER} FROM access_review_accounts account
                   WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id) AND {OUTSTANDING}
                   ORDER BY account.reviewer_member_id NULLS FIRST LIMIT 1),review.reviewer_member_id)"
    )
}

/// SQL: whether the member manages the program of the workspace of `review`.
fn manages_program(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE (member.workspace_id,member.member_id)=(review.workspace_id,{member}) AND {})",
        MANAGE_PROGRAM.member_sql("member")
    )
}

/// SQL: whether the member may sign the open review `review` off as somebody who took no part in
/// it: active program management, without its reviewers and whoever decided one of its accounts.
fn signs_independently(member: &str) -> String {
    format!(
        "({manages} AND {active} AND NOT {took_part})",
        manages = manages_program(member),
        active = active(member),
        took_part = took_part(member),
    )
}

/// SQL: the IDs of the person who is the member, as an array: their own, and those of members with
/// the same email address, such as the one they had before they left and were added again.
fn ids_of_person(member: &str) -> String {
    format!(
        "ARRAY(SELECT {member} UNION
               SELECT earlier.member_id FROM workspace_member_profiles own
               JOIN workspace_member_profiles earlier ON earlier.workspace_id=own.workspace_id
                 AND lower(btrim(earlier.contact_email))=lower(btrim(own.contact_email))
               WHERE (own.workspace_id,own.member_id)=(review.workspace_id,{member})
                 AND btrim(own.contact_email)<>'')"
    )
}

/// SQL: whether the member reviews `review` or one of its systems, or decided one of its accounts,
/// also under an earlier member ID, or when somebody else decided it again since.
fn took_part(member: &str) -> String {
    format!(
        "(review.reviewer_member_id=ANY({ids}) OR EXISTS (
             SELECT 1 FROM access_review_accounts account
             WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
               AND (account.reviewer_member_id=ANY({ids}) OR account.decided_by_member_id=ANY({ids})
                    OR account.earlier_deciders && {ids})))",
        ids = ids_of_person(member),
    )
}

/// SQL: whether the workspace has somebody who may sign `review` off and took no part in it.
fn has_independent_signer() -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members independent
                 WHERE independent.workspace_id=review.workspace_id AND {})",
        signs_independently("independent.member_id")
    )
}

/// SQL: whether the member manages the program and is not the reviewer of the whole `review`.
fn manages_beside_reviewer(member: &str) -> String {
    format!(
        "({manages} AND {active} AND review.reviewer_member_id<>ALL({ids}))",
        manages = manages_program(member),
        active = active(member),
        ids = ids_of_person(member),
    )
}

/// SQL: whether somebody else than the member decided an account of `review`, or can still decide one.
fn shares_decisions(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM access_review_accounts account
                 WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
                   AND (account.decided_by_member_id<>ALL({ids})
                        OR (account.decision IS NULL AND {others})))",
        ids = ids_of_person(member),
        others = others_can_decide(member),
    )
}

/// SQL: an account of `account` that keeps all or some of its access and matches no member, so it
/// could be the own account of whoever decided it, and nobody else looked at it. Whoever records that
/// the access was changed looked at it too.
fn is_kept_unmatched() -> String {
    format!(
        "(account.decision IN ('keep','change') AND account.member_id IS NULL
          AND account.linked_members='{{}}'
          AND COALESCE(account.change_recorded_by_member_id,account.decided_by_member_id)
              =ANY({ids}))",
        ids = ids_of_person("account.decided_by_member_id"),
    )
}

/// SQL: whether somebody else than `member` can still decide `account` of `review`: its
/// reviewer or a program manager, whose own account it is not, before its change or removal is
/// recorded.
fn others_can_decide(member: &str) -> String {
    format!(
        "(account.removed_on IS NULL AND account.changed_on IS NULL AND EXISTS (
             SELECT 1 FROM workspace_members other
             WHERE other.workspace_id=review.workspace_id
               AND other.member_id<>ALL({ids}) AND NOT {linked}
               AND (({REVIEWER}=other.member_id AND {active}) OR {manages})))",
        ids = ids_of_person(member),
        linked = linked("other.member_id"),
        active = active("other.member_id"),
        manages = manages_program("other.member_id"),
    )
}

/// SQL: whether the member alone looked at an account of `review` that matches no member.
fn kept_unmatched(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM access_review_accounts account
                 WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
                   AND account.decided_by_member_id=ANY({ids}) AND {kept})",
        kept = is_kept_unmatched(),
        ids = ids_of_person(member),
    )
}

/// SQL: whether the member may sign the open review `review` off: somebody who took no part in
/// it, or while the workspace has nobody like that, another program manager than its reviewer, as
/// long as they did not decide every account alone and somebody else decided to keep each account
/// that matches no member. The review keeps that such a signer took part.
pub fn may_sign_off(member: &str) -> String {
    format!(
        "({independent} OR ({manages} AND {shares} AND NOT {kept} AND NOT {anybody}))",
        independent = signs_independently(member),
        manages = manages_beside_reviewer(member),
        shares = shares_decisions(member),
        kept = kept_unmatched(member),
        anybody = has_independent_signer(),
    )
}

/// SQL: the members who may sign the review `review` off, as an array.
fn signers() -> String {
    format!(
        "ARRAY(SELECT signer.member_id FROM workspace_members signer
               WHERE signer.workspace_id=review.workspace_id AND {})",
        may_sign_off("signer.member_id")
    )
}

/// SQL: whether the workspace has nobody who may sign the review `review` off.
pub fn lacks_signer() -> String {
    format!("cardinality({})=0", signers())
}

/// SQL: whether `account` of a `review` without a signer has to be decided again by somebody else
/// than who decided it, and can be: a program manager who could sign kept it and it matches no member,
/// or one decided every account, and this is the first that somebody else can decide too.
fn decide_again() -> String {
    let alone = format!(
        "EXISTS (SELECT 1 FROM workspace_members decider
                 WHERE decider.workspace_id=review.workspace_id
                   AND decider.member_id=ANY({ids}) AND {beside})",
        ids = ids_of_person("account.decided_by_member_id"),
        beside = manages_beside_reviewer("decider.member_id"),
    );
    let in_review = "(account.workspace_id,account.review_id)=(review.workspace_id,review.id)";
    format!(
        "({alone} AND {others} AND ({kept} OR (
             account.id=(SELECT min(account.id) FROM access_review_accounts account
                         WHERE {in_review} AND {others})
             AND NOT EXISTS (SELECT 1 FROM access_review_accounts account
                             WHERE {in_review} AND {kept} AND {alone}))))",
        others = others_can_decide("account.decided_by_member_id"),
        kept = is_kept_unmatched(),
    )
}

/// SQL: whether the review `review` lacks a signer only until somebody else decides an account.
pub fn needs_other_decision() -> String {
    format!(
        "({lacks} AND EXISTS (
             SELECT 1 FROM access_review_accounts account
             WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id) AND {again}))",
        lacks = lacks_signer(),
        again = decide_again(),
    )
}

/// SQL: how many decided accounts of the open review `review` the member is asked to decide again:
/// their reviewer, or another program manager. Those that [`left_for`] counts are not counted twice.
pub fn left_again_for(member: &str) -> String {
    format!(
        "(CASE WHEN {lacks} THEN (
             SELECT count(*) FROM access_review_accounts account
             WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
               AND {again} AND account.decided_by_member_id<>ALL({ids}) AND NOT {linked}
               AND ({REVIEWER}={member} OR {manages})
               AND NOT ({OUTSTANDING} AND ({REVIEWER}={member} OR NOT {waits}))) ELSE 0 END)",
        waits = waits_on_reviewer(),
        lacks = lacks_signer(),
        again = decide_again(),
        ids = ids_of_person(member),
        linked = linked(member),
        manages = manages_program(member),
    )
}

/// The accounts of an open review that somebody else than who decided them has to decide again
/// before anybody may sign.
pub(super) async fn read_decide_again(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT account.id FROM access_reviews review
         JOIN access_review_accounts account
           ON (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
         WHERE review.workspace_id=$1 AND review.id=$2 AND review.signed_off_at IS NULL
           AND (SELECT {lacks}) AND {again}",
        lacks = lacks_signer(),
        again = decide_again(),
    )))
    .bind(workspace)
    .bind(review)
    .fetch_all(connection)
    .await
}

/// Whether two member IDs are the same person, who left and was added again under a new one.
pub(super) async fn is_same_person(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
    member: &str,
    other: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT $4=ANY({}) FROM access_reviews review WHERE review.workspace_id=$1 AND review.id=$2",
        ids_of_person("$3"),
    )))
    .bind(workspace)
    .bind(review)
    .bind(member)
    .bind(other)
    .fetch_one(connection)
    .await
}

/// How the member could sign the open review off.
#[derive(Clone, Copy, Debug, sqlx::FromRow)]
pub(super) struct Signing {
    pub allowed: bool,
    /// Whether they took no part in the review.
    pub independent: bool,
}

pub(super) async fn read_signing(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
    member: &str,
) -> Result<Signing, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} AS allowed,{} AS independent
         FROM access_reviews review WHERE review.workspace_id=$1 AND review.id=$2",
        may_sign_off("$3"),
        signs_independently("$3"),
    )))
    .bind(workspace)
    .bind(review)
    .bind(member)
    .fetch_one(connection)
    .await
}

/// Who is left to sign an open review off.
#[derive(Clone, Copy, Debug, Default, sqlx::FromRow)]
pub(super) struct SignersLeft {
    /// Nobody may, so somebody has to be added or decide an account.
    pub nobody: bool,
    /// Only somebody who took part may.
    pub participants_only: bool,
}

pub(super) async fn read_signers_left(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<SignersLeft, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {lacks} AS nobody, NOT {lacks} AND NOT {independent} AS participants_only
         FROM access_reviews review WHERE review.workspace_id=$1 AND review.id=$2",
        lacks = lacks_signer(),
        independent = has_independent_signer(),
    )))
    .bind(workspace)
    .bind(review)
    .fetch_one(connection)
    .await
}

/// The members who may sign the open review off, by name.
pub(super) async fn read_signers(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<Vec<PersonRef>, sqlx::Error> {
    let signers: Vec<Json<PersonRef>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {person} FROM access_reviews review
         CROSS JOIN LATERAL unnest({signers}) AS signer(member_id)
         WHERE review.workspace_id=$1 AND review.id=$2 AND review.signed_off_at IS NULL
         ORDER BY signer.member_id",
        person = person_sql!("review.workspace_id", "signer.member_id"),
        signers = signers(),
    )))
    .bind(workspace)
    .bind(review)
    .fetch_all(connection)
    .await?;
    Ok(signers.into_iter().map(|Json(signer)| signer).collect())
}

/// The program managers who could have signed the review off without having taken part, but lost
/// that role or left the workspace after it started, each with the last time. For an open review,
/// without those who are back.
pub(super) async fn read_former_managers(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<Vec<AccessReviewFormerManager>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {person} AS person, former.ended_at
         FROM (SELECT DISTINCT ON (former.member_id) review.workspace_id, former.member_id, former.ended_at
               FROM access_reviews review
               JOIN access_review_former_roles former
                 ON (former.workspace_id,former.review_id)=(review.workspace_id,review.id)
               WHERE review.workspace_id=$1 AND review.id=$2 AND {managed}
                 AND former.ended_at<=COALESCE(review.signed_off_at,'infinity')
                 AND former.member_id IS DISTINCT FROM review.signed_off_by_member_id
                 AND NOT {took_part}
                 AND (review.signed_off_at IS NOT NULL OR NOT {back})
               ORDER BY former.member_id, former.ended_at DESC) former
         ORDER BY former.ended_at, former.member_id",
        person = person_sql!("former.workspace_id", "former.member_id"),
        managed = MANAGE_PROGRAM.member_sql_with_grants("former", "former.grants"),
        took_part = took_part("former.member_id"),
        back = signs_independently("former.member_id"),
    )))
    .bind(workspace)
    .bind(review)
    .fetch_all(connection)
    .await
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

/// Who started a review.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Started {
    ByMember,
    /// Its schedule, in the name of the member who set it up.
    BySchedule,
}

/// Tells the reviewers that a new review is theirs. Whoever started a review for themselves is
/// not told; a schedule tells them too.
pub(super) async fn announce(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
    system_name: &str,
    reviewers: Vec<String>,
    started_by: &str,
    started: Started,
) -> Result<(), sqlx::Error> {
    let mut event = notice(
        NotificationEventKind::AccessReviewAssigned,
        workspace,
        review,
        system_name,
        RecipientScope::members(reviewers),
    );
    if started == Started::ByMember {
        event = event.with_actor(started_by);
    }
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
/// once: to the reviewers it waits on, once it is finished to the members who may sign it off, and to
/// program management when there is none of them. A review that was already long overdue when the sweep first saw it stays work but is not announced.
pub async fn sweep_overdue(pool: &PgPool, workspace: Option<&str>) -> Result<(), sqlx::Error> {
    let mut connection = pool.acquire().await?;
    let overdue: Vec<(String, i64, String, Vec<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT review.workspace_id,review.id,review.system_name,
                    CASE WHEN {left}=0 THEN {signers} ELSE
                    ARRAY(SELECT DISTINCT {REVIEWER} FROM access_review_accounts account
                          WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
                            AND {OUTSTANDING} AND {waits}) END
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
            left = left(),
            signers = signers(),
            kind = NotificationEventKind::AccessReviewOverdue.as_str(),
        )))
        .bind(workspace)
        .bind(ANNOUNCE_WITHIN_DAYS as i32)
        .fetch_all(&mut *connection)
        .await?;
    for (workspace, review, system_name, waits_on) in overdue {
        let recipients = if waits_on.is_empty() {
            RecipientScope::capability(Capability::ProgramManagement)
        } else {
            RecipientScope::members(waits_on)
        };
        let event = notice(
            NotificationEventKind::AccessReviewOverdue,
            &workspace,
            review,
            &system_name,
            recipients,
        );
        // One review that cannot be announced must not hold back the others.
        if let Err(error) = notification_events::emit_in_connection(&mut connection, event).await {
            tracing::warn!(%error, workspace, review, "An overdue access review could not be announced");
        }
    }
    Ok(())
}
