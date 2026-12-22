use super::super::{Source, WorkAction, WorkKind};
use crate::{
    access::Role,
    audit_engagement::team_open,
    route_guard::{Admits, MANAGE_PROGRAM},
};

/// Audit requests that wait for the organization's answer (never answered, or the audit team
/// returned the last answer), asked of the owner who prepares it. They are due on the earlier of
/// the auditor's date and the organization's own; a request with neither waits from the day it was
/// made. An engagement that ended has no work left.
pub(super) const ANSWERS: Source = Source {
    kind: WorkKind::AuditRequest,
    action: WorkAction::AnswerAuditRequest,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: own_answers,
    everyone_items: Some(everyone_answers),
    no_owner_items: None,
};

/// Requests nobody answers yet: one row for each engagement, asked of every member who manages
/// the program, because an auditor's list arrives as a whole and is shared out there.
pub(super) const UNASSIGNED: Source = Source {
    kind: WorkKind::AuditRequest,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: unassigned,
    everyone_items: Some(unassigned),
    no_owner_items: Some(unassigned),
};

/// Prepared answers that wait to be sent to the audit team, asked of everyone who may send them:
/// program management without the preparer, who may send their own only when nobody else can.
pub(super) const SENDS: Source = Source {
    kind: WorkKind::AuditRequest,
    action: WorkAction::SendAuditAnswer,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: own_sends,
    everyone_items: Some(everyone_sends),
    no_owner_items: None,
};

/// Sent answers that wait for the audit team's decision, asked of each reviewer who may work in
/// the engagement now. They wait from the day the answer was sent.
pub(super) const DECISIONS: Source = Source {
    kind: WorkKind::AuditRequest,
    action: WorkAction::DecideAuditAnswer,
    asks: Admits::external(&[Role::Reviewer]),
    grouped: false,
    items: decisions,
    everyone_items: None,
    no_owner_items: None,
};

/// SQL: whether `member` may answer audit requests now.
fn may_answer(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE member.workspace_id=$1 AND member.member_id={member} AND {})",
        MANAGE_PROGRAM.member_sql("member")
    )
}

/// The requests the organization still has to act on, in engagements that did not end.
const OPEN: &str = "FROM audit_engagement_requests request
     JOIN audit_engagements engagement
       ON (engagement.workspace_id,engagement.id)=(request.workspace_id,request.engagement_id)
     WHERE request.workspace_id=$1
       AND engagement.revoked_at IS NULL AND engagement.completed_at IS NULL";

const DUE_ON: &str = "LEAST(request.auditor_due_on,request.internal_due_on)";
const ASKED_ON: &str = "(request.requested_at AT TIME ZONE 'UTC')::date";

/// `detail` is an SQL expression for the row's second line.
fn request_rows(detail: &str, owner: &str, active: &str, filter: &str) -> String {
    format!(
        "SELECT request.id::text AS id,request.engagement_id AS parent_id,NULL::integer AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                request.title AS title,{detail} AS detail,
                {DUE_ON} AS due_on,
                CASE WHEN {DUE_ON} IS NULL THEN {ASKED_ON} END AS waiting_since,
                {owner} AS owner_member_id,{active} AS owner_active,
                FALSE AS can_move_due_date
         {OPEN} AND {filter}"
    )
}

fn answers(filter: &str) -> String {
    request_rows(
        "CASE request.state WHEN 'returned' THEN 'Returned · ' ELSE '' END || engagement.title",
        "request.owner_member_id",
        "TRUE",
        &format!(
            "request.state IN ('open','returned') AND {} AND {filter}",
            may_answer("request.owner_member_id")
        ),
    )
}

fn own_answers() -> String {
    answers("request.owner_member_id=$2")
}

fn everyone_answers() -> String {
    answers("TRUE")
}

fn unassigned() -> String {
    format!(
        "SELECT 'engagement:' || engagement.id AS id,engagement.id AS parent_id,NULL::integer AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                engagement.title AS title,
                count(*)::text || CASE count(*) WHEN 1 THEN ' request' ELSE ' requests' END AS detail,
                min({DUE_ON}) AS due_on,
                CASE WHEN min({DUE_ON}) IS NULL THEN min({ASKED_ON}) END AS waiting_since,
                NULL::text AS owner_member_id,FALSE AS owner_active,FALSE AS can_move_due_date
         {OPEN} AND request.state IN ('open','returned')
           AND (request.owner_member_id IS NULL OR NOT {})
         GROUP BY engagement.id,engagement.title",
        may_answer("request.owner_member_id")
    )
}

fn sends(filter: &str) -> String {
    request_rows(
        "'Ready to send · ' || engagement.title",
        "NULL::text",
        "NULL::boolean",
        &format!("request.state='in_review' AND {filter}"),
    )
}

fn own_sends() -> String {
    sends(&format!(
        "EXISTS (
             SELECT 1 FROM audit_engagement_request_answers answer
             WHERE (answer.workspace_id,answer.request_id)=(request.workspace_id,request.id)
               AND answer.sent_at IS NULL AND answer.discarded_at IS NULL
               AND (answer.prepared_by_member_id<>$2 OR NOT EXISTS (
                   SELECT 1 FROM workspace_members other
                   LEFT JOIN workspace_member_profiles profile
                     ON (profile.workspace_id,profile.member_id)=(other.workspace_id,other.member_id)
                   WHERE other.workspace_id=$1 AND other.member_id<>$2
                     AND profile.deactivated_at IS NULL AND {}
               ))
         )",
        MANAGE_PROGRAM.member_sql("other")
    ))
}

fn everyone_sends() -> String {
    sends("TRUE")
}

fn decisions() -> String {
    concat!(
        "SELECT request.id::text AS id,request.engagement_id AS parent_id,NULL::integer AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                request.title AS title,'Answer to review · ' || engagement.title AS detail,NULL::date AS due_on,
                (request.state_changed_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM audit_engagement_requests request
         JOIN audit_engagements engagement
           ON (engagement.workspace_id,engagement.id)=(request.workspace_id,request.engagement_id)
         JOIN audit_engagement_reviewers reviewer
           ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
         WHERE request.workspace_id=$1 AND request.state='submitted'
           AND reviewer.member_id=$2 AND reviewer.removed_at IS NULL AND ",
        team_open!(engagement)
    )
    .to_owned()
}
