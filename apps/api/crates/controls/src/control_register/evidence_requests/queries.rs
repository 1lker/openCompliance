use std::{fmt, sync::LazyLock};

use chrono::NaiveDate;
use sqlx::PgConnection;

use super::{review::ReviewDecision, roles, types::EvidenceRequest};
use crate::{
    AppError, ErrorCode,
    access::Member,
    control_register::{
        ControlActivity, date_overdue,
        evidence_schedule::periods::{period_covered, person},
        manual_evidence::{evidence_file_readable, holder_readable, stored_file_json},
        record_activity,
    },
    errors::{self, forbidden, invalid, invalid_code, not_found, unprocessable},
    notices::{self, Change},
    valid_id,
};

/// SQL select list of a request (`request`) pinned to its control revision, with whether its
/// assignee may still be asked for evidence.
pub fn pinned_request_fields() -> String {
    format!(
        "request.id::text AS id,request.control_id::text AS control_id,
    request.control_revision,request.prompt,request.assignee_member_id,request.due_on,
    request.requested_at,request.requested_by_member_id,
    CASE WHEN request.control_revision=1 THEN control.title ELSE revision.definition->>'title' END AS control_title,
    {} AS assignee_active",
        roles::active_in(
            roles::ASSIGNEES,
            "request.workspace_id",
            "request.assignee_member_id"
        )
    )
}

/// SQL predicate on a `request` row: the assignee has not answered it. Nothing was submitted
/// yet, or the reviewer returned the latest submission.
pub(crate) const REQUEST_UNANSWERED: &str = "NOT EXISTS (SELECT 1 FROM control_evidence_request_submissions submission
    WHERE (submission.workspace_id,submission.control_id,submission.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
      AND NOT EXISTS (SELECT 1 FROM control_evidence_request_reviews returned
          WHERE (returned.workspace_id,returned.control_id,returned.evidence_request_id,returned.attempt)
              =(submission.workspace_id,submission.control_id,submission.evidence_request_id,submission.attempt)
            AND returned.decision='returned'))";

/// SQL predicate on a `request` row: it was made for a schedule period that passing evidence on
/// its control now covers ([`period_covered`]), whoever added that evidence. A failed or
/// insufficient check never closes it.
pub(crate) fn request_period_covered(request: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM control_evidence_request_periods requested
                 WHERE (requested.workspace_id,requested.control_id,requested.evidence_request_id)
                     =({request}.workspace_id,{request}.control_id,{request}.id)
                   AND {})",
        period_covered("requested")
    )
}

/// SQL text built once, used inline in `format!` like a string constant.
pub struct Sql(LazyLock<String>);

impl fmt::Display for Sql {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// SQL predicate on a `request` row: it waits for the assignee to submit evidence. The assignee
/// has not answered it ([`REQUEST_UNANSWERED`]), and passing evidence does not cover the period
/// it asks for ([`request_period_covered`]): passing evidence another member added for that period
/// closes it.
pub static REQUEST_AWAITING_SUBMISSION: Sql = Sql(LazyLock::new(|| {
    format!(
        "({REQUEST_UNANSWERED} AND NOT {})",
        request_period_covered("request")
    )
}));

pub const PINNED_REQUEST_JOINS: &str = "JOIN program_controls control ON (control.workspace_id,control.id)=(request.workspace_id,request.control_id)
    LEFT JOIN program_control_revisions revision
      ON (revision.workspace_id,revision.control_id,revision.revision)=(request.workspace_id,request.control_id,request.later_control_revision)";

/// SQL: one submission (`submission`) with the evidence it proposes as JSON, without the digest
/// and size of a file made from an access review `member` may not read.
fn submission_json(member: &Member, submission: &str) -> String {
    let readable = holder_readable(member, submission);
    let record_readable = evidence_file_readable(
        member,
        &format!("{submission}.workspace_id"),
        &format!("{submission}.control_id"),
        &format!("{submission}.manual_evidence_id"),
    );
    format!(
        "jsonb_build_object('attempt',{submission}.attempt,'submittedAt',{submission}.submitted_at,
            'submittedByMemberId',{submission}.submitted_by_member_id,
            'submittedBy',{submitted_by},
            'manualEvidenceId',{submission}.manual_evidence_id::text,
            'evidence',jsonb_build_object('controlRevision',{submission}.control_revision,
                'title',{submission}.title,'documentReference',{submission}.document_reference,
                'documentDigest',CASE WHEN {readable} AND {record_readable} THEN {submission}.document_digest END,
                'evidenceOn',{submission}.evidence_on,
                'coversFrom',{submission}.covers_from,'coversTo',{submission}.covers_to,
                'validUntil',{submission}.valid_until,'recordedAt',COALESCE((
                    SELECT chosen.recorded_at FROM control_manual_evidence chosen
                    WHERE (chosen.workspace_id,chosen.control_id,chosen.id)
                        =({submission}.workspace_id,{submission}.control_id,{submission}.manual_evidence_id)
                 ),{submission}.submitted_at)),
            'document',CASE WHEN {submission}.document_id IS NULL THEN 'null'::jsonb ELSE {stored} END)",
        submitted_by = person(&format!("{submission}.submitted_by_member_id")),
        stored = stored_file_json(submission, &readable),
    )
}

/// SQL: the review (`review`) of a submission (`submission`) as JSON.
fn review_json(review: &str, submission: &str) -> String {
    let independent = crate::independence::predicate(
        &format!("{submission}.workspace_id"),
        &format!("{submission}.submitted_by_member_id"),
        &format!("{review}.reviewed_by_member_id"),
    );
    format!(
        "jsonb_build_object('decision',{review}.decision,'reason',{review}.reason,
            'manualEvidenceId',{review}.manual_evidence_id::text,'reviewedAt',{review}.reviewed_at,
            'reviewedByMemberId',{review}.reviewed_by_member_id,'reviewedBy',{reviewed_by},
            'followUpRequestId',{review}.follow_up_request_id::text,
            'independent',{independent})",
        reviewed_by = person(&format!("{review}.reviewed_by_member_id")),
    )
}

pub(super) fn request_select_workspace(member: &Member) -> String {
    format!("SELECT {fields},
    CASE WHEN submission.evidence_request_id IS NULL THEN 'open'
         WHEN review.decision='returned' THEN 'returned'
         ELSE 'submitted' END::control_evidence_request_status AS status,
    {REQUEST_AWAITING_SUBMISSION} AND {overdue} AS overdue,
    {assignee} AS assignee,
    {requested_by} AS requested_by,
    CASE WHEN submission.evidence_request_id IS NULL THEN 'null'::jsonb ELSE {submission} END AS submission,
    CASE WHEN review.evidence_request_id IS NULL THEN 'null'::jsonb ELSE {review} END AS review,
    CASE WHEN parent.evidence_request_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'requestId',parent.evidence_request_id::text,'manualEvidenceId',parent.manual_evidence_id::text
    ) END AS follows_up_on,
    COALESCE((SELECT jsonb_build_object('start',period.period_start,'end',period.period_end,
                               'reassignedFromMemberId',period.reassigned_from_member_id,
                               'covered',{covered})
     FROM control_evidence_request_periods period
     WHERE (period.workspace_id,period.control_id,period.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
    ),'null'::jsonb) AS period,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('submission',{earlier_submission},'review',{earlier_review})
                               ORDER BY earlier.attempt)
     FROM control_evidence_request_submissions earlier
     JOIN control_evidence_request_reviews earlier_review
       ON (earlier_review.workspace_id,earlier_review.control_id,earlier_review.evidence_request_id,earlier_review.attempt)
         =(earlier.workspace_id,earlier.control_id,earlier.evidence_request_id,earlier.attempt)
     WHERE (earlier.workspace_id,earlier.control_id,earlier.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
       AND earlier.attempt<submission.attempt
    ),'[]'::jsonb) AS history,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('from',{moved_from},'to',{moved_to},'reason',moved.reason,
                                                  'reassignedAt',moved.reassigned_at,'reassignedBy',{moved_by})
                               ORDER BY moved.id)
     FROM control_evidence_request_reassignments moved
     WHERE (moved.workspace_id,moved.control_id,moved.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
    ),'[]'::jsonb) AS reassignments,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('fromDueOn',changed.from_due_on,'toDueOn',changed.to_due_on,
                                                  'reason',changed.reason,'changedAt',changed.changed_at,
                                                  'changedBy',{changed_by})
                               ORDER BY changed.id)
     FROM control_evidence_request_due_changes changed
     WHERE (changed.workspace_id,changed.control_id,changed.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
    ),'[]'::jsonb) AS due_date_changes
    FROM control_evidence_requests request
    {PINNED_REQUEST_JOINS}
    LEFT JOIN LATERAL (
        SELECT * FROM control_evidence_request_submissions latest
        WHERE (latest.workspace_id,latest.control_id,latest.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
        ORDER BY latest.attempt DESC LIMIT 1
    ) submission ON TRUE
    LEFT JOIN control_evidence_request_reviews review
      ON (review.workspace_id,review.control_id,review.evidence_request_id,review.attempt)
        =(submission.workspace_id,submission.control_id,submission.evidence_request_id,submission.attempt)
    LEFT JOIN control_evidence_request_reviews parent
      ON (parent.workspace_id,parent.control_id,parent.follow_up_request_id)=(request.workspace_id,request.control_id,request.id)
    WHERE request.workspace_id=$1",
        fields = pinned_request_fields(),
        overdue = date_overdue("request.due_on"),
        assignee = person("request.assignee_member_id"),
        requested_by = person("request.requested_by_member_id"),
        submission = submission_json(member, "submission"),
        review = review_json("review", "submission"),
        earlier_submission = submission_json(member, "earlier"),
        earlier_review = review_json("earlier_review", "earlier"),
        moved_from = person("moved.from_member_id"),
        moved_to = person("moved.to_member_id"),
        moved_by = person("moved.reassigned_by_member_id"),
        changed_by = person("changed.changed_by_member_id"),
        covered = period_covered("period"),
    )
}

pub(super) fn request_select(member: &Member) -> String {
    format!(
        "{} AND request.control_id=$2",
        request_select_workspace(member)
    )
}

/// The request as the member may open it: an operator opens any request of the workspace; any
/// other member only one assigned to them now, and every other request reads as not found.
pub(super) async fn visible_request(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
) -> Result<EvidenceRequest, AppError> {
    let request = by_id(connection, member, control_id, request_id).await?;
    if !member.is_operator() && request.assignee_member_id != member.member_id {
        return Err(not_found());
    }
    Ok(request)
}

/// The request the member answers now: assigned to them and waiting for a submission.
pub(super) async fn answerable_request(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
) -> Result<EvidenceRequest, AppError> {
    let request = visible_request(connection, member, control_id, request_id).await?;
    if request.assignee_member_id != member.member_id {
        return Err(forbidden(ErrorCode::EvidenceRequestAssigneeRequired));
    }
    Ok(request)
}

/// Whether `member_id` may be assigned a request: not found when they are not an active member
/// of the workspace, refused by name when their role and presets may not answer one. The outer
/// error is a failure to read; the inner one is the refusal, which an exact retry of an earlier
/// request does not meet.
pub(crate) async fn assignee_eligibility(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<Result<(), AppError>, AppError> {
    let held = sqlx::query_as::<_, Member>(
        "SELECT * FROM effective_workspace_members WHERE workspace_id=$1 AND member_id=$2 FOR SHARE",
    )
    .bind(workspace)
    .bind(member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(match held {
        None => Err(not_found()),
        Some(member) if roles::assignable(&member) => Ok(()),
        Some(_) => Err(unprocessable(
            ErrorCode::EvidenceRequestAssigneeRoleNotAllowed,
        )),
    })
}

pub(super) fn bind_actor(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

pub(super) struct NewEvidenceRequest<'a> {
    pub(super) control_revision: i32,
    pub(super) assignee_member_id: &'a str,
    pub(super) prompt: &'a str,
    pub(super) due_on: NaiveDate,
    pub(super) request_id: &'a str,
}

pub(super) async fn insert_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    input: NewEvidenceRequest<'_>,
) -> Result<i64, AppError> {
    let id_created=sqlx::query_scalar::<_,i64>(
        "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,
              prompt,due_on,requested_by_member_id,request_id)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE $6::date >= (statement_timestamp() AT TIME ZONE 'UTC')::date RETURNING id",
    ).bind(&member.workspace_id).bind(id).bind(input.control_revision).bind(input.assignee_member_id)
      .bind(input.prompt).bind(input.due_on).bind(&member.member_id).bind(input.request_id)
      .fetch_optional(&mut *connection).await.map_err(errors::database_input)?
      .ok_or_else(||invalid_code(ErrorCode::InvalidDueDate))?;
    record_activity(
        &mut *connection,
        member,
        id,
        input.control_revision,
        ControlActivity::EvidenceRequested,
    )
    .await?;
    tell_assignee(
        connection,
        &member.workspace_id,
        Some(&member.member_id),
        id,
        id_created,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(id_created)
}

/// The evidence request `request` of the control `control`, by the control's title as it was asked.
async fn notice_title(
    connection: &mut PgConnection,
    workspace: &str,
    control: i64,
    request: i64,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT pinned.control_title FROM (
             SELECT {} FROM control_evidence_requests request {PINNED_REQUEST_JOINS}
             WHERE (request.workspace_id,request.control_id,request.id)=($1,$2,$3)
         ) pinned",
        pinned_request_fields()
    )))
    .bind(workspace)
    .bind(control)
    .bind(request)
    .fetch_one(connection)
    .await
}

/// My work opens the request for everyone who may be asked for evidence; Controls does not.
fn notice_link(control: i64, request: i64) -> String {
    format!("/my-work?peek=evidence_request%3A{request}%3A{control}")
}

/// Tells the member the request is now assigned to, unless they assigned it themselves. `actor` is
/// nobody when the schedule opened the request.
pub async fn tell_assignee(
    connection: &mut PgConnection,
    workspace: &str,
    actor: Option<&str>,
    control: i64,
    request: i64,
) -> Result<(), sqlx::Error> {
    let title = notice_title(connection, workspace, control, request).await?;
    let assignee: String = sqlx::query_scalar(
        "SELECT assignee_member_id FROM control_evidence_requests
         WHERE (workspace_id,control_id,id)=($1,$2,$3)",
    )
    .bind(workspace)
    .bind(control)
    .bind(request)
    .fetch_one(&mut *connection)
    .await?;
    notices::assigned(
        connection,
        Change {
            workspace,
            actor,
            kind: "evidence_request",
            id: &request.to_string(),
            title: &title,
            link: &notice_link(control, request),
        },
        &assignee,
    )
    .await
}

/// Tells `told` that the evidence of attempt `attempt` was reviewed, or that the request came back to
/// them for another try. A request that came back has nobody to tell when its assignee has left.
pub(super) async fn tell_reviewed(
    connection: &mut PgConnection,
    member: &Member,
    control: i64,
    request: i64,
    attempt: i32,
    decision: ReviewDecision,
    told: Option<&str>,
) -> Result<(), AppError> {
    let title = notice_title(connection, &member.workspace_id, control, request)
        .await
        .map_err(errors::database_unavailable)?;
    let id = request.to_string();
    // Its full record is where the managers give it to somebody else.
    let link = match told {
        Some(_) => notice_link(control, request),
        None => format!("/controls?control={control}&request={request}"),
    };
    let change = Change {
        workspace: &member.workspace_id,
        actor: Some(&member.member_id),
        kind: "evidence_request",
        id: &id,
        title: &title,
        link: &link,
    };
    let occurrence = attempt.to_string();
    match (decision, told) {
        (ReviewDecision::Returned, Some(told)) => {
            notices::returned(connection, change, &occurrence, told).await
        }
        (_, Some(told)) => notices::decided(connection, change, &occurrence, told).await,
        (_, None) => notices::returned_unassigned(connection, change, &occurrence).await,
    }
    .map_err(errors::database_unavailable)
}

pub(super) async fn issued_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<Option<EvidenceRequest>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} AND request.requested_by_member_id=$3 AND request.request_id=$4",
        request_select(member)
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn issued_requests_by_request_id(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Vec<EvidenceRequest>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} AND request.requested_by_member_id=$2 AND request.request_id=$3",
        request_select_workspace(member)
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn by_id(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: i64,
) -> Result<EvidenceRequest, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} AND request.id=$3",
        request_select(member)
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}
