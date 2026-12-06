use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, PAGE_SIZE, date_overdue,
    evidence_schedule::periods::{PersonRef, person},
    invalid,
    manual_evidence::{
        EvidenceDates, ManualEvidence, StoredEvidenceFile, evidence_fields,
        require_dated_by_upload, stored_file_json, validate_metadata,
    },
    not_found, positive_id, record_activity,
    revisions::{current_revision, require_control},
    text,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error,
    capabilities::Preset,
    people::{self, NamesPeople},
    valid_id,
};

pub mod files;
pub mod readiness;
pub mod reassign;
pub mod register;
pub mod review;
pub mod roles;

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
/// SQL predicate on a `request` row: it waits for the assignee to submit evidence. Nothing was
/// submitted yet, or the reviewer returned the latest submission.
pub const REQUEST_AWAITING_SUBMISSION: &str = "NOT EXISTS (SELECT 1 FROM control_evidence_request_submissions submission
    WHERE (submission.workspace_id,submission.control_id,submission.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
      AND NOT EXISTS (SELECT 1 FROM control_evidence_request_reviews returned
          WHERE (returned.workspace_id,returned.control_id,returned.evidence_request_id,returned.attempt)
              =(submission.workspace_id,submission.control_id,submission.evidence_request_id,submission.attempt)
            AND returned.decision='returned'))";
pub const PINNED_REQUEST_JOINS: &str = "JOIN program_controls control ON (control.workspace_id,control.id)=(request.workspace_id,request.control_id)
    LEFT JOIN program_control_revisions revision
      ON (revision.workspace_id,revision.control_id,revision.revision)=(request.workspace_id,request.control_id,request.later_control_revision)";

/// SQL: one submission (`submission`) with the evidence it proposes as JSON.
fn submission_json(submission: &str) -> String {
    format!(
        "jsonb_build_object('attempt',{submission}.attempt,'submittedAt',{submission}.submitted_at,
            'submittedByMemberId',{submission}.submitted_by_member_id,
            'submittedBy',{submitted_by},
            'manualEvidenceId',{submission}.manual_evidence_id::text,
            'evidence',jsonb_build_object('controlRevision',{submission}.control_revision,
                'title',{submission}.title,'documentReference',{submission}.document_reference,
                'documentDigest',{submission}.document_digest,'evidenceOn',{submission}.evidence_on,
                'coversFrom',{submission}.covers_from,'coversTo',{submission}.covers_to,
                'validUntil',{submission}.valid_until,'recordedAt',COALESCE((
                    SELECT chosen.recorded_at FROM control_manual_evidence chosen
                    WHERE (chosen.workspace_id,chosen.control_id,chosen.id)
                        =({submission}.workspace_id,{submission}.control_id,{submission}.manual_evidence_id)
                 ),{submission}.submitted_at)),
            'document',CASE WHEN {submission}.document_id IS NULL THEN 'null'::jsonb ELSE {stored} END)",
        submitted_by = person(&format!("{submission}.submitted_by_member_id")),
        stored = stored_file_json(submission),
    )
}

/// SQL: the review (`review`) of a submission (`submission`) as JSON.
fn review_json(review: &str, submission: &str) -> String {
    format!(
        "jsonb_build_object('decision',{review}.decision,'reason',{review}.reason,
            'manualEvidenceId',{review}.manual_evidence_id::text,'reviewedAt',{review}.reviewed_at,
            'reviewedByMemberId',{review}.reviewed_by_member_id,'reviewedBy',{reviewed_by},
            'followUpRequestId',{review}.follow_up_request_id::text,
            'independent',{review}.reviewed_by_member_id<>{submission}.submitted_by_member_id)",
        reviewed_by = person(&format!("{review}.reviewed_by_member_id")),
    )
}

fn request_select() -> String {
    format!("SELECT {fields},
    CASE WHEN submission.evidence_request_id IS NULL THEN 'open'
         WHEN review.decision='returned' THEN 'returned'
         ELSE 'submitted' END::control_evidence_request_status AS status,
    (submission.evidence_request_id IS NULL OR review.decision IS NOT DISTINCT FROM 'returned') AND {overdue} AS overdue,
    {assignee} AS assignee,
    {requested_by} AS requested_by,
    CASE WHEN submission.evidence_request_id IS NULL THEN 'null'::jsonb ELSE {submission} END AS submission,
    CASE WHEN review.evidence_request_id IS NULL THEN 'null'::jsonb ELSE {review} END AS review,
    CASE WHEN parent.evidence_request_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'requestId',parent.evidence_request_id::text,'manualEvidenceId',parent.manual_evidence_id::text
    ) END AS follows_up_on,
    COALESCE((SELECT jsonb_build_object('start',period.period_start,'end',period.period_end,
                               'reassignedFromMemberId',period.reassigned_from_member_id)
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
    WHERE request.workspace_id=$1 AND request.control_id=$2",
        fields = pinned_request_fields(),
        overdue = date_overdue("request.due_on"),
        assignee = person("request.assignee_member_id"),
        requested_by = person("request.requested_by_member_id"),
        submission = submission_json("submission"),
        review = review_json("review", "submission"),
        earlier_submission = submission_json("earlier"),
        earlier_review = review_json("earlier_review", "earlier"),
        moved_from = person("moved.from_member_id"),
        moved_to = person("moved.to_member_id"),
        moved_by = person("moved.reassigned_by_member_id"),
        changed_by = person("changed.changed_by_member_id"),
    )
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateEvidenceRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    /// An active operator or participant.
    assignee_member_id: String,
    prompt: String,
    due_on: NaiveDate,
}

/// The day or period the submitted evidence is about. A period is given only when the request
/// does not ask for one; the evidence date then falls within it.
#[derive(Clone, Copy, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DeclaredPeriod {
    covers_from: Option<NaiveDate>,
    covers_to: Option<NaiveDate>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum SubmissionInput {
    /// A custody record already on the control. Operators only.
    Existing {
        #[serde(rename = "manualEvidenceId")]
        manual_evidence_id: String,
    },
    /// A custodian reference to a document kept elsewhere.
    Record {
        title: String,
        #[serde(rename = "documentReference")]
        document_reference: String,
        #[serde(rename = "documentDigest")]
        document_digest: String,
        /// Day the evidence is about; never after the upload.
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(flatten)]
        period: DeclaredPeriod,
    },
    /// A stored document version, uploaded for this request or, by an operator, from the
    /// document library.
    Document {
        title: String,
        #[serde(rename = "documentId")]
        document_id: String,
        version: i32,
        /// Day the evidence is about; never after the upload.
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(flatten)]
        period: DeclaredPeriod,
    },
}

impl SubmissionInput {
    fn normalize(&mut self) -> Result<(), ApiFailure> {
        match self {
            Self::Existing { manual_evidence_id } => positive_id(manual_evidence_id).map(|_| ()),
            Self::Record {
                title,
                document_reference,
                document_digest,
                evidence_on,
                ..
            } => validate_metadata(title, document_reference, document_digest, *evidence_on),
            Self::Document {
                title,
                document_id,
                version,
                evidence_on,
                ..
            } => {
                *title = text(title, super::TITLE_MAX)?;
                positive_id(document_id)?;
                if *version < 1 || !(1..=9999).contains(&evidence_on.year()) {
                    return Err(invalid());
                }
                Ok(())
            }
        }
    }

    fn declared(&self) -> DeclaredPeriod {
        match self {
            Self::Existing { .. } => DeclaredPeriod::default(),
            Self::Record { period, .. } | Self::Document { period, .. } => *period,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitEvidenceRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    submission: SubmissionInput,
}

#[derive(Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(
    type_name = "control_evidence_request_status",
    rename_all = "snake_case"
)]
enum EvidenceRequestStatus {
    /// Nothing submitted yet.
    Open,
    /// The latest submission waits for review or was reviewed.
    Submitted,
    /// The reviewer returned the latest submission; the assignee submits again.
    Returned,
}

/// What a submission proposes as evidence. It becomes control evidence only when a reviewer
/// accepts it.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SubmittedEvidence {
    control_revision: i32,
    title: String,
    document_reference: String,
    document_digest: String,
    /// Day the evidence is about; it governs every period check.
    evidence_on: NaiveDate,
    #[serde(flatten)]
    dates: EvidenceDates,
    /// When the server received the evidence: the submission's upload time, or for an existing
    /// record the time it was recorded.
    recorded_at: DateTime<Utc>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequestSubmission {
    /// 1 for the first submission, one more for each after a return.
    attempt: i32,
    /// When the server received the submission: its upload time.
    submitted_at: DateTime<Utc>,
    submitted_by_member_id: String,
    /// The submitter by display name.
    submitted_by: PersonRef,
    /// The control evidence this submission is: recorded when a reviewer accepted it, or the
    /// existing record an operator chose. Null while it waits for review, and for a returned or
    /// rejected submission.
    #[schema(required = true)]
    manual_evidence_id: Option<String>,
    evidence: SubmittedEvidence,
    #[schema(required = true)]
    document: Option<StoredEvidenceFile>,
}

/// An earlier submission of the request and the review that returned it.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequestAttempt {
    submission: EvidenceRequestSubmission,
    review: review::EvidenceRequestReview,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequestReassignment {
    from: PersonRef,
    to: PersonRef,
    reason: String,
    reassigned_at: DateTime<Utc>,
    reassigned_by: PersonRef,
}

/// A change of a request's due date.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequestDueDateChange {
    from_due_on: NaiveDate,
    to_due_on: NaiveDate,
    reason: String,
    changed_at: DateTime<Utc>,
    changed_by: PersonRef,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequest {
    id: String,
    control_id: String,
    control_revision: i32,
    control_title: String,
    prompt: String,
    assignee_member_id: String,
    /// Whether the assignee is still an active member in a role that may be asked for evidence.
    assignee_active: bool,
    /// The assignee by display name.
    #[sqlx(json)]
    assignee: PersonRef,
    due_on: NaiveDate,
    requested_at: DateTime<Utc>,
    requested_by_member_id: String,
    /// The requester by display name.
    #[sqlx(json)]
    requested_by: PersonRef,
    status: EvidenceRequestStatus,
    overdue: bool,
    /// The latest submission.
    #[sqlx(json)]
    #[schema(required = true)]
    submission: Option<EvidenceRequestSubmission>,
    /// The review of the latest submission.
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    review: Option<review::EvidenceRequestReview>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    follows_up_on: Option<review::EvidenceRequestParent>,
    /// The calendar period this request asks evidence for, when it was made for a schedule period.
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    period: Option<super::evidence_schedule::periods::RequestPeriod>,
    /// Earlier submissions the reviewer returned, oldest first, each with its review.
    #[sqlx(json)]
    history: Vec<EvidenceRequestAttempt>,
    /// Each change of assignee, oldest first.
    #[sqlx(json)]
    reassignments: Vec<EvidenceRequestReassignment>,
    /// Each change of due date, oldest first.
    #[sqlx(json)]
    due_date_changes: Vec<EvidenceRequestDueDateChange>,
}

impl EvidenceRequest {
    /// The member the request was issued to, before any reassignment.
    fn first_assignee(&self) -> &str {
        self.reassignments
            .first()
            .map_or(&self.assignee_member_id, |moved| &moved.from.id)
    }

    /// Whether the assignee may submit now.
    fn awaiting_submission(&self) -> bool {
        matches!(
            self.status,
            EvidenceRequestStatus::Open | EvidenceRequestStatus::Returned
        )
    }
}

impl NamesPeople for EvidenceRequest {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.assignee, &mut self.requested_by];
        if let Some(submission) = &mut self.submission {
            people.push(&mut submission.submitted_by);
        }
        if let Some(review) = &mut self.review {
            people.push(review.reviewer());
        }
        for attempt in &mut self.history {
            people.push(&mut attempt.submission.submitted_by);
            people.push(attempt.review.reviewer());
        }
        for moved in &mut self.reassignments {
            people.extend([&mut moved.from, &mut moved.to, &mut moved.reassigned_by]);
        }
        for changed in &mut self.due_date_changes {
            people.push(&mut changed.changed_by);
        }
        people
    }
}

#[derive(Serialize, ToSchema)]
pub struct EvidenceRequestResponse {
    access: Member,
    request: EvidenceRequest,
}

impl EvidenceRequestResponse {
    fn seen_by(access: Member, mut request: EvidenceRequest) -> Self {
        people::as_seen_by(access.role, [&mut request]);
        Self { access, request }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRequestPage {
    access: Member,
    requests: Vec<EvidenceRequest>,
    #[schema(required = true)]
    next_before: Option<String>,
}

/// The request as the member may open it: an operator opens any request of the workspace; any
/// other member only one assigned to them now, and every other request reads as not found.
async fn visible_request(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
) -> Result<EvidenceRequest, ApiFailure> {
    let request = by_id(connection, member, control_id, request_id).await?;
    if !member.is_operator() && request.assignee_member_id != member.member_id {
        return Err(not_found());
    }
    Ok(request)
}

/// The request the member answers now: assigned to them and waiting for a submission.
async fn answerable_request(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
) -> Result<EvidenceRequest, ApiFailure> {
    let request = visible_request(connection, member, control_id, request_id).await?;
    if request.assignee_member_id != member.member_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "evidence_request_assignee_required",
        ));
    }
    Ok(request)
}

/// Whether `member_id` may be assigned a request: not found when they are not an active member
/// of the workspace, refused by name when their role and presets may not answer one. The outer
/// error is a failure to read; the inner one is the refusal, which an exact retry of an earlier
/// request does not meet.
pub(super) async fn assignee_eligibility(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<Result<(), ApiFailure>, ApiFailure> {
    let held = sqlx::query_as::<_, (Role, Vec<Preset>)>(
        "SELECT role,presets FROM workspace_members WHERE workspace_id=$1 AND member_id=$2 FOR SHARE",
    )
    .bind(workspace)
    .bind(member_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(match held {
        None => Err(not_found()),
        Some((role, presets))
            if roles::assignable(&Member::new(workspace, member_id, role, &presets)) =>
        {
            Ok(())
        }
        Some(_) => Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "evidence_request_assignee_role_not_allowed",
        )),
    })
}

#[utoipa::path(
    get, path="/api/controls/{id}/evidence-requests", operation_id="listControlEvidenceRequests",
    params(("id"=String,Path,description="Control ID"), ("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200, description="Up to 30 evidence requests across control revisions", body=EvidenceRequestPage),
        (status=400, description="Invalid control ID or cursor", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=404, description="Control or requests unavailable in this scope", body=ApiError),
        (status=500, description="Evidence requests could not be read", body=ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<EvidenceRequestPage>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut requests = sqlx::query_as::<_, EvidenceRequest>(&format!(
        "{} AND ($3::bigint IS NULL OR request.id<$3) ORDER BY request.id DESC LIMIT $4",
        request_select(),
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if requests.len() > PAGE_SIZE {
        requests.truncate(PAGE_SIZE);
        requests.last().map(|request| request.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(EvidenceRequestPage {
        access: member,
        requests,
        next_before,
    }))
}

#[utoipa::path(
    get, path="/api/controls/{id}/evidence-requests/{evidence_request_id}", operation_id="getControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID"),("evidence_request_id"=String,Path,description="Evidence request ID")),
    responses(
        (status=200, description="Saved request with its control title, pinned scope, latest submission and review, earlier returned submissions, reassignments and due date changes. An operator opens any request of the workspace; a participant only one assigned to them", body=EvidenceRequestResponse),
        (status=400, description="Invalid control or evidence request ID", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=404, description="Evidence request unavailable in this scope", body=ApiError),
        (status=500, description="Evidence request could not be read", body=ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRequestResponse>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let request = visible_request(
        &mut tx,
        &member,
        positive_id(&id)?,
        positive_id(&request_id)?,
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(EvidenceRequestResponse::seen_by(member, request)))
}

#[utoipa::path(
    post, path="/api/controls/{id}/evidence-requests", operation_id="createControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID")), request_body=CreateEvidenceRequest,
    responses(
        (status=200, description="Original request for identical input", body=EvidenceRequestResponse),
        (status=201, description="Evidence requested for the selected control revision", body=EvidenceRequestResponse),
        (status=400, description="Invalid request, assignee or due date", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin or actor binding refused", body=ApiError),
        (status=404, description="Control or assignee unavailable in this scope", body=ApiError),
        (status=409, description="Revision changed or request ID already used", body=ApiError),
        (status=422, description="The assignee's role may not be asked for evidence (evidence_request_assignee_role_not_allowed)", body=ApiError),
        (status=500, description="Evidence request could not be recorded", body=ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.expected_revision < 1
        || !valid_id(&input.assignee_member_id)
        || !(1..=9999).contains(&input.due_on.year())
    {
        return Err(invalid());
    }
    input.prompt = text(&input.prompt, 2000)?;
    require_control(&mut tx, &member, id, false).await?;
    let (existing, eligible) = match issued_request(&mut tx, &member, id, &input.request_id).await?
    {
        Some(saved) => (Some(saved), Ok(())),
        None => {
            let eligible =
                assignee_eligibility(&mut tx, &member.workspace_id, &input.assignee_member_id)
                    .await?;
            require_control(&mut tx, &member, id, true).await?;
            (
                issued_request(&mut tx, &member, id, &input.request_id).await?,
                eligible,
            )
        }
    };
    let (status, request) = if let Some(saved) = existing {
        if saved.control_revision != input.expected_revision
            || saved.prompt != input.prompt
            || saved.due_on != input.due_on
            || saved.first_assignee() != input.assignee_member_id
        {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        (StatusCode::OK, saved)
    } else {
        eligible?;
        if current_revision(&mut tx, &member, id).await? != input.expected_revision {
            return Err(api_error(StatusCode::CONFLICT, "revision_changed"));
        }
        let request_id = insert_request(
            &mut tx,
            &member,
            id,
            NewEvidenceRequest {
                control_revision: input.expected_revision,
                assignee_member_id: &input.assignee_member_id,
                prompt: &input.prompt,
                due_on: input.due_on,
                request_id: &input.request_id,
            },
        )
        .await?;
        (
            StatusCode::CREATED,
            by_id(&mut tx, &member, id, request_id).await?,
        )
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(EvidenceRequestResponse::seen_by(member, request)),
    ))
}

#[utoipa::path(
    post, path="/api/controls/{id}/evidence-requests/{evidence_request_id}/submit", operation_id="submitControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID"),("evidence_request_id"=String,Path,description="Evidence request ID")),
    request_body=SubmitEvidenceRequest,
    responses(
        (status=200, description="Original saved submission for an exact retry", body=EvidenceRequestResponse),
        (status=201, description="Submission recorded for the pinned request revision; the server records the upload time", body=EvidenceRequestResponse),
        (status=400, description="Invalid request, custody metadata or period, or an evidence date outside the period the request asks for (evidence_date_outside_period)", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin, session or assignee refused", body=ApiError),
        (status=404, description="Control, request, document version or selected custody record unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused, or the request does not wait for a submission", body=ApiError),
        (status=422, description="The evidence date or the declared period ends after the upload (evidence_date_after_upload)", body=ApiError),
        (status=500, description="Evidence submission could not be recorded", body=ApiError)
    )
)]
pub async fn submit(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SubmitEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let control_id = positive_id(&id)?;
    let request_id = positive_id(&request_id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    input.submission.normalize()?;
    let serialized = serde_json::to_vec(&(request_id, &input.submission)).map_err(|_| invalid())?;
    let digest = Sha256::digest(serialized);
    // Standalone manual intake also locks the control before it records custody metadata.
    require_control(&mut tx, &member, control_id, true).await?;
    let request = answerable_request(&mut tx, &member, control_id, request_id).await?;
    let previous: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT evidence_request_id,request_digest FROM control_evidence_request_submissions
         WHERE workspace_id=$1 AND control_id=$2 AND submitted_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    if let Some((saved_id, saved_digest)) = previous {
        if saved_id != request_id || saved_digest.as_slice() != digest.as_slice() {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        tx.commit().await.map_err(access::unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceRequestResponse::seen_by(member, request)),
        ));
    }
    if !request.awaiting_submission() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "evidence_request_already_submitted",
        ));
    }
    let revision = request.control_revision;
    let declared = input.submission.declared();
    // Evidence answers a period request only when the activity happened within the period.
    let requested = super::evidence_schedule::periods::requested_period_dates(
        &mut tx, &member, control_id, request_id,
    )
    .await?;
    let dates = match (declared.covers_from, declared.covers_to) {
        (None, None) => requested,
        (Some(from), Some(to)) if requested == EvidenceDates::default() => EvidenceDates {
            covers_from: Some(from),
            covers_to: Some(to),
            valid_until: None,
        },
        _ => return Err(invalid()),
    };
    let proposed = match input.submission {
        SubmissionInput::Existing { manual_evidence_id } => {
            if !member.is_operator() {
                return Err(not_found());
            }
            let evidence = sqlx::query_as::<_, ManualEvidence>(&format!(
                "SELECT {} FROM control_manual_evidence
             WHERE workspace_id=$1 AND control_id=$2 AND id=$3 AND control_revision=$4",
                evidence_fields("control_manual_evidence")
            ))
            .bind(&member.workspace_id)
            .bind(control_id)
            .bind(positive_id(&manual_evidence_id)?)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(not_found)?;
            requested.validate(evidence.evidence_on)?;
            let already = |submission: &EvidenceRequestSubmission| {
                submission.manual_evidence_id.as_deref() == Some(evidence.id.as_str())
            };
            if request.submission.as_ref().is_some_and(already)
                || request
                    .history
                    .iter()
                    .any(|earlier| already(&earlier.submission))
            {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "evidence_submission_unchanged",
                ));
            }
            Proposal::existing(evidence)?
        }
        SubmissionInput::Record {
            title,
            document_reference,
            document_digest,
            evidence_on,
            ..
        } => {
            dates.validate(evidence_on)?;
            require_dated_by_upload(&mut tx, evidence_on, declared.covers_to).await?;
            Proposal {
                manual_evidence_id: None,
                title,
                document_reference,
                document_digest,
                evidence_on,
                dates,
                document: None,
            }
        }
        SubmissionInput::Document {
            title,
            document_id,
            version,
            evidence_on,
            ..
        } => {
            dates.validate(evidence_on)?;
            require_dated_by_upload(&mut tx, evidence_on, declared.covers_to).await?;
            let document_id = positive_id(&document_id)?;
            let content_digest = files::submittable_version(
                &mut tx,
                &member,
                (control_id, request_id),
                document_id,
                version,
            )
            .await?;
            Proposal {
                manual_evidence_id: None,
                title,
                document_reference: files::document_reference(document_id, version),
                document_digest: format!("sha256:{content_digest}"),
                evidence_on,
                dates,
                document: Some((document_id, version, content_digest)),
            }
        }
    };
    let attempt = request
        .submission
        .as_ref()
        .map_or(1, |latest| latest.attempt + 1);
    sqlx::query(
        "INSERT INTO control_evidence_request_submissions (workspace_id,control_id,evidence_request_id,
              control_revision,manual_evidence_id,submitted_by_member_id,request_id,request_digest,attempt,
              document_id,document_version,content_digest,title,document_reference,document_digest,
              evidence_on,covers_from,covers_to,valid_until)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(revision)
    .bind(proposed.manual_evidence_id)
    .bind(&member.member_id)
    .bind(input.request_id)
    .bind(digest.as_slice())
    .bind(attempt)
    .bind(proposed.document.as_ref().map(|(id, _, _)| *id))
    .bind(proposed.document.as_ref().map(|(_, version, _)| *version))
    .bind(proposed.document.as_ref().map(|(_, _, digest)| digest.as_str()))
    .bind(&proposed.title)
    .bind(&proposed.document_reference)
    .bind(&proposed.document_digest)
    .bind(proposed.evidence_on)
    .bind(proposed.dates.covers_from)
    .bind(proposed.dates.covers_to)
    .bind(proposed.dates.valid_until)
    .execute(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    record_activity(
        &mut tx,
        &member,
        control_id,
        revision,
        ControlActivity::EvidenceSubmitted,
    )
    .await?;
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(EvidenceRequestResponse::seen_by(member, request)),
    ))
}

/// A file an API token uploaded for the evidence request it names, proposed as that request's
/// evidence.
pub(crate) struct TokenSubmission<'a> {
    pub(crate) title: &'a str,
    pub(crate) evidence_on: NaiveDate,
    /// The stored version: document, version and content digest.
    pub(crate) document: (i64, i32, &'a str),
    /// The upload's idempotency key, within the token.
    pub(crate) request_key: &'a str,
    /// SHA-256 of what the upload asked for, so the key sent again with another request is
    /// refused.
    pub(crate) request_digest: &'a [u8],
}

/// What the request with this key holds from an earlier upload through `api_token_id`: the
/// request it answered and the digest of what that upload asked for.
pub(crate) async fn token_submission_by_key(
    connection: &mut PgConnection,
    actor: &Member,
    control_id: i64,
    request_key: &str,
    api_token_id: i64,
) -> Result<Option<(i64, Vec<u8>)>, ApiFailure> {
    sqlx::query_as(
        "SELECT s.evidence_request_id, s.request_digest
         FROM control_evidence_request_submissions s
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (s.workspace_id, s.document_id, s.document_version)
         WHERE s.workspace_id=$1 AND s.control_id=$2 AND s.submitted_by_member_id=$3
           AND s.request_id=$4 AND v.api_token_id=$5",
    )
    .bind(&actor.workspace_id)
    .bind(control_id)
    .bind(&actor.member_id)
    .bind(request_key)
    .bind(api_token_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

/// Validated submission eligibility and dates for a token upload, checked before writing bytes
/// to private storage or staging document rows.
pub(crate) struct PreparedTokenSubmission {
    control_revision: i32,
    attempt: i32,
    dates: EvidenceDates,
}

/// Validates that the evidence request (`control_id`, `request_id`) waits for a submission and
/// that the upload's evidence date and declared period meet the request's period and upload-time
/// rules. Call after checking for an idempotent replay and before writing bytes to private
/// storage. The caller holds the control's row lock.
pub(crate) async fn prepare_token_upload(
    connection: &mut PgConnection,
    actor: &Member,
    (control_id, request_id): (i64, i64),
    evidence_on: NaiveDate,
    covers: Option<(NaiveDate, NaiveDate)>,
) -> Result<PreparedTokenSubmission, ApiFailure> {
    let request = by_id(connection, actor, control_id, request_id).await?;
    if !request.awaiting_submission() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "evidence_request_already_submitted",
        ));
    }
    let requested = super::evidence_schedule::periods::requested_period_dates(
        connection, actor, control_id, request_id,
    )
    .await?;
    let dates = match covers {
        None => requested,
        Some((from, to)) if requested == EvidenceDates::default() => EvidenceDates {
            covers_from: Some(from),
            covers_to: Some(to),
            valid_until: None,
        },
        Some(_) => return Err(invalid()),
    };
    dates.validate(evidence_on)?;
    require_dated_by_upload(connection, evidence_on, covers.map(|(_, to)| to)).await?;
    let attempt = request
        .submission
        .as_ref()
        .map_or(1, |latest| latest.attempt + 1);
    Ok(PreparedTokenSubmission {
        control_revision: request.control_revision,
        attempt,
        dates,
    })
}

/// Records the validated submission of a file an API token uploaded for the evidence request
/// (`control_id`, `request_id`) its scope names, under the token's creator (`actor`), for a
/// reviewer to accept or return like any submission. The caller holds the control's row lock.
pub(crate) async fn record_token_upload(
    connection: &mut PgConnection,
    actor: &Member,
    (control_id, request_id): (i64, i64),
    prepared: &PreparedTokenSubmission,
    upload: TokenSubmission<'_>,
    api_token_id: i64,
) -> Result<(), ApiFailure> {
    let (document_id, version, content_digest) = upload.document;
    sqlx::query(
        "INSERT INTO control_evidence_request_submissions (workspace_id,control_id,evidence_request_id,
              control_revision,submitted_by_member_id,request_id,request_digest,attempt,
              document_id,document_version,content_digest,title,document_reference,document_digest,
              evidence_on,covers_from,covers_to,valid_until)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)",
    )
    .bind(&actor.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(prepared.control_revision)
    .bind(&actor.member_id)
    .bind(upload.request_key)
    .bind(upload.request_digest)
    .bind(prepared.attempt)
    .bind(document_id)
    .bind(version)
    .bind(content_digest)
    .bind(upload.title)
    .bind(files::document_reference(document_id, version))
    .bind(format!("sha256:{content_digest}"))
    .bind(upload.evidence_on)
    .bind(prepared.dates.covers_from)
    .bind(prepared.dates.covers_to)
    .bind(prepared.dates.valid_until)
    .execute(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    super::record_activity_through(
        connection,
        actor,
        (control_id, prepared.control_revision),
        ControlActivity::EvidenceSubmitted,
        Some(api_token_id),
    )
    .await
}

/// What a submission proposes as evidence, kept on the request until a reviewer accepts it.
struct Proposal {
    /// The existing control evidence an operator chose; none for new evidence.
    manual_evidence_id: Option<i64>,
    title: String,
    document_reference: String,
    document_digest: String,
    evidence_on: NaiveDate,
    dates: EvidenceDates,
    document: Option<(i64, i32, String)>,
}

impl Proposal {
    fn existing(evidence: ManualEvidence) -> Result<Self, ApiFailure> {
        Ok(Self {
            manual_evidence_id: Some(positive_id(&evidence.id)?),
            title: evidence.title,
            document_reference: evidence.document_reference,
            document_digest: evidence.document_digest,
            evidence_on: evidence.evidence_on,
            dates: evidence.dates,
            document: None,
        })
    }
}

fn bind_actor(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), ApiFailure> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

struct NewEvidenceRequest<'a> {
    control_revision: i32,
    assignee_member_id: &'a str,
    prompt: &'a str,
    due_on: NaiveDate,
    request_id: &'a str,
}

async fn insert_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    input: NewEvidenceRequest<'_>,
) -> Result<i64, ApiFailure> {
    let id_created=sqlx::query_scalar::<_,i64>(
        "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,
              prompt,due_on,requested_by_member_id,request_id)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE $6::date >= (statement_timestamp() AT TIME ZONE 'UTC')::date RETURNING id",
    ).bind(&member.workspace_id).bind(id).bind(input.control_revision).bind(input.assignee_member_id)
      .bind(input.prompt).bind(input.due_on).bind(&member.member_id).bind(input.request_id)
      .fetch_optional(&mut *connection).await.map_err(access::unavailable)?
      .ok_or_else(||api_error(StatusCode::BAD_REQUEST,"invalid_due_date"))?;
    record_activity(
        connection,
        member,
        id,
        input.control_revision,
        ControlActivity::EvidenceRequested,
    )
    .await?;
    Ok(id_created)
}

async fn issued_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<Option<EvidenceRequest>, ApiFailure> {
    sqlx::query_as(&format!(
        "{} AND request.requested_by_member_id=$3 AND request.request_id=$4",
        request_select()
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

async fn by_id(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: i64,
) -> Result<EvidenceRequest, ApiFailure> {
    sqlx::query_as(&format!("{} AND request.id=$3", request_select()))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(request_id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)
}
