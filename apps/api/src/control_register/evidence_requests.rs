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
        EVIDENCE_FIELDS, ManualEvidence, NewManualEvidence, insert_metadata, validate_metadata,
    },
    not_found, operator, positive_id, record_activity,
    revisions::{current_revision, require_control},
    text,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error, valid_id,
};

pub(crate) mod readiness;
pub(crate) mod review;

pub(crate) const PINNED_REQUEST_FIELDS: &str = "request.id::text AS id,request.control_id::text AS control_id,
    request.control_revision,request.prompt,request.assignee_member_id,request.due_on,
    request.requested_at,request.requested_by_member_id,
    CASE WHEN request.control_revision=1 THEN control.title ELSE revision.definition->>'title' END AS control_title,
    EXISTS (SELECT 1 FROM workspace_members member WHERE member.workspace_id=request.workspace_id
            AND member.member_id=request.assignee_member_id AND member.role='operator') AS assignee_active";
/// SQL predicate on a `request` row: no evidence has been submitted for it yet.
pub(crate) const REQUEST_UNSUBMITTED: &str = "NOT EXISTS (SELECT 1 FROM control_evidence_request_submissions submission
    WHERE (submission.workspace_id,submission.control_id,submission.evidence_request_id)=(request.workspace_id,request.control_id,request.id))";
pub(crate) const PINNED_REQUEST_JOINS: &str = "JOIN program_controls control ON (control.workspace_id,control.id)=(request.workspace_id,request.control_id)
    LEFT JOIN program_control_revisions revision
      ON (revision.workspace_id,revision.control_id,revision.revision)=(request.workspace_id,request.control_id,request.later_control_revision)";

fn request_select() -> String {
    format!("SELECT {PINNED_REQUEST_FIELDS},
    CASE WHEN submission.evidence_request_id IS NULL THEN 'open' ELSE 'submitted' END::control_evidence_request_status AS status,
    submission.evidence_request_id IS NULL AND {overdue} AS overdue,
    {assignee} AS assignee,
    {requested_by} AS requested_by,
    CASE WHEN submission.evidence_request_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'submittedAt',submission.submitted_at,'submittedByMemberId',submission.submitted_by_member_id,
        'submittedBy',{submitted_by},
        'evidence',jsonb_build_object('id',evidence.id::text,'controlRevision',evidence.control_revision,
          'title',evidence.title,'documentReference',evidence.document_reference,'documentDigest',evidence.document_digest,
          'evidenceOn',evidence.evidence_on,'recordedAt',evidence.recorded_at,'submittedByMemberId',evidence.submitted_by_member_id,
          'coversFrom',evidence.covers_from,'coversTo',evidence.covers_to,'validUntil',evidence.valid_until)
    ) END AS submission,
    CASE WHEN review.evidence_request_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'decision',review.decision,'reason',review.reason,'manualEvidenceId',review.manual_evidence_id::text,
        'reviewedAt',review.reviewed_at,'reviewedByMemberId',review.reviewed_by_member_id,
        'reviewedBy',{reviewed_by},'followUpRequestId',review.follow_up_request_id::text
    ) END AS review,
    CASE WHEN parent.evidence_request_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'requestId',parent.evidence_request_id::text,'manualEvidenceId',parent.manual_evidence_id::text
    ) END AS follows_up_on,
    COALESCE((SELECT jsonb_build_object('start',period.period_start,'end',period.period_end,
                               'reassignedFromMemberId',period.reassigned_from_member_id)
     FROM control_evidence_request_periods period
     WHERE (period.workspace_id,period.control_id,period.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
    ),'null'::jsonb) AS period
    FROM control_evidence_requests request
    {PINNED_REQUEST_JOINS}
    LEFT JOIN control_evidence_request_submissions submission
      ON (submission.workspace_id,submission.control_id,submission.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
    LEFT JOIN control_manual_evidence evidence
      ON (evidence.workspace_id,evidence.control_id,evidence.id)=(submission.workspace_id,submission.control_id,submission.manual_evidence_id)
    LEFT JOIN control_evidence_request_reviews review
      ON (review.workspace_id,review.control_id,review.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
    LEFT JOIN control_evidence_request_reviews parent
      ON (parent.workspace_id,parent.control_id,parent.follow_up_request_id)=(request.workspace_id,request.control_id,request.id)
    WHERE request.workspace_id=$1 AND request.control_id=$2",
        overdue = date_overdue("request.due_on"),
        assignee = person("request.assignee_member_id"),
        requested_by = person("request.requested_by_member_id"),
        submitted_by = person("submission.submitted_by_member_id"),
        reviewed_by = person("review.reviewed_by_member_id"),
    )
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateEvidenceRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    assignee_member_id: String,
    prompt: String,
    due_on: NaiveDate,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum SubmissionInput {
    Existing {
        #[serde(rename = "manualEvidenceId")]
        manual_evidence_id: String,
    },
    Record {
        title: String,
        #[serde(rename = "documentReference")]
        document_reference: String,
        #[serde(rename = "documentDigest")]
        document_digest: String,
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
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
            } => validate_metadata(title, document_reference, document_digest, *evidence_on),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SubmitEvidenceRequest {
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
    Open,
    Submitted,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequestSubmission {
    submitted_at: DateTime<Utc>,
    submitted_by_member_id: String,
    /// The submitter by display name.
    submitted_by: PersonRef,
    evidence: ManualEvidence,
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
    #[sqlx(json)]
    #[schema(required = true)]
    submission: Option<EvidenceRequestSubmission>,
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
}

#[derive(Serialize, ToSchema)]
pub(crate) struct EvidenceRequestResponse {
    access: Member,
    request: EvidenceRequest,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceRequestPage {
    access: Member,
    requests: Vec<EvidenceRequest>,
    #[schema(required = true)]
    next_before: Option<String>,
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
pub(crate) async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<EvidenceRequestPage>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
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
        (status=200, description="Saved request, pinned scope and any retained submission and review", body=EvidenceRequestResponse),
        (status=400, description="Invalid control or evidence request ID", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=404, description="Evidence request unavailable in this scope", body=ApiError),
        (status=500, description="Evidence request could not be read", body=ApiError)
    )
)]
pub(crate) async fn detail(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRequestResponse>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let request = by_id(
        &mut tx,
        &member,
        positive_id(&id)?,
        positive_id(&request_id)?,
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(EvidenceRequestResponse {
        access: member,
        request,
    }))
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
        (status=404, description="Control or operator assignee unavailable in this scope", body=ApiError),
        (status=409, description="Revision changed or request ID already used", body=ApiError),
        (status=500, description="Evidence request could not be recorded", body=ApiError)
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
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
            let eligible = match access::require_workspace_role(
                &mut tx,
                &member.workspace_id,
                &input.assignee_member_id,
                Role::Operator,
            )
            .await
            {
                Err(error) if error.0 != StatusCode::NOT_FOUND => return Err(error),
                other => other,
            };
            require_control(&mut tx, &member, id, true).await?;
            (
                issued_request(&mut tx, &member, id, &input.request_id).await?,
                eligible,
            )
        }
    };
    let (status, request) = if let Some(saved) = existing {
        if saved.control_revision != input.expected_revision
            || saved.assignee_member_id != input.assignee_member_id
            || saved.prompt != input.prompt
            || saved.due_on != input.due_on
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
        Json(EvidenceRequestResponse {
            access: member,
            request,
        }),
    ))
}

#[utoipa::path(
    post, path="/api/controls/{id}/evidence-requests/{evidence_request_id}/submit", operation_id="submitControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID"),("evidence_request_id"=String,Path,description="Evidence request ID")),
    request_body=SubmitEvidenceRequest,
    responses(
        (status=200, description="Original saved submission for an exact retry", body=EvidenceRequestResponse),
        (status=201, description="Immutable custody record submitted for the pinned request revision", body=EvidenceRequestResponse),
        (status=400, description="Invalid request or custody metadata, or an evidence date outside the period the request asks for (evidence_date_outside_period)", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin, session or assignee refused", body=ApiError),
        (status=404, description="Control, request or selected custody record unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused or request already submitted", body=ApiError),
        (status=500, description="Evidence submission could not be recorded", body=ApiError)
    )
)]
pub(crate) async fn submit(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SubmitEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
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
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    if request.assignee_member_id != member.member_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "evidence_request_assignee_required",
        ));
    }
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
            Json(EvidenceRequestResponse {
                access: member,
                request,
            }),
        ));
    }
    if request.submission.is_some() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "evidence_request_already_submitted",
        ));
    }
    let revision = request.control_revision;
    // Evidence answers a period request only when the activity happened within the period.
    let dates = super::evidence_schedule::periods::requested_period_dates(
        &mut tx, &member, control_id, request_id,
    )
    .await?;
    let evidence = match input.submission {
        SubmissionInput::Existing { manual_evidence_id } => {
            let evidence = sqlx::query_as::<_, ManualEvidence>(&format!(
                "SELECT {EVIDENCE_FIELDS} FROM control_manual_evidence
             WHERE workspace_id=$1 AND control_id=$2 AND id=$3 AND control_revision=$4",
            ))
            .bind(&member.workspace_id)
            .bind(control_id)
            .bind(positive_id(&manual_evidence_id)?)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(not_found)?;
            dates.validate(evidence.evidence_on)?;
            evidence
        }
        SubmissionInput::Record {
            title,
            document_reference,
            document_digest,
            evidence_on,
        } => {
            let evidence_nonce = access::random_token()
                .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable"))?;
            dates.validate(evidence_on)?;
            insert_metadata(
                &mut tx,
                &member,
                control_id,
                NewManualEvidence {
                    control_revision: revision,
                    title: &title,
                    document_reference: &document_reference,
                    document_digest: &document_digest,
                    evidence_on,
                    dates,
                    request_id: &evidence_nonce,
                },
            )
            .await?
        }
    };
    sqlx::query(
        "INSERT INTO control_evidence_request_submissions (workspace_id,control_id,evidence_request_id,
              control_revision,manual_evidence_id,submitted_by_member_id,request_id,request_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    ).bind(&member.workspace_id).bind(control_id).bind(request_id).bind(revision).bind(positive_id(&evidence.id)?)
      .bind(&member.member_id).bind(input.request_id).bind(digest.as_slice())
      .execute(&mut *tx).await.map_err(access::unavailable)?;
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
        Json(EvidenceRequestResponse {
            access: member,
            request,
        }),
    ))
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
