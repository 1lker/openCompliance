use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    EvidenceRequest, EvidenceRequestResponse, NewEvidenceRequest, assignee_eligibility, bind_actor,
    by_id, insert_request, queries::tell_reviewed, roles,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlActivity, current_control_definitions_including_retired,
        evidence_schedule::periods::PersonRef,
        record_activity,
        retirement::require_not_retired,
        revisions::{require_control, require_own_control},
    },
    errors::{self, conflict, forbidden, invalid},
    limits, valid_id,
    validation::{positive_id, text},
};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FollowUpRequest {
    assignee_member_id: String,
    prompt: String,
    due_on: NaiveDate,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ReviewInput {
    /// The submission becomes the control's evidence.
    Accepted { reason: String },
    /// The submission becomes the control's evidence, and a follow-up request asks for more.
    FollowUpRequested {
        reason: String,
        #[serde(rename = "followUp")]
        follow_up: FollowUpRequest,
    },
    /// The request goes back to the assignee with the reason; this submission stays in its history.
    Returned { reason: String },
    /// The submission is refused and the request closes.
    Rejected { reason: String },
}

impl ReviewInput {
    fn normalize(&mut self) -> Result<(), AppError> {
        match self {
            Self::Accepted { reason } | Self::Returned { reason } | Self::Rejected { reason } => {
                *reason = text(reason, limits::TEXT_MAX)?
            }
            Self::FollowUpRequested { reason, follow_up } => {
                *reason = text(reason, limits::TEXT_MAX)?;
                follow_up.prompt = text(&follow_up.prompt, limits::TEXT_MAX)?;
                if !valid_id(&follow_up.assignee_member_id)
                    || !(1..=9999).contains(&follow_up.due_on.year())
                {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewEvidenceRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// The submission reviewed: its attempt number on the request.
    attempt: i32,
    review: ReviewInput,
}

#[derive(Clone, Copy, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(
    type_name = "control_evidence_request_review_kind",
    rename_all = "snake_case"
)]
pub(super) enum ReviewDecision {
    Accepted,
    FollowUpRequested,
    Returned,
    Rejected,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequestReview {
    decision: ReviewDecision,
    reason: String,
    /// The control evidence an acceptance recorded or confirmed; null for a return or rejection.
    #[schema(required = true)]
    manual_evidence_id: Option<String>,
    reviewed_at: DateTime<Utc>,
    reviewed_by_member_id: String,
    /// The reviewer by display name.
    reviewed_by: PersonRef,
    #[schema(required = true)]
    follow_up_request_id: Option<String>,
    /// False when the submitter reviewed their own submission because no other member could:
    /// the review then has no independent reviewer.
    independent: bool,
}

impl EvidenceRequestReview {
    pub(super) fn reviewer(&mut self) -> &mut PersonRef {
        &mut self.reviewed_by
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequestParent {
    request_id: String,
    manual_evidence_id: String,
}

#[utoipa::path(
    post, path="/api/controls/{id}/evidence-requests/{evidence_request_id}/review", operation_id="reviewControlEvidenceRequest",
    params(("id"=String,Path,description="Control ID"),("evidence_request_id"=String,Path,description="Evidence request ID")),
    request_body=ReviewEvidenceRequest,
    responses(
        (status=200, description="Original review for an exact retry", body=EvidenceRequestResponse),
        (status=201, description="Workspace review of the submitted custody record and any linked follow-up", body=EvidenceRequestResponse),
        (status=400, description="Invalid review or follow-up fields", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin, actor binding or role refused, or the submitter reviews their own submission while another member could review it (evidence_review_not_independent)", body=ApiError),
        (status=404, description="Control, request or assignee unavailable in this scope", body=ApiError),
        (status=409, description="Submission or review unavailable for the requested action, or request ID reused", body=ApiError),
        (status=500, description="Review could not be recorded", body=ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReviewEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceRequestResponse>), AppError> {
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
    if input.attempt < 1 {
        return Err(invalid());
    }
    input.review.normalize()?;
    let serialized =
        serde_json::to_vec(&(request_id, input.attempt, &input.review)).map_err(|_| invalid())?;
    let digest = Sha256::digest(serialized);
    require_control(&mut tx, &member, control_id, false).await?;
    require_own_control(&mut tx, &member, control_id).await?;
    let (recorded, eligible) = match replay(
        &mut tx,
        &member,
        control_id,
        request_id,
        &input.request_id,
        &digest,
    )
    .await?
    {
        Some(recorded) => (Some(recorded), Ok(())),
        None => {
            let eligible = if let ReviewInput::FollowUpRequested { follow_up, .. } = &input.review {
                assignee_eligibility(&mut tx, &member.workspace_id, &follow_up.assignee_member_id)
                    .await?
            } else {
                Ok(())
            };
            require_control(&mut tx, &member, control_id, true).await?;
            require_own_control(&mut tx, &member, control_id).await?;
            (
                replay(
                    &mut tx,
                    &member,
                    control_id,
                    request_id,
                    &input.request_id,
                    &digest,
                )
                .await?,
                eligible,
            )
        }
    };
    if let Some(request) = recorded {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceRequestResponse::seen_by(member, request)),
        ));
    }
    require_not_retired(&mut tx, &member, control_id).await?;
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    let submission = request
        .submission
        .ok_or_else(|| conflict(ErrorCode::EvidenceRequestNotSubmitted))?;
    if submission.attempt != input.attempt {
        return Err(conflict(ErrorCode::EvidenceSubmissionChanged));
    }
    if request.review.is_some() {
        return Err(conflict(ErrorCode::EvidenceRequestAlreadyReviewed));
    }
    if !crate::independence::independent(&mut tx, &submission.submitted_by_member_id, &member)
        .await?
        && another_reviewer(&mut tx, &member, control_id).await?
    {
        return Err(forbidden(ErrorCode::EvidenceReviewNotIndependent));
    }
    eligible?;
    let revision = request.control_revision;
    let attempt = submission.attempt;
    let asked_again = matches!(&input.review, ReviewInput::FollowUpRequested { follow_up, .. }
        if follow_up.assignee_member_id == submission.submitted_by_member_id);
    let (decision, reason, follow_up_request_id) = match input.review {
        ReviewInput::Accepted { reason } => (ReviewDecision::Accepted, reason, None),
        ReviewInput::Returned { reason } => (ReviewDecision::Returned, reason, None),
        ReviewInput::Rejected { reason } => (ReviewDecision::Rejected, reason, None),
        ReviewInput::FollowUpRequested { reason, follow_up } => {
            let nonce = access::random_token()
                .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
            let child = insert_request(
                &mut tx,
                &member,
                control_id,
                NewEvidenceRequest {
                    control_revision: revision,
                    assignee_member_id: &follow_up.assignee_member_id,
                    prompt: &follow_up.prompt,
                    due_on: follow_up.due_on,
                    request_id: &nonce,
                },
            )
            .await?;
            (ReviewDecision::FollowUpRequested, reason, Some(child))
        }
    };
    let evidence_id = match decision {
        ReviewDecision::Accepted | ReviewDecision::FollowUpRequested => {
            Some(match &submission.manual_evidence_id {
                Some(existing) => positive_id(existing)?,
                None => accept(&mut tx, &member, control_id, request_id, attempt).await?,
            })
        }
        ReviewDecision::Returned | ReviewDecision::Rejected => None,
    };
    sqlx::query(
        "INSERT INTO control_evidence_request_reviews (workspace_id,control_id,evidence_request_id,control_revision,
             manual_evidence_id,decision,reason,reviewed_by_member_id,follow_up_request_id,request_id,request_digest,attempt)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    ).bind(&member.workspace_id).bind(control_id).bind(request_id).bind(revision).bind(evidence_id)
      .bind(decision).bind(reason).bind(&member.member_id).bind(follow_up_request_id).bind(input.request_id).bind(digest.as_slice())
      .bind(attempt)
      .execute(&mut *tx).await.map_err(errors::database_input)?;
    record_activity(
        &mut tx,
        &member,
        control_id,
        revision,
        ControlActivity::EvidenceSubmissionReviewed,
    )
    .await?;
    // A follow-up to the same person already tells them, about the same control.
    if !asked_again {
        // An API token's upload counts as its creator's, also for a request that is somebody else's by now:
        // what comes back is for the member the request asks.
        let told = match decision {
            ReviewDecision::Returned => request
                .assignee_active
                .then_some(request.assignee_member_id.as_str()),
            ReviewDecision::Accepted
            | ReviewDecision::FollowUpRequested
            | ReviewDecision::Rejected => Some(submission.submitted_by_member_id.as_str()),
        };
        tell_reviewed(
            &mut tx, &member, control_id, request_id, attempt, decision, told,
        )
        .await?;
    }
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(EvidenceRequestResponse::seen_by(member, request)),
    ))
}

/// Records the accepted submission (`request_id`, `attempt`) as control evidence: what it
/// proposed, its upload time and its submitter. Returns the new record.
async fn accept(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
    attempt: i32,
) -> Result<i64, AppError> {
    let nonce =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let (evidence_id, revision) = sqlx::query_as::<_, (i64, i32)>(
        "INSERT INTO control_manual_evidence (workspace_id,control_id,control_revision,title,
             document_reference,document_digest,evidence_on,covers_from,covers_to,valid_until,
             recorded_at,submitted_by_member_id,request_id)
         SELECT workspace_id,control_id,control_revision,title,document_reference,document_digest,
             evidence_on,covers_from,covers_to,valid_until,submitted_at,submitted_by_member_id,$5
         FROM control_evidence_request_submissions
         WHERE (workspace_id,control_id,evidence_request_id,attempt)=($1,$2,$3,$4)
         RETURNING id,control_revision",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(attempt)
    .bind(nonce)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE control_evidence_request_submissions SET manual_evidence_id=$5
         WHERE (workspace_id,control_id,evidence_request_id,attempt)=($1,$2,$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(attempt)
    .bind(evidence_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    record_activity(
        connection,
        member,
        control_id,
        revision,
        ControlActivity::ManualEvidenceRecorded,
    )
    .await?;
    Ok(evidence_id)
}

/// Whether an active member other than the reviewer could review a submission on `control_id`:
/// either a workspace-wide contributor or the control's current owner (while their presets admit
/// the review route). When none could, the submitter may review their own, and the review says it
/// is not independent. The server decides this; the client never does.
async fn another_reviewer(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_members other
             WHERE other.workspace_id=$1 AND other.member_id<>$2
               AND ({workspace} OR ({own} AND other.member_id = (
                   SELECT current.definition->>'ownerMemberId'
                   FROM ({current}) current
                   WHERE current.id=$3
               )))
         )",
        workspace = roles::WORKSPACE_REVIEWERS.member_sql("other"),
        own = roles::OWN_CONTROL_REVIEWERS.member_sql("other"),
        current = current_control_definitions_including_retired(),
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(control_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn replay(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
    nonce: &str,
    digest: &[u8],
) -> Result<Option<EvidenceRequest>, AppError> {
    let recorded: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT evidence_request_id,request_digest FROM control_evidence_request_reviews
         WHERE workspace_id=$1 AND control_id=$2 AND reviewed_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(&member.member_id)
    .bind(nonce)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((saved_id, saved_digest)) = recorded else {
        return Ok(None);
    };
    if saved_id != request_id || saved_digest != digest {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    by_id(connection, member, control_id, request_id)
        .await
        .map(Some)
}
