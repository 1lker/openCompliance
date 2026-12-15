use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use super::{
    files,
    queries::{answerable_request, bind_actor, by_id},
    types::{
        EvidenceRequestResponse, EvidenceRequestSubmission, SubmissionInput, SubmitEvidenceRequest,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlActivity,
        evidence_schedule::periods::requested_period_dates,
        manual_evidence::{
            EvidenceDates, ManualEvidence, evidence_fields, require_dated_by_upload,
        },
        record_activity, record_activity_through,
        retirement::require_not_retired,
        revisions::require_control,
    },
    errors::{self, conflict, invalid, not_found},
    validation::positive_id,
};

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
    .map_err(errors::database_unavailable)?;
    if let Some((saved_id, saved_digest)) = previous {
        if saved_id != request_id || saved_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceRequestResponse::seen_by(member, request)),
        ));
    }
    require_not_retired(&mut tx, &member, control_id).await?;
    if !request.awaiting_submission() {
        return Err(request.not_waiting(ErrorCode::EvidenceRequestAlreadySubmitted));
    }
    let revision = request.control_revision;
    let declared = input.submission.declared();
    // Evidence answers a period request only when the activity happened within the period.
    let requested = requested_period_dates(&mut tx, &member, control_id, request_id).await?;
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
            let evidence = sqlx::query_as::<_, ManualEvidence>(sqlx::AssertSqlSafe(format!(
                "SELECT {} FROM control_manual_evidence
             WHERE workspace_id=$1 AND control_id=$2 AND id=$3 AND control_revision=$4",
                evidence_fields("control_manual_evidence")
            )))
            .bind(&member.workspace_id)
            .bind(control_id)
            .bind(positive_id(&manual_evidence_id)?)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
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
                return Err(conflict(ErrorCode::EvidenceSubmissionUnchanged));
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
                document_digest: Some(format!("sha256:{content_digest}")),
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
    .map_err(errors::database_input)?;
    record_activity(
        &mut tx,
        &member,
        control_id,
        revision,
        ControlActivity::EvidenceSubmitted,
    )
    .await?;
    let request = by_id(&mut tx, &member, control_id, request_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
) -> Result<Option<(i64, Vec<u8>)>, AppError> {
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
    .map_err(errors::database_unavailable)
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
) -> Result<PreparedTokenSubmission, AppError> {
    let request = by_id(connection, actor, control_id, request_id).await?;
    if !request.awaiting_submission() {
        return Err(request.not_waiting(ErrorCode::EvidenceRequestAlreadySubmitted));
    }
    let requested = requested_period_dates(connection, actor, control_id, request_id).await?;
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
) -> Result<(), AppError> {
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
    .map_err(errors::database_input)?;
    record_activity_through(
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
    document_digest: Option<String>,
    evidence_on: NaiveDate,
    dates: EvidenceDates,
    document: Option<(i64, i32, String)>,
}

impl Proposal {
    fn existing(evidence: ManualEvidence) -> Result<Self, AppError> {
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
