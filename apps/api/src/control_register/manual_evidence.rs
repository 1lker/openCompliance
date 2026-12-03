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
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, PAGE_SIZE, invalid, not_found, operator, positive_id,
    record_activity,
    revisions::{current_revision, require_control},
    text,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    evidence_store::validate_digest,
    valid_id,
};

pub(crate) const EVIDENCE_FIELDS: &str =
    "id::text AS id, control_revision, title, document_reference,
    document_digest, evidence_on, covers_from, covers_to, valid_until, recorded_at, submitted_by_member_id";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordManualEvidence {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    title: String,
    /// Opaque reference assigned by the document custodian.
    document_reference: String,
    /// Submitter-provided SHA-256 of the exact document bytes, prefixed with sha256:.
    document_digest: String,
    /// Day the evidenced activity happened, or the as-of date when no period is given.
    evidence_on: NaiveDate,
    #[serde(flatten)]
    dates: EvidenceDates,
}

/// The period an evidence record covers and how long it stays valid. Without a period the
/// record covers its evidence date only; with one, the evidence date falls within it.
#[derive(Clone, Copy, Debug, Default, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceDates {
    pub(crate) covers_from: Option<NaiveDate>,
    pub(crate) covers_to: Option<NaiveDate>,
    /// Last day the record counts as current evidence.
    pub(crate) valid_until: Option<NaiveDate>,
}

impl EvidenceDates {
    pub(crate) fn validate(&self, evidence_on: NaiveDate) -> Result<(), ApiFailure> {
        let in_range =
            |day: Option<NaiveDate>| day.is_none_or(|day| (1..=9999).contains(&day.year()));
        let period = match (self.covers_from, self.covers_to) {
            (Some(from), Some(to)) => from <= to,
            (None, None) => true,
            _ => false,
        };
        if !period
            || ![self.covers_from, self.covers_to, self.valid_until]
                .into_iter()
                .all(in_range)
            || self.valid_until.is_some_and(|until| until < evidence_on)
        {
            return Err(invalid());
        }
        if self.covers_from.is_some_and(|from| evidence_on < from)
            || self.covers_to.is_some_and(|to| evidence_on > to)
        {
            return Err(evidence_outside_period());
        }
        Ok(())
    }
}

/// The evidenced activity must have happened within the period the record covers: an older or
/// later activity never evidences that period.
pub(crate) fn evidence_outside_period() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "evidence_date_outside_period")
}

impl RecordManualEvidence {
    fn validate(&mut self, member: &Member) -> Result<(), ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) || self.expected_revision < 1 {
            return Err(invalid());
        }
        validate_metadata(
            &mut self.title,
            &self.document_reference,
            &self.document_digest,
            self.evidence_on,
        )?;
        self.dates.validate(self.evidence_on)
    }
}

pub(super) fn validate_metadata(
    title: &mut String,
    document_reference: &str,
    document_digest: &str,
    evidence_on: NaiveDate,
) -> Result<(), ApiFailure> {
    *title = text(title, 160)?;
    if document_reference.is_empty()
        || document_reference.len() > 160
        || !document_reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        || document_digest
            .strip_prefix("sha256:")
            .is_none_or(|digest| validate_digest(digest).is_err())
        || !(1..=9999).contains(&evidence_on.year())
    {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ManualEvidence {
    pub(super) id: String,
    pub(crate) control_revision: i32,
    title: String,
    document_reference: String,
    pub(crate) document_digest: String,
    pub(crate) evidence_on: NaiveDate,
    #[serde(flatten)]
    #[sqlx(flatten)]
    dates: EvidenceDates,
    /// When the server recorded the evidence.
    recorded_at: DateTime<Utc>,
    submitted_by_member_id: String,
}

impl ManualEvidence {
    fn matches(&self, input: &RecordManualEvidence) -> bool {
        self.control_revision == input.expected_revision
            && self.title == input.title
            && self.document_reference == input.document_reference
            && self.document_digest == input.document_digest
            && self.evidence_on == input.evidence_on
            && self.dates == input.dates
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ManualEvidenceResponse {
    access: Member,
    evidence: ManualEvidence,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ManualEvidencePage {
    access: Member,
    evidence: Vec<ManualEvidence>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/manual-evidence", operation_id = "listManualControlEvidence",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 manual evidence records across control revisions, newest first", body = ManualEvidencePage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Manual evidence could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ManualEvidencePage>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut evidence = sqlx::query_as::<_, ManualEvidence>(&format!(
        "SELECT {EVIDENCE_FIELDS} FROM control_manual_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND ($3::bigint IS NULL OR id < $3)
         ORDER BY control_manual_evidence.id DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if evidence.len() > PAGE_SIZE {
        evidence.truncate(PAGE_SIZE);
        evidence.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ManualEvidencePage {
        access: member,
        evidence,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/manual-evidence", operation_id = "recordManualControlEvidence",
    params(("id" = String, Path, description = "Control ID")), request_body = RecordManualEvidence,
    responses(
        (status = 200, description = "Original manual evidence record for the exact request", body = ManualEvidenceResponse),
        (status = 201, description = "Custodian document metadata recorded for the current control revision", body = ManualEvidenceResponse),
        (status = 400, description = "Invalid control ID, date or document metadata, or an evidence date outside the covered period (evidence_date_outside_period)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected control revision is stale or the request ID conflicts", body = ApiError),
        (status = 500, description = "Manual evidence could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordManualEvidence>, JsonRejection>,
) -> Result<(StatusCode, Json<ManualEvidenceResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    require_control(&mut tx, &member, id, true).await?;
    let saved = sqlx::query_as::<_, ManualEvidence>(&format!(
        "SELECT {EVIDENCE_FIELDS} FROM control_manual_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND submitted_by_member_id=$3 AND request_id=$4"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    if let Some(evidence) = saved {
        if !evidence.matches(&input) {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        tx.commit().await.map_err(access::unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(ManualEvidenceResponse {
                access: member,
                evidence,
            }),
        ));
    }
    if current_revision(&mut tx, &member, id).await? != input.expected_revision {
        return Err(api_error(StatusCode::CONFLICT, "revision_changed"));
    }
    let evidence = insert_metadata(
        &mut tx,
        &member,
        id,
        NewManualEvidence {
            control_revision: input.expected_revision,
            title: &input.title,
            document_reference: &input.document_reference,
            document_digest: &input.document_digest,
            evidence_on: input.evidence_on,
            dates: input.dates,
            request_id: &input.request_id,
        },
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(ManualEvidenceResponse {
            access: member,
            evidence,
        }),
    ))
}

pub(super) struct NewManualEvidence<'a> {
    pub(super) control_revision: i32,
    pub(super) title: &'a str,
    pub(super) document_reference: &'a str,
    pub(super) document_digest: &'a str,
    pub(super) evidence_on: NaiveDate,
    pub(super) dates: EvidenceDates,
    pub(super) request_id: &'a str,
}

pub(super) async fn insert_metadata(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    input: NewManualEvidence<'_>,
) -> Result<ManualEvidence, ApiFailure> {
    let evidence = sqlx::query_as(&format!(
        "INSERT INTO control_manual_evidence
             (workspace_id,control_id,control_revision,title,document_reference,document_digest,
              evidence_on,submitted_by_member_id,request_id,covers_from,covers_to,valid_until)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING {EVIDENCE_FIELDS}"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.control_revision)
    .bind(input.title)
    .bind(input.document_reference)
    .bind(input.document_digest)
    .bind(input.evidence_on)
    .bind(&member.member_id)
    .bind(input.request_id)
    .bind(input.dates.covers_from)
    .bind(input.dates.covers_to)
    .bind(input.dates.valid_until)
    .fetch_one(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    record_activity(
        connection,
        member,
        id,
        input.control_revision,
        ControlActivity::ManualEvidenceRecorded,
    )
    .await?;
    Ok(evidence)
}
