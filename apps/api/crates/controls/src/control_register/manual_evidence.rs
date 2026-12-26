use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, Utc};
use open_compliance_core::invalid_field::{InField, invalid_field, missing_field, refused_body};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, LATEST_UTC_OFFSET_SECONDS, PAGE_SIZE, record_activity,
    retirement::require_not_retired,
    revisions::{current_revision, require_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found, unprocessable},
    evidence_documents::readable_sql,
    evidence_store::validate_digest,
    limits,
    people::{NamesPeople, PersonRef, person_json, profile_display_name_sql},
    valid_id,
    validation::{positive_id, single_line_text, text},
};

/// SQL select list of a complete [`ManualEvidence`] from the `control_manual_evidence` row named
/// `evidence`. An answer to a member who reads the control takes [`evidence_fields_for`].
pub fn evidence_fields(evidence: &str) -> String {
    evidence_columns(
        evidence,
        &format!("{evidence}.document_digest"),
        &evidence_file_json(evidence, |_| "TRUE".to_owned()),
    )
}

/// [`evidence_fields`] as `member` may read them: without the digest and size of a file
/// made from an access review the member may not read.
fn evidence_fields_for(member: &Member, evidence: &str) -> String {
    let readable = evidence_file_readable(
        member,
        &format!("{evidence}.workspace_id"),
        &format!("{evidence}.control_id"),
        &format!("{evidence}.id"),
    );
    evidence_columns(
        evidence,
        &format!("CASE WHEN {readable} THEN {evidence}.document_digest END AS document_digest"),
        &evidence_file_json(evidence, |holder| holder_readable(member, holder)),
    )
}

/// SQL: whether `member` may read the document the row named `holder` (with `workspace_id` and
/// `document_id` columns) carries.
pub(super) fn holder_readable(member: &Member, holder: &str) -> String {
    readable_sql(
        member,
        &format!("{holder}.workspace_id"),
        &format!("{holder}.document_id"),
    )
}

/// SQL: whether `member` may read the stored file the manual evidence record `id` is; true for a
/// record without one.
pub(super) fn evidence_file_readable(
    member: &Member,
    workspace: &str,
    control: &str,
    id: &str,
) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM control_evidence_request_submissions file
                     WHERE (file.workspace_id,file.control_id,file.manual_evidence_id)
                         =({workspace},{control},{id})
                       AND file.document_id IS NOT NULL AND NOT ({}))",
        holder_readable(member, "file")
    )
}

fn evidence_columns(evidence: &str, digest: &str, file: &str) -> String {
    format!(
        "{evidence}.id::text AS id, {evidence}.control_revision, {evidence}.title, {evidence}.document_reference,
         {digest}, {evidence}.evidence_on, {evidence}.covers_from, {evidence}.covers_to,
         {evidence}.valid_until, {evidence}.recorded_at, {evidence}.submitted_by_member_id,
         {} AS submitted_by, {} AS acceptance, {file} AS document",
        person_json(
            &format!("{evidence}.workspace_id"),
            &format!("{evidence}.submitted_by_member_id")
        ),
        acceptance_json(evidence)
    )
}

/// SQL: the stored document version that the row named `holder` (with `workspace_id`,
/// `document_id` and `document_version` columns) carries, as JSON. Its digest and size are there
/// only where the SQL condition `readable` holds.
pub(super) fn stored_file_json(holder: &str, readable: &str) -> String {
    format!(
        "(SELECT jsonb_build_object('documentId',stored.document_id::text,'version',stored.version,
                'fileName',stored.file_name,'contentType',stored.content_type)
              || CASE WHEN {readable} THEN jsonb_build_object(
                     'digest','sha256:'||stored.content_digest,'sizeBytes',stored.size_bytes)
                 ELSE '{{}}'::jsonb END
              || COALESCE((SELECT jsonb_build_object('uploadedThrough',token.name) FROM api_tokens token
                           WHERE (token.workspace_id,token.id)=(stored.workspace_id,stored.api_token_id)),
                          '{{}}'::jsonb)
          FROM evidence_document_versions stored
          WHERE (stored.workspace_id,stored.document_id,stored.version)
              =({holder}.workspace_id,{holder}.document_id,{holder}.document_version))"
    )
}

/// SQL: the stored file the `control_manual_evidence` row named `evidence` is, as JSON: the
/// document version of the evidence request submission it was accepted from, or JSON null for
/// a custodian reference. `readable` gives the condition of [`stored_file_json`] for a holder.
fn evidence_file_json(evidence: &str, readable: impl Fn(&str) -> String) -> String {
    format!(
        "COALESCE((
            SELECT {} FROM control_evidence_request_submissions holder
            WHERE (holder.workspace_id,holder.control_id,holder.manual_evidence_id)
                =({evidence}.workspace_id,{evidence}.control_id,{evidence}.id)
              AND holder.document_id IS NOT NULL
            ORDER BY holder.evidence_request_id, holder.attempt LIMIT 1
         ),'null'::jsonb)",
        stored_file_json("holder", &readable("holder"))
    )
}

/// SQL: the latest review that accepted the `control_manual_evidence` row named `evidence` through
/// an evidence request, as JSON, or JSON null. Accepting with a follow-up request accepts too. The
/// reviewer carries no membership status, so every role may read it.
fn acceptance_json(evidence: &str) -> String {
    let independent = crate::independence::predicate(
        "accepted.workspace_id",
        "accepted_submission.submitted_by_member_id",
        "accepted.reviewed_by_member_id",
    );
    let reviewer_name = profile_display_name_sql!("profile");
    format!(
        "COALESCE((
            SELECT jsonb_build_object('evidenceRequestId',accepted.evidence_request_id::text,
                'reviewedAt',accepted.reviewed_at,
                'reviewedBy',jsonb_build_object('id',accepted.reviewed_by_member_id,'displayName',COALESCE((
                    SELECT {reviewer_name} FROM workspace_member_profiles profile
                    WHERE (profile.workspace_id,profile.member_id)=(accepted.workspace_id,accepted.reviewed_by_member_id)),'')),
                'independent',{independent})
            FROM control_evidence_request_reviews accepted
            JOIN control_evidence_request_submissions accepted_submission
              ON (accepted_submission.workspace_id,accepted_submission.control_id,
                  accepted_submission.evidence_request_id,accepted_submission.attempt)
                =(accepted.workspace_id,accepted.control_id,accepted.evidence_request_id,accepted.attempt)
            WHERE (accepted.workspace_id,accepted.control_id,accepted.manual_evidence_id)
                =({evidence}.workspace_id,{evidence}.control_id,{evidence}.id)
              AND accepted.decision IN ({ACCEPTING_DECISIONS})
            ORDER BY accepted.reviewed_at DESC LIMIT 1
         ),'null'::jsonb)"
    )
}

/// SQL list of the review decisions that accept a submission as control evidence.
pub const ACCEPTING_DECISIONS: &str = "'accepted','follow_up_requested'";
/// Longest custodian document reference, in characters.
pub(crate) const DOCUMENT_REFERENCE_MAX: usize = super::TITLE_MAX;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordManualEvidence {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    title: String,
    /// Opaque reference assigned by the document custodian.
    document_reference: String,
    /// Optional submitter-provided SHA-256 of the exact document bytes, prefixed with sha256:.
    #[serde(default)]
    document_digest: Option<String>,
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
    #[serde(default, deserialize_with = "covers_from")]
    pub(crate) covers_from: Option<NaiveDate>,
    #[serde(default, deserialize_with = "covers_to")]
    pub(crate) covers_to: Option<NaiveDate>,
    /// Last day the record counts as current evidence.
    #[serde(default, deserialize_with = "valid_until")]
    pub(crate) valid_until: Option<NaiveDate>,
}

open_compliance_core::named_fields! {
    covers_from: Option<NaiveDate> = "coversFrom",
    covers_to: Option<NaiveDate> = "coversTo",
    valid_until: Option<NaiveDate> = "validUntil",
}

impl EvidenceDates {
    pub(crate) fn validate(&self, evidence_on: NaiveDate) -> Result<(), AppError> {
        let in_range =
            |day: Option<NaiveDate>| day.is_none_or(|day| (1..=9999).contains(&day.year()));
        match (self.covers_from, self.covers_to) {
            (Some(from), Some(to)) if from > to => return Err(invalid_field("coversTo")),
            (Some(_), None) => return Err(missing_field("coversTo")),
            (None, Some(_)) => return Err(missing_field("coversFrom")),
            _ => {}
        }
        for (day, field) in [
            (self.covers_from, "coversFrom"),
            (self.covers_to, "coversTo"),
            (self.valid_until, "validUntil"),
        ] {
            if !in_range(day) {
                return Err(invalid_field(field));
            }
        }
        if self.valid_until.is_some_and(|until| until < evidence_on) {
            return Err(invalid_field("validUntil"));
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
pub(crate) fn evidence_outside_period() -> AppError {
    invalid_code(ErrorCode::EvidenceDateOutsidePeriod)
}

impl RecordManualEvidence {
    fn validate(&mut self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid_field("requestId"));
        }
        if self.expected_revision < 1 {
            return Err(invalid_field("expectedRevision"));
        }
        validate_metadata(
            &mut self.title,
            &mut self.document_reference,
            self.document_digest.as_deref(),
            self.evidence_on,
        )?;
        self.dates.validate(self.evidence_on)
    }
}

pub(super) fn validate_metadata(
    title: &mut String,
    document_reference: &mut String,
    document_digest: Option<&str>,
    evidence_on: NaiveDate,
) -> Result<(), AppError> {
    *title = text(title, limits::TITLE_MAX).in_field("title")?;
    *document_reference = single_line_text(document_reference, DOCUMENT_REFERENCE_MAX)
        .ok_or_else(|| invalid_field("documentReference"))?;
    if document_digest.is_some_and(|digest| {
        digest
            .strip_prefix("sha256:")
            .is_none_or(|hex| validate_digest(hex).is_err())
    }) {
        return Err(invalid_field("documentDigest"));
    }
    if !(1..=9999).contains(&evidence_on.year()) {
        return Err(invalid_field("evidenceOn"));
    }
    Ok(())
}

#[derive(Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManualEvidence {
    pub(super) id: String,
    pub control_revision: i32,
    pub(super) title: String,
    pub(super) document_reference: String,
    /// Null when none was given, and for a file made from an access review the member may not read.
    #[schema(required = true)]
    pub document_digest: Option<String>,
    pub(crate) evidence_on: NaiveDate,
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub(super) dates: EvidenceDates,
    /// When the server recorded the evidence: its upload time. The evidence date says what
    /// day the evidence is about and governs every period check.
    recorded_at: DateTime<Utc>,
    submitted_by_member_id: String,
    /// The submitter by display name. People by name are left out of the handoff export, which
    /// keeps its format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    submitted_by: Option<PersonRef>,
    /// The review that accepted this record through an evidence request; null for a record
    /// entered directly or not accepted.
    #[sqlx(json)]
    #[serde(default)]
    #[schema(required = true)]
    acceptance: Option<EvidenceAcceptance>,
    /// The stored file the evidence is, when an accepted submission carried one; null for a
    /// custodian reference to a document kept elsewhere.
    #[sqlx(json)]
    #[serde(default)]
    #[schema(required = true)]
    document: Option<StoredEvidenceFile>,
}

/// A stored document version that evidence carries.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredEvidenceFile {
    pub(crate) document_id: String,
    pub(crate) version: i32,
    /// SHA-256 the server computed over the stored bytes, prefixed with sha256:. Absent for a
    /// file made from an access review the member may not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) digest: Option<String>,
    pub(crate) file_name: String,
    pub(crate) content_type: String,
    /// Absent for a file made from an access review the member may not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) size_bytes: Option<i64>,
    /// The name of the API token the version was uploaded through; absent when a member
    /// uploaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) uploaded_through: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceAcceptance {
    evidence_request_id: String,
    reviewed_at: DateTime<Utc>,
    /// The reviewer by display name.
    reviewed_by: PersonRef,
    /// False when the submitter accepted their own submission because no other member could
    /// review it: the record then has no independent reviewer.
    independent: bool,
}

/// The evidence is about a day or a period that has not ended by the time it is uploaded.
pub(crate) fn evidence_date_after_upload() -> AppError {
    unprocessable(ErrorCode::EvidenceDateAfterUpload)
}

/// The latest calendar date that has begun anywhere at `now`: the date at UTC+14. A member east
/// of UTC can always give their own today.
pub fn latest_date_in_effect(now: DateTime<Utc>) -> NaiveDate {
    let latest = FixedOffset::east_opt(LATEST_UTC_OFFSET_SECONDS)
        .expect("The largest offset in use is a valid UTC offset");
    now.with_timezone(&latest).date_naive()
}

/// Refuses an evidence date, or the end of a period the submitter declared, that has not begun
/// anywhere at `uploaded_at`.
pub fn dated_by_upload(
    uploaded_at: DateTime<Utc>,
    evidence_on: NaiveDate,
    declared_end: Option<NaiveDate>,
) -> Result<(), AppError> {
    let latest = latest_date_in_effect(uploaded_at);
    if evidence_on > latest || declared_end.is_some_and(|end| end > latest) {
        return Err(evidence_date_after_upload());
    }
    Ok(())
}

/// [`dated_by_upload`] at the upload time on the database clock.
pub(crate) async fn require_dated_by_upload(
    connection: &mut PgConnection,
    evidence_on: NaiveDate,
    declared_end: Option<NaiveDate>,
) -> Result<(), AppError> {
    let uploaded_at = sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp()")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?;
    dated_by_upload(uploaded_at, evidence_on, declared_end)
}

impl NamesPeople for ManualEvidence {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.submitted_by.iter_mut().collect()
    }
}

impl ManualEvidence {
    /// The record as the handoff export carries it: without the people it names.
    pub fn without_people(mut self) -> Self {
        self.submitted_by = None;
        self
    }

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
pub struct ManualEvidenceResponse {
    access: Member,
    evidence: ManualEvidence,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManualEvidencePage {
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
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ManualEvidencePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut evidence = sqlx::query_as::<_, ManualEvidence>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM control_manual_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND ($3::bigint IS NULL OR id < $3)
         ORDER BY control_manual_evidence.id DESC LIMIT $4",
        evidence_fields_for(&member, "control_manual_evidence")
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if evidence.len() > PAGE_SIZE {
        evidence.truncate(PAGE_SIZE);
        evidence.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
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
pub async fn record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordManualEvidence>, JsonRejection>,
) -> Result<(StatusCode, Json<ManualEvidenceResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.validate(&member)?;
    require_control(&mut tx, &member, id, true).await?;
    super::revisions::require_own_control(&mut tx, &member, id).await?;
    let saved = sqlx::query_as::<_, ManualEvidence>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM control_manual_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND submitted_by_member_id=$3 AND request_id=$4",
        evidence_fields("control_manual_evidence")
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(evidence) = saved {
        if !evidence.matches(&input) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(ManualEvidenceResponse {
                access: member,
                evidence,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, id).await?;
    if current_revision(&mut tx, &member, id).await? != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let evidence = insert_metadata(
        &mut tx,
        &member,
        id,
        NewManualEvidence {
            control_revision: input.expected_revision,
            title: &input.title,
            document_reference: &input.document_reference,
            document_digest: input.document_digest.as_deref(),
            evidence_on: input.evidence_on,
            dates: input.dates,
            request_id: &input.request_id,
        },
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
    pub(super) document_digest: Option<&'a str>,
    pub(super) evidence_on: NaiveDate,
    pub(super) dates: EvidenceDates,
    pub(super) request_id: &'a str,
}

pub(super) async fn insert_metadata(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    input: NewManualEvidence<'_>,
) -> Result<ManualEvidence, AppError> {
    require_dated_by_upload(connection, input.evidence_on, input.dates.covers_to).await?;
    let evidence = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO control_manual_evidence
             (workspace_id,control_id,control_revision,title,document_reference,document_digest,
              evidence_on,submitted_by_member_id,request_id,covers_from,covers_to,valid_until)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING {}",
        evidence_fields("control_manual_evidence")
    )))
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
    .map_err(errors::database_input)?;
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
