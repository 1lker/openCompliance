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
    ControlActivity, ControlQuery, PAGE_SIZE, RemovedEvidence,
    evidence_links::{EvidenceRemovedResponse, remove_evidence},
    manual_evidence::require_dated_by_upload,
    record_activity_through,
    retirement::require_not_retired,
    revisions::{current_revision, require_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    evidence_documents::{readable_sql, require_readable},
    people::profile_display_name_sql,
    valid_id,
    validation::positive_id,
};

/// Columns of one pin, its document and the document's newest version, without what [`file_facts`]
/// adds. Alias `p` is the pin.
const PIN_FIELDS: &str = concat!(
    "p.id::text AS id, p.control_id::text AS control_id,
    p.control_revision, p.document_id::text AS document_id, d.title AS document_title,
    p.document_version AS version, v.file_name, v.content_type, v.uploaded_at, p.evidence_on, p.pinned_by_member_id,
    ",
    profile_display_name_sql!("pinned_by"),
    " AS pinned_by_name, p.pinned_at, latest.version AS latest_version,
    latest.version > p.document_version AS newer_version_exists,
    (SELECT token.name FROM api_tokens token
     WHERE (token.workspace_id, token.id) = (v.workspace_id, v.api_token_id)) AS uploaded_through"
);

/// Joins for `PIN_FIELDS`.
const PIN_JOINS: &str = "JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (p.workspace_id, p.document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (p.workspace_id, p.document_id, p.document_version)
         CROSS JOIN LATERAL (
             SELECT max(l.version) AS version FROM evidence_document_versions l
             WHERE (l.workspace_id, l.document_id) = (p.workspace_id, p.document_id)
         ) latest
         LEFT JOIN workspace_member_profiles pinned_by
           ON (pinned_by.workspace_id, pinned_by.member_id) = (p.workspace_id, p.pinned_by_member_id)";

/// The columns that describe a pin's file, only for a member who may read the document.
fn file_facts(member: &Member) -> String {
    let readable = readable_sql(member, "p.workspace_id", "p.document_id");
    format!(
        "CASE WHEN {readable} THEN 'sha256:' || p.content_digest END AS digest,
         CASE WHEN {readable} THEN v.size_bytes END AS size_bytes"
    )
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinDocumentVersion {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    document_id: String,
    version: i32,
    /// The date or period end the document is evidence for.
    evidence_on: NaiveDate,
}

/// One exact document version pinned to a control. It stays this version after newer ones exist.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocumentPin {
    id: String,
    control_id: String,
    control_revision: i32,
    document_id: String,
    document_title: String,
    version: i32,
    /// SHA-256 of the pinned bytes, prefixed with sha256:. Absent when the member may not read the
    /// document.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    digest: Option<String>,
    file_name: String,
    content_type: String,
    /// Absent when the member may not read the document.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    size_bytes: Option<i64>,
    /// When the server stored this version.
    uploaded_at: DateTime<Utc>,
    /// The date the evidence is about.
    evidence_on: NaiveDate,
    pinned_by_member_id: String,
    pinned_by_name: Option<String>,
    pinned_at: DateTime<Utc>,
    latest_version: i32,
    /// Whether the document has a version newer than the pinned one. Operators may pin it.
    newer_version_exists: bool,
    /// The name of the API token the pinned version was uploaded through; absent when a member
    /// uploaded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    uploaded_through: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct DocumentPinResponse {
    access: Member,
    pin: DocumentPin,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentPinPage {
    access: Member,
    pins: Vec<DocumentPin>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/document-pins", operation_id = "listControlDocumentPins",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 pinned document versions, newest pin first, each with whether a newer version exists", body = DocumentPinPage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Pins could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<DocumentPinPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut pins = sqlx::query_as::<_, DocumentPin>(sqlx::AssertSqlSafe(format!(
        "SELECT {PIN_FIELDS}, {} FROM control_document_pins p {PIN_JOINS}
         WHERE p.workspace_id = $1 AND p.control_id = $2 AND p.removed_at IS NULL AND ($3::bigint IS NULL OR p.id < $3)
         ORDER BY p.id DESC LIMIT $4",
        file_facts(&member)
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if pins.len() > PAGE_SIZE {
        pins.truncate(PAGE_SIZE);
        pins.last().map(|pin| pin.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DocumentPinPage {
        access: member,
        pins,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/document-pins", operation_id = "pinControlDocumentVersion",
    params(("id" = String, Path, description = "Control ID")), request_body = PinDocumentVersion,
    responses(
        (status = 200, description = "Original pin for the exact request", body = DocumentPinResponse),
        (status = 201, description = "Exact document version pinned to the current control revision", body = DocumentPinResponse),
        (status = 400, description = "Invalid control ID, version or evidence date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or document version unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected control revision is stale or the request ID conflicts", body = ApiError),
        (status = 422, description = "The evidence date is later than the upload (evidence_date_after_upload)", body = ApiError),
        (status = 500, description = "Pin could not be recorded", body = ApiError)
    )
)]
pub async fn pin(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PinDocumentVersion>, JsonRejection>,
) -> Result<(StatusCode, Json<DocumentPinResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    let document = positive_id(&input.document_id)?;
    if !valid_id(&input.request_id)
        || input.expected_revision < 1
        || input.version < 1
        || !(1..=9999).contains(&input.evidence_on.year())
    {
        return Err(invalid());
    }
    require_control(&mut tx, &member, id, true).await?;
    super::revisions::require_own_control(&mut tx, &member, id).await?;
    if let Some(saved) = by_request(&mut tx, &member, &input.request_id).await? {
        let same = saved.control_id == id.to_string()
            && saved.control_revision == input.expected_revision
            && saved.document_id == input.document_id
            && saved.version == input.version
            && saved.evidence_on == input.evidence_on;
        if !same {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(DocumentPinResponse {
                access: member,
                pin: saved,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, id).await?;
    if current_revision(&mut tx, &member, id).await? != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    insert_pin(
        &mut tx,
        &member,
        (id, input.expected_revision),
        (document, input.version),
        input.evidence_on,
        &input.request_id,
        None,
    )
    .await?;
    let pin = by_request(&mut tx, &member, &input.request_id)
        .await?
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(DocumentPinResponse {
            access: member,
            pin,
        }),
    ))
}

#[utoipa::path(
    delete, path = "/api/controls/{id}/document-pins/{pin}", operation_id = "removeControlDocumentPin",
    params(("id" = String, Path, description = "Control ID"), ("pin" = String, Path, description = "Document pin ID")),
    responses(
        (status = 200, description = "The document no longer counts for the control or its evidence item; the pin stays as history", body = EvidenceRemovedResponse),
        (status = 400, description = "Invalid control or pin ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Control or pin unavailable in this scope", body = ApiError),
        (status = 409, description = "Control is retired, or the pin was already removed (link_already_ended)", body = ApiError),
        (status = 500, description = "The pin could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, pin)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRemovedResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    remove_evidence(
        &mut tx,
        &member,
        id,
        RemovedEvidence::Document(positive_id(&pin)?),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceRemovedResponse { access: member }))
}

/// Pins one exact document version to the control at `revision` and records the attachment,
/// naming the API token when `member`'s token pinned it. The caller holds the control's row lock.
/// Returns the pin ID; a document version that is not in the workspace, or that `member` may not
/// read, answers like a missing one. An evidence date that has not begun anywhere is refused (`evidence_date_after_upload`), as
/// for every other record of evidence: a pin dated ahead would count as cover for a period
/// that is still under way.
pub async fn insert_pin(
    connection: &mut PgConnection,
    member: &Member,
    (control_id, revision): (i64, i32),
    (document, version): (i64, i32),
    evidence_on: NaiveDate,
    request_id: &str,
    api_token_id: Option<i64>,
) -> Result<i64, AppError> {
    require_dated_by_upload(connection, evidence_on, None).await?;
    require_readable(&mut *connection, member, document).await?;
    let version_row: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
        "SELECT tombstoned_at FROM evidence_document_versions
         WHERE (workspace_id, document_id, version) = ($1, $2, $3)
         FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((tombstoned_at,)) = version_row else {
        return Err(not_found());
    };
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let pin = sqlx::query_scalar::<_, i64>(
        "INSERT INTO control_document_pins
             (workspace_id, control_id, control_revision, document_id, document_version, content_digest,
              evidence_on, pinned_by_member_id, request_id)
         SELECT v.workspace_id, $2, $3, v.document_id, v.version, v.content_digest, $6, $7, $8
         FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id, v.version) = ($1, $4, $5)
           AND v.tombstoned_at IS NULL
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(revision)
    .bind(document)
    .bind(version)
    .bind(evidence_on)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(not_found)?;
    record_activity_through(
        connection,
        member,
        (control_id, revision),
        ControlActivity::EvidenceAttached,
        api_token_id,
    )
    .await?;
    Ok(pin)
}

/// The pin that already attaches this document version to the control revision for the same date,
/// so evidence that is already there is linked and not attached a second time.
pub async fn attached(
    connection: &mut PgConnection,
    member: &Member,
    (control_id, revision): (i64, i32),
    (document, version): (i64, i32),
    evidence_on: NaiveDate,
) -> Result<Option<i64>, AppError> {
    require_readable(&mut *connection, member, document).await?;
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT pin.id FROM control_document_pins pin
         WHERE (pin.workspace_id, pin.control_id, pin.control_revision) = ($1, $2, $3)
           AND (pin.document_id, pin.document_version, pin.evidence_on) = ($4, $5, $6)
           AND pin.removed_at IS NULL AND {}
         ORDER BY pin.id DESC LIMIT 1",
        super::APPLICABLE_PIN
    )))
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(revision)
    .bind(document)
    .bind(version)
    .bind(evidence_on)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<DocumentPin>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PIN_FIELDS}, {} FROM control_document_pins p {PIN_JOINS}
         WHERE p.workspace_id = $1 AND p.pinned_by_member_id = $2 AND p.request_id = $3",
        file_facts(member)
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}
