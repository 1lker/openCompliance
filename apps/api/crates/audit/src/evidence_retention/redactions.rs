//! Immutable redacted derivatives for uploaded document versions and connector check receipts.
//!
//! Redacted derivatives never alter original stored bytes, check receipts, or their digests:
//! - Document redactions write a separate content-addressed object into `EvidenceStore` and record
//!   both `original_digest` and `redacted_digest` in `evidence_redactions`.
//! - Check receipt redactions deterministically mask named fields in a cloned canonical sorted-key
//!   JSON payload and compute `redacted_digest = "sha256:" || sha256(canonical_json_bytes)`.

use std::collections::{BTreeSet, BinaryHeap, VecDeque};

use axum::{
    Extension, Json,
    body::Body,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::Response,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    activity::{
        EVENT_EVIDENCE_REDACTED, LifecycleEvent, TARGET_CHECK_RECEIPT, TARGET_DOCUMENT_VERSION,
        record_lifecycle_event,
    },
    types::{
        EvidenceRetentionClass, PAGE_SIZE, bind_actor, canonical_request_digest,
        canonical_sha256_prefixed,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, check_review, check_review_store as reviews,
    errors::{self, conflict, database_input, database_unavailable, invalid, not_found},
    evidence_documents::{self, FILE_NAME_LIMIT, ImportFileError, settings::DocumentLimits},
    evidence_store,
    limits::TEXT_MAX,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};

pub const HEADER_CONTENT_REDACTED: HeaderName = HeaderName::from_static("x-content-redacted");
pub const HEADER_ORIGINAL_DIGEST: HeaderName = HeaderName::from_static("x-original-digest");
pub const HEADER_REDACTED_DIGEST: HeaderName = HeaderName::from_static("x-redacted-digest");

const DIGEST_PREFIX: &str = "sha256:";
const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
/// Root check fields that check-receipt redaction always preserves.
pub const PROTECTED_CHECK_FIELDS: [&str; 4] = ["id", "status", "rule", "checkedAt"];

/// Target evidence type of an immutable redacted derivative.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedactionTargetKind {
    DocumentVersion,
    CheckReceipt,
}

impl TryFrom<String> for RedactionTargetKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "document_version" => Ok(Self::DocumentVersion),
            "check_receipt" => Ok(Self::CheckReceipt),
            _ => Err("unknown redaction target kind"),
        }
    }
}

/// Compact redaction metadata surfaced on engagement selections, check reads, and handoffs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RedactionSummary {
    pub id: String,
    pub original_digest: String,
    pub redacted_digest: String,
    pub redacted_fields: Vec<String>,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

/// Complete metadata for one immutable redacted derivative record.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RedactionRecord {
    pub id: String,
    pub target_kind: RedactionTargetKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_version: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_revision_digest: Option<String>,
    pub original_digest: String,
    pub redacted_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_size_bytes: Option<i64>,
    pub redacted_fields: Vec<String>,
    pub reason: String,
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
}

impl NamesPeople for RedactionRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.created_by]
    }
}

/// Query string for cursor-paginated redaction list endpoints.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RedactionListQuery {
    pub before: Option<String>,
}

/// Response for `GET /api/documents/{id}/versions/{version}/redactions`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentRedactionListResponse {
    pub access: crate::access::Member,
    pub original_digest: String,
    pub redactions: Vec<RedactionRecord>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// Response for `GET /api/checks/{id}/revisions/{digest}/redactions`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckRedactionListResponse {
    pub access: crate::access::Member,
    pub original_digest: String,
    pub redactions: Vec<RedactionRecord>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// Response for creating a document or check redacted derivative.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RedactionResponse {
    pub access: crate::access::Member,
    pub redaction: RedactionRecord,
}

/// Query string for `POST /api/documents/{id}/versions/{version}/redactions` (raw binary body).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadDocumentRedactionQuery {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub file_name: String,
    pub sha256: String,
    /// Comma-separated list of non-empty field names removed in this derivative (bounded by the request limit).
    pub redacted_fields: String,
    pub reason: String,
}

/// Request body for `POST /api/documents/{id}/versions/{version}/redactions/text`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateTextDocumentRedactionRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// Non-empty field labels removed in this derivative (bounded by the request body limit).
    pub redacted_fields: Vec<String>,
    /// Non-empty literal terms masked case-insensitively with `"[REDACTED]"` (bounded by the request body limit).
    pub redact_terms: Vec<String>,
    #[schema(min_length = 1, max_length = 2000)]
    pub reason: String,
}

/// Request body for `POST /api/checks/{id}/revisions/{digest}/redactions`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCheckRedactionRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// Non-empty field names or dot-separated paths masked in the receipt clone (bounded by the
    /// request body limit). Protected fields (`id`, `status`, `rule`, `checkedAt`) are always preserved.
    pub redacted_fields: Vec<String>,
    #[schema(min_length = 1, max_length = 2000)]
    pub reason: String,
}

/// Resolved non-tombstoned document derivative ready for reviewer download or handoff export.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedDocumentRedaction {
    pub summary: RedactionSummary,
    pub content_digest: String,
    pub file_name: String,
    pub content_type: String,
    pub size_bytes: i64,
}

/// Resolved non-tombstoned check receipt derivative ready for reviewer read or handoff export.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedCheckRedaction {
    pub summary: RedactionSummary,
    pub payload: Value,
}

#[derive(FromRow)]
struct RedactionRow {
    id: String,
    #[sqlx(try_from = "String")]
    target_kind: RedactionTargetKind,
    document_id: Option<String>,
    document_version: Option<i32>,
    check_id: Option<String>,
    evidence_revision_digest: Option<String>,
    original_digest: String,
    redacted_digest: String,
    redacted_file_name: Option<String>,
    redacted_content_type: Option<String>,
    redacted_size_bytes: Option<i64>,
    redacted_fields: Vec<String>,
    reason: String,
    #[sqlx(json)]
    created_by: PersonRef,
    created_at: DateTime<Utc>,
}

impl From<RedactionRow> for RedactionRecord {
    fn from(row: RedactionRow) -> Self {
        Self {
            id: row.id,
            target_kind: row.target_kind,
            document_id: row.document_id,
            document_version: row.document_version,
            check_id: row.check_id,
            evidence_revision_digest: row.evidence_revision_digest,
            original_digest: row.original_digest,
            redacted_digest: row.redacted_digest,
            redacted_file_name: row.redacted_file_name,
            redacted_content_type: row.redacted_content_type,
            redacted_size_bytes: row.redacted_size_bytes,
            redacted_fields: row.redacted_fields,
            reason: row.reason,
            created_by: row.created_by,
            created_at: row.created_at,
        }
    }
}

#[derive(FromRow)]
struct RedactionReplayRow {
    id: String,
    #[sqlx(try_from = "String")]
    target_kind: RedactionTargetKind,
    document_id: Option<String>,
    document_version: Option<i32>,
    check_id: Option<String>,
    evidence_revision_digest: Option<String>,
    original_digest: String,
    redacted_digest: String,
    redacted_file_name: Option<String>,
    redacted_content_type: Option<String>,
    redacted_size_bytes: Option<i64>,
    redacted_fields: Vec<String>,
    reason: String,
    #[sqlx(json)]
    created_by: PersonRef,
    created_at: DateTime<Utc>,
    request_digest: Vec<u8>,
}

impl From<RedactionReplayRow> for RedactionRecord {
    fn from(row: RedactionReplayRow) -> Self {
        Self {
            id: row.id,
            target_kind: row.target_kind,
            document_id: row.document_id,
            document_version: row.document_version,
            check_id: row.check_id,
            evidence_revision_digest: row.evidence_revision_digest,
            original_digest: row.original_digest,
            redacted_digest: row.redacted_digest,
            redacted_file_name: row.redacted_file_name,
            redacted_content_type: row.redacted_content_type,
            redacted_size_bytes: row.redacted_size_bytes,
            redacted_fields: row.redacted_fields,
            reason: row.reason,
            created_by: row.created_by,
            created_at: row.created_at,
        }
    }
}

const REDACTION_COLUMNS: &str = concat!(
    "r.id::text AS id, r.target_kind, r.document_id::text AS document_id, r.document_version,
     r.check_id, r.evidence_revision_digest, r.original_digest, r.redacted_digest,
     r.redacted_file_name, r.redacted_content_type, r.redacted_size_bytes,
     r.redacted_fields, r.reason, ",
    person_sql!("r.workspace_id", "r.created_by_member_id"),
    " AS created_by, r.created_at"
);

#[derive(FromRow)]
struct DocVersionMeta {
    content_digest: String,
    file_name: String,
    content_type: String,
    tombstoned_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct DownloadRedactionRow {
    original_digest: String,
    redacted_digest: String,
    redacted_content_digest: String,
    redacted_file_name: String,
    redacted_content_type: String,
    tombstoned_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct ResolvedDocRow {
    id: String,
    original_digest: String,
    redacted_digest: String,
    redacted_content_digest: String,
    redacted_file_name: String,
    redacted_content_type: String,
    redacted_size_bytes: i64,
    redacted_fields: Vec<String>,
    reason: String,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ResolvedCheckRow {
    id: String,
    original_digest: String,
    redacted_digest: String,
    #[sqlx(json)]
    redacted_payload: Value,
    redacted_fields: Vec<String>,
    reason: String,
    created_at: DateTime<Utc>,
}

/// Wraps [`evidence_documents::attachment`] with explicit redaction provenance headers.
pub fn redacted_attachment(
    content_type: &str,
    file_name: &str,
    bytes: Vec<u8>,
    original_digest: &str,
    redacted_digest: &str,
) -> Response {
    let mut response = evidence_documents::attachment(content_type, file_name, bytes);
    let headers = response.headers_mut();
    headers.insert(HEADER_CONTENT_REDACTED, HeaderValue::from_static("true"));
    if let Ok(value) = HeaderValue::from_str(original_digest) {
        headers.insert(HEADER_ORIGINAL_DIGEST, value);
    }
    if let Ok(value) = HeaderValue::from_str(redacted_digest) {
        headers.insert(HEADER_REDACTED_DIGEST, value);
    }
    response
}

/// Resolves the bound (or latest active) non-tombstoned redacted derivative for a document version.
pub(crate) async fn resolve_document_redaction(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
    document_version: i32,
    bound_redaction_id: Option<i64>,
) -> Result<Option<ResolvedDocumentRedaction>, AppError> {
    let row: Option<ResolvedDocRow> = if let Some(redaction_id) = bound_redaction_id {
        sqlx::query_as(
            "SELECT id::text AS id, original_digest, redacted_digest,
                    redacted_content_digest, redacted_file_name, redacted_content_type,
                    redacted_size_bytes, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND id = $2
               AND target_kind = 'document_version'
               AND document_id = $3
               AND document_version = $4
               AND tombstoned_at IS NULL",
        )
        .bind(workspace_id)
        .bind(redaction_id)
        .bind(document_id)
        .bind(document_version)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    } else {
        sqlx::query_as(
            "SELECT id::text AS id, original_digest, redacted_digest,
                    redacted_content_digest, redacted_file_name, redacted_content_type,
                    redacted_size_bytes, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND target_kind = 'document_version'
               AND document_id = $2
               AND document_version = $3
               AND tombstoned_at IS NULL
             ORDER BY evidence_redactions.id DESC
             LIMIT 1",
        )
        .bind(workspace_id)
        .bind(document_id)
        .bind(document_version)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    };
    Ok(row.map(|row| ResolvedDocumentRedaction {
        summary: RedactionSummary {
            id: row.id,
            original_digest: row.original_digest,
            redacted_digest: row.redacted_digest,
            redacted_fields: row.redacted_fields,
            reason: row.reason,
            created_at: row.created_at,
        },
        content_digest: row.redacted_content_digest,
        file_name: row.redacted_file_name,
        content_type: row.redacted_content_type,
        size_bytes: row.redacted_size_bytes,
    }))
}

/// Resolves the bound (or latest active) non-tombstoned redacted derivative for a check receipt.
pub(crate) async fn resolve_check_redaction(
    connection: &mut PgConnection,
    workspace_id: &str,
    check_id: &str,
    evidence_revision_digest: &str,
    bound_redaction_id: Option<i64>,
) -> Result<Option<ResolvedCheckRedaction>, AppError> {
    let row: Option<ResolvedCheckRow> = if let Some(redaction_id) = bound_redaction_id {
        sqlx::query_as(
            "SELECT id::text AS id, original_digest, redacted_digest,
                    redacted_payload, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND id = $2
               AND target_kind = 'check_receipt'
               AND check_id = $3
               AND evidence_revision_digest = $4
               AND tombstoned_at IS NULL",
        )
        .bind(workspace_id)
        .bind(redaction_id)
        .bind(check_id)
        .bind(evidence_revision_digest)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    } else {
        sqlx::query_as(
            "SELECT id::text AS id, original_digest, redacted_digest,
                    redacted_payload, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND target_kind = 'check_receipt'
               AND check_id = $2
               AND evidence_revision_digest = $3
               AND tombstoned_at IS NULL
             ORDER BY evidence_redactions.id DESC
             LIMIT 1",
        )
        .bind(workspace_id)
        .bind(check_id)
        .bind(evidence_revision_digest)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    };
    Ok(row.map(|row| {
        let mut payload = row.redacted_payload;
        payload.sort_all_objects();
        ResolvedCheckRedaction {
            summary: RedactionSummary {
                id: row.id,
                original_digest: row.original_digest,
                redacted_digest: row.redacted_digest,
                redacted_fields: row.redacted_fields,
                reason: row.reason,
                created_at: row.created_at,
            },
            payload,
        }
    }))
}

#[utoipa::path(
    get,
    path = "/api/documents/{id}/versions/{version}/redactions",
    operation_id = "listDocumentVersionRedactions",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 active immutable redacted derivatives for this document version, newest first", body = DocumentRedactionListResponse),
        (status = 400, description = "Invalid document ID, version, or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot list document redactions", body = ApiError),
        (status = 404, description = "Document version not found in this workspace", body = ApiError),
        (status = 500, description = "Redactions could not be read", body = ApiError)
    )
)]
pub async fn list_document_redactions(
    State(state): State<AppState>,
    Path((id, version)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<RedactionListQuery>, QueryRejection>,
) -> Result<Json<DocumentRedactionListResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let document_id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let original_hex: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
    )
    .bind(&member.workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    let mut rows: Vec<RedactionRow> = sqlx::query_as(&format!(
        "SELECT {REDACTION_COLUMNS}
         FROM evidence_redactions r
         WHERE r.workspace_id = $1
           AND r.target_kind = 'document_version'
           AND r.document_id = $2
           AND r.document_version = $3
           AND r.tombstoned_at IS NULL
           AND ($4::bigint IS NULL OR r.id < $4)
         ORDER BY r.id DESC
         LIMIT $5"
    ))
    .bind(&member.workspace_id)
    .bind(document_id)
    .bind(version)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };

    let mut redactions: Vec<RedactionRecord> = rows.into_iter().map(Into::into).collect();
    people::as_seen_by(member.role, &mut redactions);
    Ok(Json(DocumentRedactionListResponse {
        access: member,
        original_digest: format!("{DIGEST_PREFIX}{original_hex}"),
        redactions,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/documents/{id}/versions/{version}/redactions",
    operation_id = "createDocumentVersionFileRedaction",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number"),
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this redaction"),
        ("fileName" = String, Query, description = "Redacted derivative file name"),
        ("sha256" = String, Query, description = "SHA-256 of the redacted bytes prefixed with sha256:"),
        ("redactedFields" = String, Query, description = "Comma-separated list of non-empty field names removed"),
        ("reason" = String, Query, description = "Reason for creating this redacted derivative")
    ),
    request_body(content = Vec<u8>, description = "Redacted derivative file bytes. Verified against the document allow-list and magic bytes.", content_type = "application/octet-stream"),
    responses(
        (status = 201, description = "Immutable redacted derivative stored without altering the original", body = RedactionResponse),
        (status = 200, description = "Idempotent replay for the same requestId", body = RedactionResponse),
        (status = 400, description = "Invalid metadata, empty file, or declared SHA-256 mismatch", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Document version not found in this workspace", body = ApiError),
        (status = 409, description = "Original is tombstoned, bytes are unchanged from original, or requestId conflicts", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not allowed or bytes do not match extension", body = ApiError),
        (status = 500, description = "Redacted derivative could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn create_document_file_redaction(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path((id, version)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<UploadDocumentRedactionQuery>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<RedactionResponse>), AppError> {
    let document_id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let Query(input) = query.map_err(|_| invalid())?;

    // Phase 1: Authorize, check early requestId replay before any refusal, and verify version
    // existence without holding a DB connection during streaming.
    let (mut tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let declared_hex = parse_sha256_prefixed(&input.sha256)?;
    let redacted_fields = parse_redacted_fields_csv(&input.redacted_fields)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "document_file_redaction",
        &json!({
            "documentId": document_id,
            "version": version,
            "sha256": &declared_hex,
            "fileName": input.file_name.trim(),
            "redactedFields": &redacted_fields,
            "reason": &reason,
        }),
    );

    if let Some(existing) = load_redaction_by_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    }

    let version_meta =
        load_doc_version(&mut tx, &member.workspace_id, document_id, version).await?;
    if version_meta.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    tx.commit().await.map_err(database_unavailable)?;

    let store = evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits);
    let bytes = evidence_documents::read_limited(body, limits.max_bytes()).await?;
    let verified = evidence_documents::verify_import_file(&limits, &input.file_name, &bytes)
        .map_err(map_import_file_error)?;

    if let Some(declared_media) = declared_content_type(&headers)
        && declared_media != "application/octet-stream"
        && declared_media != verified.content_type
    {
        return Err(AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        ));
    }
    if verified.digest != declared_hex {
        return Err(errors::invalid_code(ErrorCode::DocumentHashMismatch));
    }

    // Phase 2: Re-check session, requestId replay, and version state inside write transaction.
    let (mut tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if let Some(existing) = load_redaction_by_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    }

    let version_meta =
        load_doc_version_for_share(&mut tx, &member.workspace_id, document_id, version).await?;
    if version_meta.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    if verified.digest == version_meta.content_digest {
        return Err(conflict(ErrorCode::RedactionUnchanged));
    }

    let original_digest = format!("{DIGEST_PREFIX}{}", version_meta.content_digest);
    let redacted_digest = format!("{DIGEST_PREFIX}{}", verified.digest);
    let size_bytes = i64::try_from(bytes.len()).map_err(|_| invalid())?;

    let mut wrote_object = false;
    let outcome: Result<(StatusCode, RedactionRecord), AppError> = async {
        evidence_documents::lock_evidence_object_shared(&mut tx, &verified.digest).await?;
        let stored_digest = store.write(bytes.to_vec()).await.map_err(|_| {
            tracing::error!("Redacted evidence document bytes could not be stored");
            AppError::internal(ErrorCode::DocumentUnavailable)
        })?;
        if stored_digest != verified.digest {
            return Err(AppError::internal(ErrorCode::DocumentUnavailable));
        }
        wrote_object = true;

        if let Some(inserted) = insert_document_redaction(
            &mut tx,
            &member,
            document_id,
            version,
            &original_digest,
            &redacted_digest,
            &verified.digest,
            &verified.file_name,
            &verified.content_type,
            size_bytes,
            &redacted_fields,
            &reason,
            &input.request_id,
            request_digest.as_slice(),
        )
        .await?
        {
            Ok((StatusCode::CREATED, inserted))
        } else {
            let existing = load_redaction_by_request(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                &input.request_id,
            )
            .await?
            .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
            if existing.request_digest.as_slice() != request_digest.as_slice() {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            Ok((StatusCode::OK, existing.into()))
        }
    }
    .await;

    let (status, mut redaction) = match outcome {
        Ok(result) => result,
        Err(error) => {
            let _ = tx.rollback().await;
            if wrote_object {
                evidence_documents::discard_unreferenced_object(
                    &state.pool,
                    store,
                    &verified.digest,
                )
                .await;
            }
            return Err(error);
        }
    };

    if let Err(error) = tx.commit().await.map_err(database_unavailable) {
        if wrote_object {
            evidence_documents::discard_unreferenced_object(&state.pool, store, &verified.digest)
                .await;
        }
        return Err(error);
    }

    people::as_seen_by(member.role, [&mut redaction]);
    Ok((
        status,
        Json(RedactionResponse {
            access: member,
            redaction,
        }),
    ))
}

/// Reads a document version's stored bytes off-transaction and maps a missing blob to
/// `409 evidence_tombstoned` when the row was concurrently tombstoned after Phase 1, while
/// preserving `500 document_unavailable` for live rows whose blob is genuinely absent.
#[doc(hidden)]
pub async fn read_stored_or_tombstoned(
    pool: &sqlx::PgPool,
    store: &evidence_store::EvidenceStore,
    workspace_id: &str,
    document_id: i64,
    version: i32,
    content_digest: &str,
) -> Result<Vec<u8>, AppError> {
    match evidence_documents::read_stored(store, content_digest).await {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            let tombstoned: bool = sqlx::query_scalar(
                "SELECT tombstoned_at IS NOT NULL
                 FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
            )
            .bind(workspace_id)
            .bind(document_id)
            .bind(version)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
            if tombstoned {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            Err(err)
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/documents/{id}/versions/{version}/redactions/text",
    operation_id = "createDocumentVersionTextRedaction",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number")
    ),
    request_body = CreateTextDocumentRedactionRequest,
    responses(
        (status = 201, description = "Server-side redacted text/CSV derivative stored without altering the original", body = RedactionResponse),
        (status = 200, description = "Idempotent replay for the same requestId", body = RedactionResponse),
        (status = 400, description = "Invalid request fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Document version not found in this workspace", body = ApiError),
        (status = 409, description = "Original is tombstoned, no terms matched original text, or requestId conflicts", body = ApiError),
        (status = 413, description = "Redacted text exceeds the workspace document size limit", body = ApiError),
        (status = 415, description = "Only text/plain and text/csv originals support server-side text redaction", body = ApiError),
        (status = 500, description = "Redacted derivative could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn create_document_text_redaction(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path((id, version)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CreateTextDocumentRedactionRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RedactionResponse>), AppError> {
    let document_id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let Json(input) = payload.map_err(|_| invalid())?;

    // Phase 1: Authorize and inspect version metadata without holding a DB connection or row locks
    // across disk I/O and CPU-bound redaction.
    let (mut tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let redacted_fields = normalize_redacted_fields(&input.redacted_fields)?;
    let redact_terms = normalize_redact_terms(&input.redact_terms)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "document_text_redaction",
        &json!({
            "documentId": document_id,
            "version": version,
            "redactedFields": &redacted_fields,
            "redactTerms": &redact_terms,
            "reason": &reason,
        }),
    );

    if let Some(existing) = load_redaction_by_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    }

    let version_meta =
        load_doc_version(&mut tx, &member.workspace_id, document_id, version).await?;
    if version_meta.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    if version_meta.content_type != "text/plain" && version_meta.content_type != "text/csv" {
        return Err(AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        ));
    }
    tx.commit().await.map_err(database_unavailable)?;

    let store = evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits);
    let original_bytes = read_stored_or_tombstoned(
        &state.pool,
        store,
        &member.workspace_id,
        document_id,
        version,
        &version_meta.content_digest,
    )
    .await?;
    let redacted_file_name =
        redacted_text_file_name(&version_meta.file_name, &version_meta.content_type);
    let is_csv = version_meta.content_type == "text/csv";
    let original_content_digest = version_meta.content_digest.clone();
    let max_bytes = limits.max_bytes();

    // Offload UTF-8 decoding, linear-time redaction, and SHA-256 verification off the Tokio runtime.
    let (redacted_bytes, verified) = tokio::task::spawn_blocking(move || {
        let original_text = std::str::from_utf8(&original_bytes)
            .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))?;
        let (redacted_text, changed) = if is_csv {
            redact_csv_terms_bounded(original_text, &redact_terms, max_bytes)?
        } else {
            replace_case_insensitive_terms_bounded(original_text, &redact_terms, max_bytes)?
        };
        if !changed {
            return Err(conflict(ErrorCode::RedactionUnchanged));
        }
        let redacted_bytes = redacted_text.into_bytes();
        let verified =
            evidence_documents::verify_import_file(&limits, &redacted_file_name, &redacted_bytes)
                .map_err(map_import_file_error)?;
        if verified.digest == original_content_digest {
            return Err(conflict(ErrorCode::RedactionUnchanged));
        }
        Ok::<_, AppError>((redacted_bytes, verified))
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))??;

    // Phase 2: Re-verify session, check requestId replay, and lock the original version FOR SHARE.
    let (mut tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if let Some(existing) = load_redaction_by_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    }

    let version_meta =
        load_doc_version_for_share(&mut tx, &member.workspace_id, document_id, version).await?;
    if version_meta.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    if verified.digest == version_meta.content_digest {
        return Err(conflict(ErrorCode::RedactionUnchanged));
    }

    let original_digest = format!("{DIGEST_PREFIX}{}", version_meta.content_digest);
    let redacted_digest = format!("{DIGEST_PREFIX}{}", verified.digest);
    let size_bytes = i64::try_from(redacted_bytes.len()).map_err(|_| invalid())?;

    let mut wrote_object = false;
    let outcome: Result<(StatusCode, RedactionRecord), AppError> = async {
        evidence_documents::lock_evidence_object_shared(&mut tx, &verified.digest).await?;
        let stored_digest = store.write(redacted_bytes).await.map_err(|_| {
            tracing::error!("Redacted text document bytes could not be stored");
            AppError::internal(ErrorCode::DocumentUnavailable)
        })?;
        if stored_digest != verified.digest {
            return Err(AppError::internal(ErrorCode::DocumentUnavailable));
        }
        wrote_object = true;

        if let Some(inserted) = insert_document_redaction(
            &mut tx,
            &member,
            document_id,
            version,
            &original_digest,
            &redacted_digest,
            &verified.digest,
            &verified.file_name,
            &verified.content_type,
            size_bytes,
            &redacted_fields,
            &reason,
            &input.request_id,
            request_digest.as_slice(),
        )
        .await?
        {
            Ok((StatusCode::CREATED, inserted))
        } else {
            let existing = load_redaction_by_request(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                &input.request_id,
            )
            .await?
            .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
            if existing.request_digest.as_slice() != request_digest.as_slice() {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            Ok((StatusCode::OK, existing.into()))
        }
    }
    .await;

    let (status, mut redaction) = match outcome {
        Ok(result) => result,
        Err(error) => {
            let _ = tx.rollback().await;
            if wrote_object {
                evidence_documents::discard_unreferenced_object(
                    &state.pool,
                    store,
                    &verified.digest,
                )
                .await;
            }
            return Err(error);
        }
    };

    if let Err(error) = tx.commit().await.map_err(database_unavailable) {
        if wrote_object {
            evidence_documents::discard_unreferenced_object(&state.pool, store, &verified.digest)
                .await;
        }
        return Err(error);
    }

    people::as_seen_by(member.role, [&mut redaction]);
    Ok((
        status,
        Json(RedactionResponse {
            access: member,
            redaction,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/documents/{id}/versions/{version}/redactions/{redaction_id}/download",
    operation_id = "downloadDocumentVersionRedaction",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number"),
        ("redaction_id" = String, Path, description = "Redaction derivative ID")
    ),
    responses(
        (status = 200, description = "Redacted derivative bytes as an attachment with redaction provenance headers", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid ID or version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot download document redactions", body = ApiError),
        (status = 404, description = "Redacted derivative not found in this workspace", body = ApiError),
        (status = 409, description = "Redacted derivative was tombstoned under retention or DSR erasure", body = ApiError),
        (status = 500, description = "Stored redacted bytes are unavailable", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download_document_redaction(
    State(state): State<AppState>,
    Path((id, version, redaction_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) =
        evidence_documents::documents_operator(&state, &headers, Some(&id)).await?;
    let document_id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let redaction_id = positive_id(&redaction_id)?;

    let row: DownloadRedactionRow = sqlx::query_as(
        "SELECT original_digest, redacted_digest, redacted_content_digest,
                redacted_file_name, redacted_content_type, tombstoned_at
         FROM evidence_redactions
         WHERE workspace_id = $1
           AND id = $2
           AND target_kind = 'document_version'
           AND document_id = $3
           AND document_version = $4",
    )
    .bind(&member.workspace_id)
    .bind(redaction_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    if row.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let store = evidence_documents::storage(&state)?;
    let bytes = evidence_documents::read_stored(store, &row.redacted_content_digest).await?;
    evidence_documents::record_download(&mut tx, &member, document_id, version).await?;
    tx.commit().await.map_err(database_unavailable)?;

    Ok(redacted_attachment(
        &row.redacted_content_type,
        &row.redacted_file_name,
        bytes,
        &row.original_digest,
        &row.redacted_digest,
    ))
}

#[utoipa::path(
    get,
    path = "/api/checks/{id}/revisions/{digest}/redactions",
    operation_id = "listCheckRevisionRedactions",
    params(
        ("id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Original evidence revision digest (sha256:...)"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 active immutable redacted derivatives for this check revision, newest first", body = CheckRedactionListResponse),
        (status = 400, description = "Invalid digest or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot list check redactions", body = ApiError),
        (status = 404, description = "Check revision not found in this workspace", body = ApiError),
        (status = 500, description = "Redactions could not be read", body = ApiError)
    )
)]
pub async fn list_check_redactions(
    State(state): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<RedactionListQuery>, QueryRejection>,
) -> Result<Json<CheckRedactionListResponse>, AppError> {
    if !check_review::valid_revision(&digest) || id.is_empty() || id.contains('\0') {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;

    let receipt_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM review_evidence_receipts
             WHERE workspace_id = $1 AND check_id = $2 AND evidence_revision_digest = $3
         )",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if !receipt_exists {
        let revision = check_review::evidence_revision(&state, &mut tx, &member, &id).await?;
        if revision.digest != digest {
            return Err(not_found());
        }
    }

    let mut rows: Vec<RedactionRow> = sqlx::query_as(&format!(
        "SELECT {REDACTION_COLUMNS}
         FROM evidence_redactions r
         WHERE r.workspace_id = $1
           AND r.target_kind = 'check_receipt'
           AND r.check_id = $2
           AND r.evidence_revision_digest = $3
           AND r.tombstoned_at IS NULL
           AND ($4::bigint IS NULL OR r.id < $4)
         ORDER BY r.id DESC
         LIMIT $5"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };

    let mut redactions: Vec<RedactionRecord> = rows.into_iter().map(Into::into).collect();
    people::as_seen_by(member.role, &mut redactions);
    Ok(Json(CheckRedactionListResponse {
        access: member,
        original_digest: digest,
        redactions,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/revisions/{digest}/redactions",
    operation_id = "createCheckRevisionRedaction",
    params(
        ("id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Original evidence revision digest (sha256:...)")
    ),
    request_body = CreateCheckRedactionRequest,
    responses(
        (status = 201, description = "Immutable redacted check receipt stored without altering the original receipt", body = RedactionResponse),
        (status = 200, description = "Idempotent replay for the same requestId", body = RedactionResponse),
        (status = 400, description = "Invalid request fields or digest", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Check revision not found in this workspace", body = ApiError),
        (status = 409, description = "Original receipt is tombstoned, requested fields produced no change, or requestId conflicts", body = ApiError),
        (status = 500, description = "Redacted derivative could not be stored", body = ApiError)
    )
)]
pub async fn create_check_redaction(
    State(state): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CreateCheckRedactionRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RedactionResponse>), AppError> {
    if !check_review::valid_revision(&digest) || id.is_empty() || id.contains('\0') {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let redacted_fields = normalize_redacted_fields(&input.redacted_fields)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "check_receipt_redaction",
        &json!({
            "checkId": &id,
            "digest": &digest,
            "redactedFields": &redacted_fields,
            "reason": &reason,
        }),
    );

    if let Some(existing) = load_redaction_by_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    }

    // Follow the canonical evidence-retention lock order (L2(S, CR) -> checks FOR SHARE)
    // documented in `evidence_retention::engine` before reading or saving the receipt so
    // retention runs and DSR erasure cannot tombstone the check while a redaction is created.
    super::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        EvidenceRetentionClass::ConnectorReceipts,
    )
    .await
    .map_err(database_unavailable)?;

    let check_tombstoned: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT tombstoned_at
         FROM checks
         WHERE workspace_id = $1 AND id = $2
         FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some(tombstoned_at) = check_tombstoned else {
        return Err(not_found());
    };
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let evidence = match reviews::receipt(&mut tx, &member, &id, &digest).await {
        Ok(receipt) => receipt.evidence,
        Err(reviews::Error::Tombstoned) => return Err(conflict(ErrorCode::EvidenceTombstoned)),
        Err(reviews::Error::NotFound) => {
            let revision = check_review::evidence_revision(&state, &mut tx, &member, &id).await?;
            if revision.digest != digest {
                return Err(not_found());
            }
            reviews::save_receipt(
                &mut tx,
                &member,
                &id,
                &digest,
                &revision.evidence,
                revision.capture_digest(),
            )
            .await
            .map_err(|error| match error {
                reviews::Error::Tombstoned => conflict(ErrorCode::EvidenceTombstoned),
                reviews::Error::NotFound => not_found(),
                _ => AppError::internal(ErrorCode::EvidenceUnavailable),
            })?;
            revision.evidence
        }
        Err(_) => return Err(AppError::internal(ErrorCode::EvidenceUnavailable)),
    };

    let (redacted_payload, changed) = redact_check_payload(&evidence, &redacted_fields);
    let redacted_digest = canonical_sha256_prefixed(&redacted_payload);
    if !changed || redacted_digest == digest {
        return Err(conflict(ErrorCode::RedactionUnchanged));
    }

    let inserted: Option<RedactionRow> = sqlx::query_as(&format!(
        "INSERT INTO evidence_redactions (
             workspace_id, target_kind, check_id, evidence_revision_digest,
             original_digest, redacted_digest, redacted_payload,
             redacted_fields, reason, created_by_member_id, request_id, request_digest
         )
         VALUES ($1, 'check_receipt', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id::text AS id, target_kind, document_id::text AS document_id,
                   document_version, check_id, evidence_revision_digest,
                   original_digest, redacted_digest, redacted_file_name,
                   redacted_content_type, redacted_size_bytes, redacted_fields, reason,
                   {person} AS created_by, created_at",
        person = person_sql!(
            "evidence_redactions.workspace_id",
            "evidence_redactions.created_by_member_id"
        ),
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .bind(&digest)
    .bind(&redacted_digest)
    .bind(sqlx::types::Json(&redacted_payload))
    .bind(&redacted_fields)
    .bind(&reason)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(request_digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;

    let Some(inserted) = inserted else {
        let existing = load_redaction_by_request(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &input.request_id,
        )
        .await?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    };

    let mut redaction: RedactionRecord = inserted.into();
    record_lifecycle_event(
        &mut tx,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_EVIDENCE_REDACTED,
            evidence_class: Some(EvidenceRetentionClass::ConnectorReceipts),
            target_kind: Some(TARGET_CHECK_RECEIPT),
            target_ref: Some(&id),
            reason: Some(&reason),
            audit_engagement_id: None,
            metadata: json!({
                "redactionId": redaction.id,
                "checkId": id,
                "originalDigest": redaction.original_digest,
                "redactedDigest": redaction.redacted_digest,
                "redactedFields": redaction.redacted_fields,
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    tx.commit().await.map_err(database_unavailable)?;
    people::as_seen_by(member.role, [&mut redaction]);
    Ok((
        StatusCode::CREATED,
        Json(RedactionResponse {
            access: member,
            redaction,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn insert_document_redaction(
    connection: &mut PgConnection,
    member: &crate::access::Member,
    document_id: i64,
    version: i32,
    original_digest: &str,
    redacted_digest: &str,
    redacted_content_digest: &str,
    redacted_file_name: &str,
    redacted_content_type: &str,
    redacted_size_bytes: i64,
    redacted_fields: &[String],
    reason: &str,
    request_id: &str,
    request_digest: &[u8],
) -> Result<Option<RedactionRecord>, AppError> {
    let inserted: Option<RedactionRow> = sqlx::query_as(&format!(
        "INSERT INTO evidence_redactions (
             workspace_id, target_kind, document_id, document_version,
             original_digest, redacted_digest, redacted_content_digest,
             redacted_file_name, redacted_content_type, redacted_size_bytes,
             redacted_fields, reason, created_by_member_id, request_id, request_digest
         )
         VALUES ($1, 'document_version', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id::text AS id, target_kind, document_id::text AS document_id,
                   document_version, check_id, evidence_revision_digest,
                   original_digest, redacted_digest, redacted_file_name,
                   redacted_content_type, redacted_size_bytes, redacted_fields, reason,
                   {person} AS created_by, created_at",
        person = person_sql!(
            "evidence_redactions.workspace_id",
            "evidence_redactions.created_by_member_id"
        ),
    ))
    .bind(&member.workspace_id)
    .bind(document_id)
    .bind(version)
    .bind(original_digest)
    .bind(redacted_digest)
    .bind(redacted_content_digest)
    .bind(redacted_file_name)
    .bind(redacted_content_type)
    .bind(redacted_size_bytes)
    .bind(redacted_fields)
    .bind(reason)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(request_digest)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_input)?;

    let Some(inserted) = inserted else {
        return Ok(None);
    };

    let redaction: RedactionRecord = inserted.into();
    let target_ref = format!("{document_id}:v{version}");
    record_lifecycle_event(
        connection,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_EVIDENCE_REDACTED,
            evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
            target_kind: Some(TARGET_DOCUMENT_VERSION),
            target_ref: Some(&target_ref),
            reason: Some(reason),
            audit_engagement_id: None,
            metadata: json!({
                "redactionId": redaction.id,
                "documentId": document_id.to_string(),
                "version": version,
                "originalDigest": redaction.original_digest,
                "redactedDigest": redaction.redacted_digest,
                "redactedFields": redaction.redacted_fields,
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    Ok(Some(redaction))
}

async fn load_doc_version(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
    version: i32,
) -> Result<DocVersionMeta, AppError> {
    sqlx::query_as(
        "SELECT content_digest, file_name, content_type, tombstoned_at
         FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
    )
    .bind(workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

async fn load_doc_version_for_share(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
    version: i32,
) -> Result<DocVersionMeta, AppError> {
    sqlx::query_as(
        "SELECT content_digest, file_name, content_type, tombstoned_at
         FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3
         FOR SHARE",
    )
    .bind(workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

async fn load_redaction_by_request(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<Option<RedactionReplayRow>, AppError> {
    sqlx::query_as(&format!(
        "SELECT {REDACTION_COLUMNS}, r.request_digest
         FROM evidence_redactions r
         WHERE r.workspace_id = $1 AND r.created_by_member_id = $2 AND r.request_id = $3"
    ))
    .bind(workspace_id)
    .bind(member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

fn parse_sha256_prefixed(raw: &str) -> Result<String, AppError> {
    let hex = raw.strip_prefix(DIGEST_PREFIX).ok_or_else(invalid)?;
    evidence_store::validate_digest(hex).map_err(|_| invalid())?;
    Ok(hex.to_owned())
}

fn declared_content_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
}

fn map_import_file_error(error: ImportFileError) -> AppError {
    match error {
        ImportFileError::Empty => errors::invalid_code(ErrorCode::DocumentEmpty),
        ImportFileError::TooLarge => AppError::payload_too_large(ErrorCode::DocumentTooLarge),
        ImportFileError::UnsafeFileName => invalid(),
        ImportFileError::UnsupportedType => AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        ),
    }
}

fn non_empty_single_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_redacted_fields_csv(raw: &str) -> Result<Vec<String>, AppError> {
    let items: Vec<String> = raw.split(',').map(str::to_owned).collect();
    normalize_redacted_fields(&items)
}

fn normalize_redacted_fields(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.is_empty() {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::new();
    for item in raw {
        let field = non_empty_single_line(item).ok_or_else(invalid)?;
        if seen.insert(field.clone()) {
            normalized.push(field);
        }
    }
    if normalized.is_empty() {
        return Err(invalid());
    }
    Ok(normalized)
}

fn normalize_redact_terms(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.is_empty() {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::new();
    for item in raw {
        let term = non_empty_single_line(item).ok_or_else(invalid)?;
        let key = term.to_lowercase();
        if seen.insert(key) {
            normalized.push(term);
        }
    }
    if normalized.is_empty() {
        return Err(invalid());
    }
    Ok(normalized)
}

fn redacted_text_file_name(original: &str, content_type: &str) -> String {
    let default_ext = if content_type == "text/csv" {
        "csv"
    } else {
        "txt"
    };
    let (stem, ext) = match original.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty()
                && (ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("csv")) =>
        {
            (stem, ext)
        }
        _ => (original.trim(), default_ext),
    };
    let suffix = format!("-redacted.{ext}");
    let max_stem_chars = FILE_NAME_LIMIT.saturating_sub(suffix.chars().count());
    let truncated_stem: String = stem.chars().take(max_stem_chars).collect();
    if truncated_stem.is_empty() {
        format!("redacted.{ext}")
    } else {
        format!("{truncated_stem}{suffix}")
    }
}

/// Deterministically clones a check evidence JSON object, replaces every matched field selector
/// with `"[REDACTED]"` while preserving root `id`, `status`, `rule`, and `checkedAt`, and sorts
/// all object keys canonically.
///
/// Returns `(canonical_redacted_value, changed)`.
pub fn redact_check_payload(evidence: &Value, fields: &[String]) -> (Value, bool) {
    let mut redacted = evidence.clone();
    let mut changed = false;

    for field in fields {
        if field.contains('.') {
            let segments: Vec<&str> = field
                .split('.')
                .map(|seg| seg.trim().trim_end_matches("[]"))
                .filter(|seg| !seg.is_empty())
                .collect();
            if !segments.is_empty() && redact_by_path(&mut redacted, &segments, 0) {
                changed = true;
            }
        } else if redact_by_key_recursive(&mut redacted, field, 0) {
            changed = true;
        }
    }

    redacted.sort_all_objects();
    (redacted, changed)
}

fn is_protected_root_field(key: &str, depth: usize) -> bool {
    depth == 0 && PROTECTED_CHECK_FIELDS.contains(&key)
}

fn redact_by_path(node: &mut Value, segments: &[&str], depth: usize) -> bool {
    let Some((&first, rest)) = segments.split_first() else {
        return false;
    };
    match node {
        Value::Object(map) => {
            if rest.is_empty() {
                if is_protected_root_field(first, depth) {
                    return false;
                }
                if let Some(slot) = map.get_mut(first) {
                    let already_masked = slot
                        .as_str()
                        .is_some_and(|text| text == REDACTED_PLACEHOLDER);
                    *slot = Value::String(REDACTED_PLACEHOLDER.to_owned());
                    return !already_masked;
                }
                false
            } else if let Some(child) = map.get_mut(first) {
                redact_by_path(child, rest, depth + 1)
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if redact_by_path(item, segments, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

fn redact_by_key_recursive(node: &mut Value, key: &str, depth: usize) -> bool {
    match node {
        Value::Object(map) => {
            let mut changed = false;
            for (k, value) in map.iter_mut() {
                if k == key && !is_protected_root_field(k, depth) && k != "id" {
                    let already_masked = value
                        .as_str()
                        .is_some_and(|text| text == REDACTED_PLACEHOLDER);
                    *value = Value::String(REDACTED_PLACEHOLDER.to_owned());
                    if !already_masked {
                        changed = true;
                    }
                } else if redact_by_key_recursive(value, key, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if redact_by_key_recursive(item, key, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

/// Single-pass left-to-right case-insensitive literal replacement of every term in `terms`
/// with `"[REDACTED]"`, testing terms longest-first at each position without re-scanning
/// emitted placeholders.
pub fn replace_case_insensitive_terms(input: &str, terms: &[String]) -> (String, bool) {
    replace_case_insensitive_terms_bounded(input, terms, usize::MAX)
        .unwrap_or_else(|_| (input.to_owned(), false))
}

#[derive(Default)]
struct AcNode {
    next: Vec<(u8, usize)>,
    fail: usize,
    pattern_len: usize,
    dict_link: usize,
    outputs: Vec<usize>,
}

fn find_child(edges: &[(u8, usize)], byte: u8) -> Option<usize> {
    edges
        .binary_search_by_key(&byte, |&(b, _)| b)
        .ok()
        .map(|idx| edges[idx].1)
}

struct LeftmostLongestMatcher {
    root_next: [usize; 256],
    nodes: Vec<AcNode>,
    max_pattern_bytes: usize,
}

impl LeftmostLongestMatcher {
    fn build(terms: &[String]) -> Option<Self> {
        let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();
        for term in terms {
            let lowered: String = term.chars().flat_map(char::to_lowercase).collect();
            if !lowered.is_empty() {
                patterns.insert(lowered.into_bytes());
            }
        }
        if patterns.is_empty() {
            return None;
        }

        let mut nodes = vec![AcNode::default()];
        let mut root_next = [0usize; 256];
        let mut max_pattern_bytes = 0usize;

        for pattern in &patterns {
            max_pattern_bytes = max_pattern_bytes.max(pattern.len());
            let mut state = 0usize;
            for &byte in pattern {
                let next_state = match nodes[state].next.binary_search_by_key(&byte, |&(b, _)| b) {
                    Ok(idx) => nodes[state].next[idx].1,
                    Err(insert_at) => {
                        let child = nodes.len();
                        nodes.push(AcNode::default());
                        nodes[state].next.insert(insert_at, (byte, child));
                        if state == 0 {
                            root_next[byte as usize] = child;
                        }
                        child
                    }
                };
                state = next_state;
            }
            nodes[state].pattern_len = pattern.len();
        }

        let mut queue = VecDeque::new();
        for i in 0..nodes[0].next.len() {
            let child = nodes[0].next[i].1;
            nodes[child].fail = 0;
            nodes[child].dict_link = 0;
            if nodes[child].pattern_len > 0 {
                let len = nodes[child].pattern_len;
                nodes[child].outputs.push(len);
            }
            queue.push_back(child);
        }

        while let Some(u) = queue.pop_front() {
            let edge_count = nodes[u].next.len();
            for i in 0..edge_count {
                let (byte, child) = nodes[u].next[i];
                let mut f = nodes[u].fail;
                while f != 0 && find_child(&nodes[f].next, byte).is_none() {
                    f = nodes[f].fail;
                }
                let fail = if f == 0 {
                    root_next[byte as usize]
                } else {
                    find_child(&nodes[f].next, byte).unwrap_or(0)
                };
                nodes[child].fail = fail;
                let dict_link = if nodes[fail].pattern_len > 0 {
                    fail
                } else {
                    nodes[fail].dict_link
                };
                nodes[child].dict_link = dict_link;
                if nodes[child].pattern_len > 0 {
                    let mut outs = if dict_link != 0 {
                        nodes[dict_link].outputs.clone()
                    } else {
                        Vec::new()
                    };
                    outs.push(nodes[child].pattern_len);
                    nodes[child].outputs = outs;
                }
                queue.push_back(child);
            }
        }

        Some(Self {
            root_next,
            nodes,
            max_pattern_bytes,
        })
    }

    fn step(&self, mut state: usize, byte: u8) -> usize {
        while state != 0 {
            if let Some(child) = find_child(&self.nodes[state].next, byte) {
                return child;
            }
            state = self.nodes[state].fail;
        }
        self.root_next[byte as usize]
    }

    fn match_state(&self, state: usize) -> usize {
        if self.nodes[state].pattern_len > 0 {
            state
        } else {
            self.nodes[state].dict_link
        }
    }

    fn longest_at_most(&self, match_state: usize, max_len: usize) -> Option<usize> {
        let outs = &self.nodes[match_state].outputs;
        let idx = outs.partition_point(|&len| len <= max_len);
        idx.checked_sub(1).map(|i| outs[i])
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MatchCandidate {
    start_lower: usize,
    end_lower: usize,
    match_state: usize,
}

impl Ord for MatchCandidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Min-heap by start_lower (leftmost), then max by end_lower (longest).
        other
            .start_lower
            .cmp(&self.start_lower)
            .then_with(|| self.end_lower.cmp(&other.end_lower))
            .then_with(|| other.match_state.cmp(&self.match_state))
    }
}

impl PartialOrd for MatchCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl LeftmostLongestMatcher {
    fn replace_bounded(&self, input: &str, max_bytes: usize) -> Result<(String, bool), AppError> {
        let mut out = String::with_capacity(input.len().min(max_bytes));
        let mut copied_until = 0usize;
        let mut min_lower = 0usize;
        let mut lower_pos = 0usize;
        let mut state = 0usize;
        let mut emitted_any = false;

        let window_keep = self.max_pattern_bytes.saturating_add(8);
        let initial_window = input.len().saturating_mul(3).min(window_keep).min(4096);
        let mut window: VecDeque<(usize, usize)> = VecDeque::with_capacity(initial_window);
        let mut window_base = 0usize;
        let mut heap: BinaryHeap<MatchCandidate> = BinaryHeap::new();

        let flush_ready = |heap: &mut BinaryHeap<MatchCandidate>,
                           window: &VecDeque<(usize, usize)>,
                           window_base: usize,
                           lower_pos: usize,
                           copied_until: &mut usize,
                           min_lower: &mut usize,
                           emitted_any: &mut bool,
                           out: &mut String,
                           flush_all: bool|
         -> Result<(), AppError> {
            loop {
                while let Some(&top) = heap.peek() {
                    if top.start_lower >= *min_lower {
                        break;
                    }
                    heap.pop();
                    if top.end_lower > *min_lower
                        && let Some(len) =
                            self.longest_at_most(top.match_state, top.end_lower - *min_lower)
                    {
                        heap.push(MatchCandidate {
                            start_lower: top.end_lower - len,
                            end_lower: top.end_lower,
                            match_state: top.match_state,
                        });
                    }
                }

                let Some(&top) = heap.peek() else {
                    break;
                };
                if !flush_all && top.start_lower.saturating_add(self.max_pattern_bytes) > lower_pos
                {
                    break;
                }
                heap.pop();

                let orig_start = window[top.start_lower - window_base].0;
                let orig_end = window[top.end_lower - 1 - window_base].1;
                if orig_start < *copied_until {
                    *min_lower = (*min_lower).max(top.start_lower.saturating_add(1));
                    continue;
                }

                let prefix_len = orig_start - *copied_until;
                if out
                    .len()
                    .saturating_add(prefix_len)
                    .saturating_add(REDACTED_PLACEHOLDER.len())
                    > max_bytes
                {
                    return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
                }
                out.push_str(&input[*copied_until..orig_start]);
                out.push_str(REDACTED_PLACEHOLDER);
                *copied_until = orig_end;
                *emitted_any = true;

                let mut next_min = top.end_lower;
                while next_min < lower_pos && window[next_min - window_base].0 < orig_end {
                    next_min += 1;
                }
                *min_lower = (*min_lower).max(next_min);
            }
            Ok(())
        };

        let mut utf8_buf = [0u8; 4];
        for (byte_start, ch) in input.char_indices() {
            let byte_end = byte_start + ch.len_utf8();
            for lower in ch.to_lowercase() {
                for &byte in lower.encode_utf8(&mut utf8_buf).as_bytes() {
                    window.push_back((byte_start, byte_end));
                    lower_pos += 1;
                    state = self.step(state, byte);

                    if byte_start < copied_until {
                        min_lower = min_lower.max(lower_pos);
                    } else {
                        let m_st = self.match_state(state);
                        if m_st != 0 {
                            let cap = lower_pos.saturating_sub(min_lower);
                            if cap > 0
                                && let Some(len) = self.longest_at_most(m_st, cap)
                            {
                                heap.push(MatchCandidate {
                                    start_lower: lower_pos - len,
                                    end_lower: lower_pos,
                                    match_state: m_st,
                                });
                            }
                        }
                    }

                    flush_ready(
                        &mut heap,
                        &window,
                        window_base,
                        lower_pos,
                        &mut copied_until,
                        &mut min_lower,
                        &mut emitted_any,
                        &mut out,
                        false,
                    )?;

                    while window.len() > window_keep {
                        window.pop_front();
                        window_base += 1;
                    }
                }
            }
        }

        flush_ready(
            &mut heap,
            &window,
            window_base,
            lower_pos,
            &mut copied_until,
            &mut min_lower,
            &mut emitted_any,
            &mut out,
            true,
        )?;

        let tail_len = input.len() - copied_until;
        if out.len().saturating_add(tail_len) > max_bytes {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        out.push_str(&input[copied_until..]);
        let changed = emitted_any && out != input;
        Ok((out, changed))
    }
}

/// Bounded variant of [`replace_case_insensitive_terms`] that bails out immediately with
/// `413 document_too_large` whenever the redacted output would exceed `max_bytes`.
///
/// Uses a streaming windowed Aho-Corasick automaton over lowercased UTF-8 bytes so execution runs
/// in linear time with `O(max_term_bytes)` working memory (never materializing a full-file
/// character or match vector).
pub fn replace_case_insensitive_terms_bounded(
    input: &str,
    terms: &[String],
    max_bytes: usize,
) -> Result<(String, bool), AppError> {
    let Some(matcher) = LeftmostLongestMatcher::build(terms) else {
        if input.len() > max_bytes {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        return Ok((input.to_owned(), false));
    };
    matcher.replace_bounded(input, max_bytes)
}

struct BoundedCsvWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl std::io::Write for BoundedCsvWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            return Err(std::io::Error::from(std::io::ErrorKind::FileTooLarge));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn map_csv_write_err(err: csv::Error) -> AppError {
    if matches!(
        err.kind(),
        csv::ErrorKind::Io(io_err) if io_err.kind() == std::io::ErrorKind::FileTooLarge
    ) {
        AppError::payload_too_large(ErrorCode::DocumentTooLarge)
    } else {
        AppError::internal(ErrorCode::DocumentUnavailable)
    }
}

/// RFC 4180 cell-by-cell CSV redaction: builds the Aho-Corasick matcher once, parses every CSV
/// cell, streams redacted fields directly into the bounded writer, and writes RFC 4180
/// quote-preserved output bounded by `max_bytes`.
pub fn redact_csv_terms_bounded(
    input: &str,
    terms: &[String],
    max_bytes: usize,
) -> Result<(String, bool), AppError> {
    let matcher = LeftmostLongestMatcher::build(terms);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input.as_bytes());
    let mut writer = csv::WriterBuilder::new().from_writer(BoundedCsvWriter {
        buf: Vec::with_capacity(input.len().min(max_bytes)),
        max_bytes,
    });
    let mut record = csv::StringRecord::new();
    let mut any_changed = false;
    let mut min_output_bytes = 0usize;

    while reader.read_record(&mut record).map_err(|_| invalid())? {
        for (field_idx, field) in record.iter().enumerate() {
            let sep_bytes = usize::from(field_idx > 0);
            if min_output_bytes.saturating_add(sep_bytes) > max_bytes {
                return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
            }
            let remaining = max_bytes - min_output_bytes - sep_bytes;
            if let Some(matcher) = matcher.as_ref() {
                let (redacted_cell, cell_changed) = matcher.replace_bounded(field, remaining)?;
                if cell_changed {
                    any_changed = true;
                }
                min_output_bytes = min_output_bytes
                    .saturating_add(sep_bytes)
                    .saturating_add(redacted_cell.len());
                writer
                    .write_field(&redacted_cell)
                    .map_err(map_csv_write_err)?;
            } else {
                if field.len() > remaining {
                    return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
                }
                min_output_bytes = min_output_bytes
                    .saturating_add(sep_bytes)
                    .saturating_add(field.len());
                writer.write_field(field).map_err(map_csv_write_err)?;
            }
        }
        min_output_bytes = min_output_bytes.saturating_add(1);
        if min_output_bytes > max_bytes {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        writer
            .write_record(None::<&[u8]>)
            .map_err(map_csv_write_err)?;
    }

    let inner = writer.into_inner().map_err(|err| {
        if err.error().kind() == std::io::ErrorKind::FileTooLarge {
            AppError::payload_too_large(ErrorCode::DocumentTooLarge)
        } else {
            AppError::internal(ErrorCode::DocumentUnavailable)
        }
    })?;
    if inner.buf.len() > max_bytes {
        return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
    }
    let redacted = String::from_utf8(inner.buf)
        .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))?;
    let changed = any_changed && redacted != input;
    Ok((redacted, changed))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn check_payload_redaction_masks_paths_and_nested_keys_while_preserving_protected_fields() {
        let original = json!({
            "id": "gh-pr-42",
            "status": "passed",
            "rule": "change-approval",
            "checkedAt": "2026-01-10T00:00:00Z",
            "title": "PR #42 by alice@example.com",
            "repository": "acme/payroll-service",
            "description": "Private payroll deployment",
            "observations": [
                {
                    "id": "obs-1",
                    "label": "PR author",
                    "detail": "alice@example.com merged commit abc",
                    "source": "https://github.com/acme/payroll-service/pull/42"
                }
            ]
        });

        let fields = vec![
            "observations.detail".to_owned(),
            "observations.source".to_owned(),
            "repository".to_owned(),
            "id".to_owned(),
            "status".to_owned(),
        ];
        let (redacted, changed) = redact_check_payload(&original, &fields);
        assert!(changed);
        // Protected root fields remain intact.
        assert_eq!(redacted["id"], "gh-pr-42");
        assert_eq!(redacted["status"], "passed");
        assert_eq!(redacted["rule"], "change-approval");
        assert_eq!(redacted["checkedAt"], "2026-01-10T00:00:00Z");
        // Matched fields are masked.
        assert_eq!(redacted["repository"], "[REDACTED]");
        assert_eq!(redacted["observations"][0]["detail"], "[REDACTED]");
        assert_eq!(redacted["observations"][0]["source"], "[REDACTED]");
        assert_eq!(redacted["observations"][0]["id"], "obs-1");
        assert_eq!(redacted["observations"][0]["label"], "PR author");
        // Canonical SHA-256 is deterministic.
        let d1 = canonical_sha256_prefixed(&redacted);
        let (redacted_again, _) = redact_check_payload(&original, &fields);
        let d2 = canonical_sha256_prefixed(&redacted_again);
        assert_eq!(d1, d2);
        assert_ne!(d1, canonical_sha256_prefixed(&original));
    }

    #[test]
    fn check_payload_redaction_reports_unchanged_when_no_mutable_field_matches() {
        let original = json!({
            "id": "chk-1",
            "status": "passed",
            "rule": "r1",
            "checkedAt": "2026-01-10T00:00:00Z",
        });
        let (_, changed_protected) = redact_check_payload(&original, &["id".to_owned()]);
        assert!(!changed_protected);
        let (_, changed_missing) = redact_check_payload(&original, &["nonexistent".to_owned()]);
        assert!(!changed_missing);
    }

    #[test]
    fn text_redaction_replaces_terms_case_insensitively_longest_first() {
        let input = "User Alice@Example.com (Alice) accessed payroll for café user.\n";
        let (out, changed) = replace_case_insensitive_terms(
            input,
            &[
                "alice".to_owned(),
                "alice@example.com".to_owned(),
                "CAFÉ".to_owned(),
            ],
        );
        assert!(changed);
        assert_eq!(
            out,
            "User [REDACTED] ([REDACTED]) accessed payroll for [REDACTED] user.\n"
        );

        let (unchanged_out, unchanged) =
            replace_case_insensitive_terms(input, &["not-present".to_owned()]);
        assert!(!unchanged);
        assert_eq!(unchanged_out, input);
    }

    #[test]
    fn text_redaction_does_not_rescan_emitted_redacted_placeholders() {
        let (out, changed) = replace_case_insensitive_terms(
            "alice@example.com, red team",
            &["alice@example.com".to_owned(), "red".to_owned()],
        );
        assert!(changed);
        assert_eq!(out, "[REDACTED], [REDACTED] team");
    }

    #[test]
    fn text_redaction_with_nested_placeholder_substrings_stays_linear() {
        let terms: Vec<String> = [
            "x", "redacted", "redact", "acted", "red", "act", "ted", "ed", "re", "da", "ct", "te",
            "ac", "e", "d", "r", "a", "c", "t", "[", "]",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let (out, changed) = replace_case_insensitive_terms("x", &terms);
        assert!(changed);
        assert_eq!(out, "[REDACTED]");
    }

    #[test]
    fn text_redaction_bounded_rejects_output_exceeding_max_bytes() {
        let Err(error) = replace_case_insensitive_terms_bounded("a b c", &["a".to_owned()], 10)
        else {
            panic!("expected payload too large error");
        };
        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code(), ErrorCode::DocumentTooLarge);

        let Err(multi) = replace_case_insensitive_terms_bounded("a a a", &["a".to_owned()], 25)
        else {
            panic!("expected payload too large error during scan");
        };
        assert_eq!(multi.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(multi.code(), ErrorCode::DocumentTooLarge);
    }

    #[test]
    fn text_redaction_resolves_overlapping_leftmost_longest_and_unicode_folding() {
        let (axbc, changed) = replace_case_insensitive_terms(
            "axbc",
            &[
                "ax".to_owned(),
                "xbc".to_owned(),
                "bc".to_owned(),
                "abcdef".to_owned(),
            ],
        );
        assert!(changed);
        assert_eq!(axbc, "[REDACTED][REDACTED]");

        let (aaa, changed) =
            replace_case_insensitive_terms("aaa", &["a".to_owned(), "aa".to_owned()]);
        assert!(changed);
        assert_eq!(aaa, "[REDACTED][REDACTED]");

        // Multi-char Unicode case folding ('İ' -> "i\u{0307}") never splits a UTF-8 char.
        let (turkish_single, changed) =
            replace_case_insensitive_terms("İx", &["i".to_owned(), "ix".to_owned()]);
        assert!(changed);
        assert_eq!(turkish_single, "[REDACTED]x");

        let (turkish_full, changed) =
            replace_case_insensitive_terms("İx", &["i".to_owned(), "İX".to_owned()]);
        assert!(changed);
        assert_eq!(turkish_full, "[REDACTED]");
    }

    #[test]
    fn text_redaction_handles_eight_mib_pathological_input_linearly() {
        let input = "a".repeat(8 * 1024 * 1024);
        let mut terms: Vec<String> = (0u8..50)
            .map(|i| {
                let mut term = "a".repeat(255);
                term.push(char::from(b'b' + (i % 25)));
                term
            })
            .collect();
        terms.push("a".repeat(10));

        let (out, changed) =
            replace_case_insensitive_terms_bounded(&input, &terms, 10 * 1024 * 1024)
                .expect("8 MiB pathological input must finish cleanly within max_bytes");
        assert!(changed);
        // 8_388_608 / 10 = 838_860 matches of 10-byte "aaaaaaaaaa" replaced by 10-byte
        // "[REDACTED]", plus 8 trailing 'a' bytes.
        assert_eq!(out.len(), input.len());
        assert!(out.starts_with("[REDACTED][REDACTED]"));
        assert!(out.ends_with("aaaaaaaa"));
    }

    #[test]
    fn csv_redaction_preserves_rfc4180_quoting_and_columns() {
        let input = "name,notes,email\n\"Smith, \"\"Alice\"\"\",\"Contains \"\"secret\"\", kept\",alice@example.com\n";
        let (out, changed) = redact_csv_terms_bounded(
            input,
            &["\"secret\"".to_owned(), "alice@example.com".to_owned()],
            4096,
        )
        .expect("RFC 4180 CSV redaction succeeds");
        assert!(changed);

        let mut reader = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(out.as_bytes());
        let rows: Vec<Vec<String>> = reader
            .records()
            .map(|row| row.unwrap().iter().map(str::to_owned).collect())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], vec!["name", "notes", "email"]);
        assert_eq!(
            rows[1],
            vec![
                "Smith, \"Alice\"",
                "Contains [REDACTED], kept",
                "[REDACTED]"
            ]
        );
    }

    #[test]
    fn check_payload_redaction_protects_nested_observation_id() {
        let original = json!({
            "id": "chk-nested",
            "status": "passed",
            "rule": "r1",
            "checkedAt": "2026-01-10T00:00:00Z",
            "observations": [{ "id": "obs-99", "detail": "keep" }]
        });
        let (redacted, changed) = redact_check_payload(&original, &["id".to_owned()]);
        assert!(!changed);
        assert_eq!(redacted["id"], "chk-nested");
        assert_eq!(redacted["observations"][0]["id"], "obs-99");
    }

    #[test]
    fn csv_redaction_reuses_matcher_across_many_cells_and_bounds_single_huge_row() {
        let mut terms: Vec<String> = (0u8..50)
            .map(|i| {
                let mut term = "a".repeat(255);
                term.push(char::from(b'b' + (i % 25)));
                term
            })
            .collect();
        terms.push("alice@example.com".to_owned());

        let mut csv_input = String::with_capacity(500_000);
        for row_idx in 0..10_000 {
            csv_input.push_str(&format!("row-{row_idx},alice@example.com,ok,kept\n"));
        }

        let (out, changed) = redact_csv_terms_bounded(&csv_input, &terms, 2 * 1024 * 1024)
            .expect("multi-thousand-cell CSV with 50x256 terms must complete linearly");
        assert!(changed);
        assert!(out.starts_with("row-0,[REDACTED],ok,kept\n"));
        assert!(out.ends_with("row-9999,[REDACTED],ok,kept\n"));
        assert!(!out.contains("alice@example.com"));

        // Single huge row of 50,000 short cells expanding on replacement must fail fast with 413
        // before buffering the entire row.
        let mut wide_row = String::with_capacity(100_000);
        for i in 0..50_000 {
            if i > 0 {
                wide_row.push(',');
            }
            wide_row.push('a');
        }
        wide_row.push('\n');
        let Err(err) = redact_csv_terms_bounded(&wide_row, &["a".to_owned()], 4096) else {
            panic!("expected 413 document_too_large for oversized single-row CSV");
        };
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code(), ErrorCode::DocumentTooLarge);
    }
}
