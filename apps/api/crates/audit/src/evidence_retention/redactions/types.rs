use axum::http::HeaderName;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use utoipa::ToSchema;

use crate::people::{NamesPeople, PersonRef, person_sql};

pub const HEADER_CONTENT_REDACTED: HeaderName = HeaderName::from_static("x-content-redacted");
pub const HEADER_ORIGINAL_DIGEST: HeaderName = HeaderName::from_static("x-original-digest");
pub const HEADER_REDACTED_DIGEST: HeaderName = HeaderName::from_static("x-redacted-digest");

pub(super) const DIGEST_PREFIX: &str = "sha256:";
pub(super) use open_compliance_parsers::evidence_retention::redactions::REDACTED_PLACEHOLDER;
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
    pub id: i64,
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
pub(super) struct RedactionRow {
    pub(super) id: String,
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
pub(super) struct RedactionReplayRow {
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
    pub(super) request_digest: Vec<u8>,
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

pub(super) const REDACTION_COLUMNS: &str = concat!(
    "r.id::text AS id, r.target_kind, r.document_id::text AS document_id, r.document_version,
     r.check_id, r.evidence_revision_digest, r.original_digest, r.redacted_digest,
     r.redacted_file_name, r.redacted_content_type, r.redacted_size_bytes,
     r.redacted_fields, r.reason, ",
    person_sql!("r.workspace_id", "r.created_by_member_id"),
    " AS created_by, r.created_at"
);

#[derive(FromRow)]
pub(super) struct DocVersionMeta {
    pub(super) content_digest: String,
    pub(super) file_name: String,
    pub(super) content_type: String,
    pub(super) tombstoned_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
pub(super) struct DownloadRedactionRow {
    pub(super) original_digest: String,
    pub(super) redacted_digest: String,
    pub(super) redacted_content_digest: String,
    pub(super) redacted_file_name: String,
    pub(super) redacted_content_type: String,
    pub(super) tombstoned_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
pub(super) struct ResolvedDocRow {
    pub(super) redaction_id: i64,
    pub(super) id: String,
    pub(super) original_digest: String,
    pub(super) redacted_digest: String,
    pub(super) redacted_content_digest: String,
    pub(super) redacted_file_name: String,
    pub(super) redacted_content_type: String,
    pub(super) redacted_size_bytes: i64,
    pub(super) redacted_fields: Vec<String>,
    pub(super) reason: String,
    pub(super) created_at: DateTime<Utc>,
}

#[derive(FromRow)]
pub(super) struct ResolvedCheckRow {
    pub(super) id: String,
    pub(super) original_digest: String,
    pub(super) redacted_digest: String,
    #[sqlx(json)]
    pub(super) redacted_payload: Value,
    pub(super) redacted_fields: Vec<String>,
    pub(super) reason: String,
    pub(super) created_at: DateTime<Utc>,
}
