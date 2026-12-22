pub use open_compliance_parsers::evidence_documents::{ImportFileError, VerifiedImportFile};

use axum::body::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{DIGEST_PREFIX, settings::DocumentLimits};
use crate::{
    AppError, ErrorCode,
    access::Member,
    errors::invalid,
    evidence_store::EvidenceStore,
    people::{NamesPeople, PersonRef},
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(
    type_name = "evidence_document_classification",
    rename_all = "snake_case"
)]
pub enum Classification {
    Internal,
    Confidential,
    Restricted,
}

#[derive(Clone, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentVersion {
    pub version: i32,
    /// SHA-256 the server computed over the stored bytes, prefixed with sha256:.
    pub digest: String,
    pub size_bytes: i64,
    pub content_type: String,
    pub file_name: String,
    pub uploaded_by_member_id: String,
    pub uploaded_at: DateTime<Utc>,
    #[sqlx(json)]
    pub uploaded_by: PersonRef,
    /// The name of the API token the version was uploaded through, under its creator; absent
    /// when a member uploaded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub uploaded_through: Option<String>,
    /// Scheduled retention deletion date computed from the workspace retention rule, or `null`
    /// when no rule is configured for uploaded documents.
    #[schema(required = true)]
    pub retention_due_at: Option<DateTime<Utc>>,
    /// Timestamp when retention or DSR erasure deleted the stored bytes to a digest tombstone.
    #[schema(required = true)]
    pub tombstoned_at: Option<DateTime<Utc>>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    pub id: String,
    pub title: String,
    pub classification: Classification,
    pub owner_member_id: String,
    pub created_by_member_id: String,
    pub created_at: DateTime<Utc>,
    /// The owner by display name.
    #[sqlx(json)]
    pub owner: PersonRef,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub version_count: i32,
    #[sqlx(flatten)]
    pub current_version: DocumentVersion,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentPage {
    pub(super) access: Member,
    /// Upload limits; null when private document storage is not configured, so nothing can be
    /// uploaded or downloaded.
    #[schema(required = true)]
    pub(super) limits: Option<DocumentLimits>,
    pub(super) documents: Vec<Document>,
    /// Documents matching the search and filter across all pages.
    pub(super) total: i64,
    #[schema(required = true)]
    pub(super) next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentDetail {
    pub(super) access: Member,
    /// Upload limits; null when private document storage is not configured.
    #[schema(required = true)]
    pub(super) limits: Option<DocumentLimits>,
    pub(super) document: Document,
    /// Newest first.
    pub(super) versions: Vec<DocumentVersion>,
    #[schema(required = true)]
    pub(super) next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentUpload {
    pub(super) access: Member,
    pub(super) document: Document,
    pub(super) version: DocumentVersion,
}

impl NamesPeople for DocumentUpload {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![
            &mut self.document.owner,
            &mut self.document.created_by,
            &mut self.document.current_version.uploaded_by,
            &mut self.version.uploaded_by,
        ]
    }
}

/// Why a version's bytes are read: to save a copy (`download`, the default) or to show the file in the app
/// (`preview`). Activity records the two apart, so a preview never reads as a copy taken.
#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReadPurpose {
    #[default]
    Download,
    Preview,
}

#[derive(Deserialize)]
pub struct ReadQuery {
    #[serde(default)]
    pub(super) purpose: ReadPurpose,
}

#[derive(Deserialize)]
pub struct PageQuery {
    pub(super) before: Option<String>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub(super) before: Option<String>,
    pub(super) search: Option<String>,
    pub(super) classification: Option<Classification>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewDocument {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub title: String,
    pub classification: Classification,
    pub owner_member_id: String,
    pub file_name: String,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewVersion {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) file_name: String,
    pub(super) sha256: String,
}

/// The validated bytes of one upload, hashed by the server.
pub struct Received {
    pub digest: String,
    pub content_type: String,
    pub file_name: String,
    pub bytes: Bytes,
}

impl Received {
    pub(crate) fn size(&self) -> Result<i64, AppError> {
        i64::try_from(self.bytes.len()).map_err(|_| invalid())
    }

    /// Writes the bytes to private storage and confirms the store kept them under their digest.
    pub(crate) async fn write(&self, store: &EvidenceStore) -> Result<(), AppError> {
        let stored = store.write(self.bytes.to_vec()).await.map_err(|_| {
            tracing::error!("Evidence document bytes could not be stored");
            AppError::internal(ErrorCode::DocumentUnavailable)
        })?;
        if stored != self.digest {
            return Err(AppError::internal(ErrorCode::DocumentUnavailable));
        }
        Ok(())
    }

    pub(super) fn matches(&self, version: &DocumentVersion) -> bool {
        version.digest.trim_start_matches(DIGEST_PREFIX) == self.digest
            && version.content_type == self.content_type
            && version.file_name == self.file_name
    }
}

/// What a new document records besides its first version.
pub struct NewDocumentFields<'a> {
    pub title: &'a str,
    pub classification: Classification,
    pub owner_member_id: &'a str,
    pub request_id: &'a str,
    /// The control and evidence request the document was uploaded for, which it then belongs to.
    pub evidence_request: Option<(i64, i64)>,
    /// The API token the document was uploaded through, under `member`, its creator.
    pub api_token_id: Option<i64>,
}

/// Whether the owner a new document names must be an active operator now.
pub enum OwnerCheck {
    ActiveOperator,
    /// The caller already took the owner from a record it checked, such as the operator who
    /// asked for the evidence.
    FromRecord,
}

/// A new document's first version as `stage_document` left it in the open transaction.
pub enum Staged {
    /// An exact retry: the upload the same request created before.
    Replayed(Upload),
    /// Stored now; the caller commits. When the caller's later writes fail, it rolls back `tx`
    /// and calls `discard_unreferenced` for the stored object.
    Created(Upload),
}

/// Target metadata row whose `tombstoned_at` column is re-checked if `EvidenceStore::read` fails,
/// distinguishing concurrent retention/DSR tombstoning from genuine storage loss.
#[derive(Clone, Copy, Debug)]
pub enum StoredBlobRow<'a> {
    DocumentVersion {
        workspace_id: &'a str,
        document_id: i64,
        version: i32,
    },
    DocumentRedaction {
        workspace_id: &'a str,
        redaction_id: i64,
    },
    ProwlerScanImport {
        workspace_id: &'a str,
        scan_id: i64,
    },
}

pub struct Upload {
    pub document: Document,
    pub version: DocumentVersion,
}
