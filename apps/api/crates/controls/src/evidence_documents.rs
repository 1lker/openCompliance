use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
    response::Response,
};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    errors::{conflict, database_unavailable, invalid, not_found},
    people::person_sql,
    validation::{positive_id, text},
};

mod file_type;
pub mod holders;
mod ingest;
mod storage;
mod types;
mod upload;

pub use open_compliance_parsers::evidence_documents::{FILE_NAME_LIMIT, settings};

pub use ingest::{
    bind_request, configured, read_limited, receive, same_document_upload, unsafe_file_name_char,
    validate_file_name, verify_import_file,
};
pub use storage::{
    attachment, deny, discard_unreferenced_object, documents_operator, lock_evidence_object_shared,
    read_stored, read_stored_or_tombstoned, record_download, record_engagement_download, storage,
    stored_pieces, stored_pieces_or_tombstoned, version_exists,
};
pub use types::{
    Classification, Document, DocumentDetail, DocumentPage, DocumentUpload, DocumentVersion,
    ImportFileError, ListQuery, NewDocument, NewDocumentFields, NewVersion, OwnerCheck, PageQuery,
    ReadPurpose, ReadQuery, Received, Staged, StoredBlobRow, Upload, VerifiedImportFile,
};
pub use upload::{
    __path_upload, __path_upload_version, create_document, stage_document, upload, upload_version,
};

#[cfg(any(test, feature = "test-support"))]
pub use storage::discard_unreferenced_for_test;

pub(crate) use ingest::existing_upload;
pub use ingest::offered;
pub(crate) use storage::{discard_unreferenced, record, workspace_document};

pub use open_compliance_core::document_access::{
    NamesDocuments, is_nameable, is_readable, names_as_seen_by, readable_sql, require_nameable,
    require_readable,
};
use settings::DocumentLimits;

use open_compliance_core::limits::PAGE_SIZE;
const DIGEST_PREFIX: &str = "sha256:";
/// Longest document title, in characters.
pub const TITLE_LIMIT: usize = crate::limits::TITLE_MAX;
const DOCUMENT_FIELDS: &str = concat!(
    "d.id::text AS id, d.title, d.classification, d.owner_member_id,
    d.created_by_member_id, d.created_at, ",
    person_sql!("d.workspace_id", "d.owner_member_id"),
    " AS owner, ",
    person_sql!("d.workspace_id", "d.created_by_member_id"),
    " AS created_by"
);
/// Binds $2 (title search) and $3 (classification).
const DOCUMENT_FILTER: &str = "($2::text IS NULL OR strpos(lower(d.title), lower($2)) > 0)
    AND ($3::evidence_document_classification IS NULL OR d.classification = $3)";
const VERSION_FIELDS: &str = concat!(
    "v.version, 'sha256:' || v.content_digest AS digest, v.size_bytes,
    v.content_type, v.file_name, v.uploaded_by_member_id, v.uploaded_at, ",
    person_sql!("v.workspace_id", "v.uploaded_by_member_id"),
    " AS uploaded_by, (SELECT token.name FROM api_tokens token
        WHERE (token.workspace_id, token.id) = (v.workspace_id, v.api_token_id)) AS uploaded_through,
    v.retention_due_at, v.tombstoned_at"
);

#[utoipa::path(
    get, path = "/api/documents", operation_id = "listEvidenceDocuments",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("search" = Option<String>, Query, description = "Text the document title contains, ignoring case"),
        ("classification" = Option<Classification>, Query, description = "Only documents with this classification")
    ),
    responses(
        (status = 200, description = "Up to 30 private evidence documents, newest first, with their current version", body = DocumentPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot open private documents; the attempt is recorded", body = ApiError),
        (status = 404, description = "Documents unavailable in this scope", body = ApiError),
        (status = 500, description = "Documents could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<DocumentPage>, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, None).await?;
    let limits = offered(&state, limits);
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let search = query
        .search
        .as_deref()
        .filter(|search| !search.trim().is_empty())
        .map(|search| text(search, TITLE_LIMIT))
        .transpose()?;
    let readable = readable_sql(&member, "d.workspace_id", "d.id");
    let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM evidence_documents d WHERE d.workspace_id = $1 AND {readable}
           AND {DOCUMENT_FILTER}"
    )))
    .bind(&member.workspace_id)
    .bind(&search)
    .bind(query.classification)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let mut documents = sqlx::query_as::<_, Document>(sqlx::AssertSqlSafe(format!(
        "SELECT {DOCUMENT_FIELDS}, current.version_count, {VERSION_FIELDS}
         FROM evidence_documents d
         CROSS JOIN LATERAL (
             SELECT count(*)::integer AS version_count FROM evidence_document_versions c
             WHERE (c.workspace_id, c.document_id) = (d.workspace_id, d.id)
         ) current
         JOIN LATERAL (
             SELECT * FROM evidence_document_versions latest
             WHERE (latest.workspace_id, latest.document_id) = (d.workspace_id, d.id)
             ORDER BY latest.version DESC LIMIT 1
         ) v ON TRUE
         WHERE d.workspace_id = $1 AND {readable} AND {DOCUMENT_FILTER}
           AND ($4::bigint IS NULL OR d.id < $4)
         ORDER BY d.id DESC LIMIT $5"
    )))
    .bind(&member.workspace_id)
    .bind(&search)
    .bind(query.classification)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let next_before = if documents.len() > PAGE_SIZE {
        documents.truncate(PAGE_SIZE);
        documents.last().map(|document| document.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentPage {
        access: member,
        limits,
        documents,
        total,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/documents/{id}", operation_id = "getEvidenceDocument",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore to read older versions")
    ),
    responses(
        (status = 200, description = "Document with up to 30 of its versions, newest first", body = DocumentDetail),
        (status = 400, description = "Invalid document ID or version cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot open the document; the attempt is recorded", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError),
        (status = 500, description = "Document could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Json<DocumentDetail>, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, Some(&id)).await?;
    let id = positive_id(&id)?;
    let limits = offered(&state, limits);
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let document = workspace_document(&mut tx, &member, id, false).await?;
    let mut versions = sqlx::query_as::<_, DocumentVersion>(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_FIELDS} FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id) = ($1, $2) AND ($3::bigint IS NULL OR v.version < $3)
         ORDER BY v.version DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let next_before = if versions.len() > PAGE_SIZE {
        versions.truncate(PAGE_SIZE);
        versions.last().map(|version| version.version.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentDetail {
        access: member,
        limits,
        document,
        versions,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/documents/{id}/versions/{version}/download", operation_id = "downloadEvidenceDocumentVersion",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number"),
        ("purpose" = Option<String>, Query, description = "`download` (default) to save a copy, recorded as document_downloaded; `preview` to show the file in the app, recorded as document_viewed")
    ),
    responses(
        (status = 200, description = "The stored bytes as an attachment, never rendered inline", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid document ID or version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot download the document; the attempt is recorded", body = ApiError),
        (status = 404, description = "Document version not found in this workspace", body = ApiError),
        (status = 409, description = "Stored bytes were deleted under retention or DSR erasure; the digest tombstone remains", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path((id, version)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<ReadQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, Some(&id)).await?;
    let id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let Query(query) = query.map_err(|_| invalid())?;
    require_readable(&mut tx, &member, id).await?;
    let stored = sqlx::query_as::<_, DocumentVersion>(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_FIELDS} FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id, v.version) = ($1, $2, $3)"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    if stored.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    let store = storage(&state)?;
    let file = stored_pieces_or_tombstoned(
        &mut *tx,
        store,
        StoredBlobRow::DocumentVersion {
            workspace_id: &member.workspace_id,
            document_id: id,
            version,
        },
        stored.digest.trim_start_matches(DIGEST_PREFIX),
        ErrorCode::DocumentUnavailable,
    )
    .await?;
    let kind = match query.purpose {
        ReadPurpose::Download => "document_downloaded",
        ReadPurpose::Preview => "document_viewed",
    };
    record(&mut tx, &member, kind, Some(id), Some(version)).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(attachment(&stored.content_type, &stored.file_name, file))
}
