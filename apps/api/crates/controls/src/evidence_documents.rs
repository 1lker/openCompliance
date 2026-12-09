use std::{future::poll_fn, pin::Pin};

use axum::{
    Extension, Json,
    body::{Body, Bytes, HttpBody},
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Guarded, Member, Role},
    errors::{self, conflict, database_input, database_unavailable, forbidden, invalid, not_found},
    evidence_store::{self, EvidenceStore},
    people::{NamesPeople, PersonRef, person_sql},
    route_guard, valid_id,
    validation::{positive_id, text},
};

mod file_type;
pub mod holders;
pub mod settings;

use settings::DocumentLimits;

const PAGE_SIZE: usize = 30;
const DIGEST_PREFIX: &str = "sha256:";
/// Longest document title, in characters.
pub const TITLE_LIMIT: usize = crate::limits::TITLE_MAX;
/// Longest evidence file name, in characters.
pub const FILE_NAME_LIMIT: usize = 255;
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
    access: Member,
    /// Upload limits; null when private document storage is not configured, so nothing can be
    /// uploaded or downloaded.
    #[schema(required = true)]
    limits: Option<DocumentLimits>,
    documents: Vec<Document>,
    /// Documents matching the search and filter across all pages.
    total: i64,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentDetail {
    access: Member,
    /// Upload limits; null when private document storage is not configured.
    #[schema(required = true)]
    limits: Option<DocumentLimits>,
    document: Document,
    /// Newest first.
    versions: Vec<DocumentVersion>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentUpload {
    access: Member,
    document: Document,
    version: DocumentVersion,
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

#[derive(Deserialize)]
pub struct PageQuery {
    before: Option<String>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    before: Option<String>,
    search: Option<String>,
    classification: Option<Classification>,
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
    workspace_id: String,
    member_id: String,
    request_id: String,
    file_name: String,
    sha256: String,
}

/// The validated bytes of one upload, hashed by the server.
pub struct Received {
    pub digest: String,
    pub content_type: String,
    pub file_name: String,
    pub bytes: Bytes,
}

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
    let total = sqlx::query_scalar::<_, i64>(&format!(
        "SELECT count(*) FROM evidence_documents d WHERE d.workspace_id = $1 AND {DOCUMENT_FILTER}"
    ))
    .bind(&member.workspace_id)
    .bind(&search)
    .bind(query.classification)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let mut documents = sqlx::query_as::<_, Document>(&format!(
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
         WHERE d.workspace_id = $1 AND {DOCUMENT_FILTER} AND ($4::bigint IS NULL OR d.id < $4)
         ORDER BY d.id DESC LIMIT $5"
    ))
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
    let mut versions = sqlx::query_as::<_, DocumentVersion>(&format!(
        "SELECT {VERSION_FIELDS} FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id) = ($1, $2) AND ($3::bigint IS NULL OR v.version < $3)
         ORDER BY v.version DESC LIMIT $4"
    ))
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
    post, path = "/api/documents", operation_id = "uploadEvidenceDocument",
    params(
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("title" = String, Query, description = "Document title"),
        ("classification" = Classification, Query, description = "Document classification"),
        ("ownerMemberId" = String, Query, description = "Operator who owns the document"),
        ("fileName" = String, Query, description = "Original file name"),
        ("sha256" = String, Query, description = "SHA-256 of the file computed by the client, prefixed with sha256:")
    ),
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the allow-list, and the file name extension and leading bytes must match it.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = DocumentUpload),
        (status = 201, description = "Document and its first version stored", body = DocumentUpload),
        (status = 400, description = "Invalid metadata, a file name with control or bidirectional characters, an empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused; a role refusal is recorded", body = ApiError),
        (status = 404, description = "Documents or the requested owner are unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or leading bytes do not match it", body = ApiError),
        (status = 500, description = "Document could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn upload(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    query: Result<Query<NewDocument>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection held: access is checked before it is read and
    // again, in the transaction that stores it, after it arrived.
    let (tx, _, _) = new_document_scope(&state, &headers, input.as_ref()).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    storage(&state)?;
    let limits = configured(limits);
    let received = receive(
        &limits,
        &headers,
        &input.file_name,
        Some(&input.sha256),
        body,
    )
    .await?;
    let (tx, member, title) = new_document_scope(&state, &headers, Some(&input)).await?;
    create_document(
        &state,
        tx,
        member,
        NewDocumentFields {
            title: &title,
            classification: input.classification,
            owner_member_id: &input.owner_member_id,
            request_id: &input.request_id,
            evidence_request: None,
            api_token_id: None,
        },
        received,
        OwnerCheck::ActiveOperator,
    )
    .await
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

/// Stores a new document and its first version for `member` and commits. An exact retry of
/// the same request returns the original upload with 200; a different one under the same
/// request ID is refused.
pub async fn create_document(
    state: &AppState,
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    fields: NewDocumentFields<'_>,
    received: Received,
    owner: OwnerCheck,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let store = storage(state)?;
    let digest = received.digest.clone();
    let mut wrote_object = false;
    let staged = stage_document(
        state,
        &mut tx,
        &member,
        fields,
        received,
        owner,
        &mut wrote_object,
    )
    .await;
    let staged = match staged {
        Ok(staged) => staged,
        Err(failure) => {
            let _ = tx.rollback().await;
            if wrote_object {
                discard_unreferenced(&state.pool, store, &digest).await;
            }
            return Err(failure);
        }
    };
    let (status, upload) = match staged {
        Staged::Replayed(upload) => (StatusCode::OK, upload),
        Staged::Created(upload) => (StatusCode::CREATED, upload),
    };
    if let Err(failure) = tx.commit().await.map_err(database_unavailable) {
        if wrote_object {
            discard_unreferenced(&state.pool, store, &digest).await;
        }
        return Err(failure);
    }
    Ok((
        status,
        Json(DocumentUpload {
            access: member,
            document: upload.document,
            version: upload.version,
        }),
    ))
}

/// A new document's first version as `stage_document` left it in the open transaction.
pub enum Staged {
    /// An exact retry: the upload the same request created before.
    Replayed(Upload),
    /// Stored now; the caller commits. When the caller's later writes fail, it rolls back `tx`
    /// and calls `discard_unreferenced` for the stored object.
    Created(Upload),
}

/// The document and version an earlier upload with this request ID and credential created.
pub(crate) async fn existing_upload(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    api_token_id: Option<i64>,
) -> Result<Option<Upload>, AppError> {
    upload_by_request(connection, member, request_id, api_token_id).await
}

/// Stores a new document and its first version for `member` in `tx`, without committing. An
/// exact retry of the same request finds the original upload; a different one under the same
/// request ID is refused. Sets `wrote_object` when bytes were written to private storage; if
/// this or a later step fails, the caller rolls back `tx` before calling `discard_unreferenced`
/// so no connection is held open while cleanup acquires one.
pub async fn stage_document(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    fields: NewDocumentFields<'_>,
    received: Received,
    owner: OwnerCheck,
    wrote_object: &mut bool,
) -> Result<Staged, AppError> {
    let replayed = |upload: Upload, fields: &NewDocumentFields<'_>, received: &Received| {
        if same_document_upload(&upload, fields, received) {
            Ok(Staged::Replayed(upload))
        } else {
            Err(conflict(ErrorCode::RequestIdReused))
        }
    };
    if let Some(upload) =
        upload_by_request(tx, member, fields.request_id, fields.api_token_id).await?
    {
        return replayed(upload, &fields, &received);
    }
    if let OwnerCheck::ActiveOperator = owner {
        access::require_workspace_role(
            tx,
            &member.workspace_id,
            fields.owner_member_id,
            Role::Operator,
        )
        .await?;
    }
    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(fields.title)
    .bind(fields.classification)
    .bind(fields.owner_member_id)
    .bind(&member.member_id)
    .bind(fields.request_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_input)?;
    let Some(id) = created else {
        let upload = upload_by_request(tx, member, fields.request_id, fields.api_token_id)
            .await?
            .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        return replayed(upload, &fields, &received);
    };
    if let Some((control_id, evidence_request_id)) = fields.evidence_request {
        sqlx::query(
            "INSERT INTO control_evidence_request_documents
                (workspace_id, control_id, evidence_request_id, document_id)
             VALUES ($1,$2,$3,$4)",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(evidence_request_id)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(database_input)?;
    }
    let store = storage(state)?;
    store_version(
        tx,
        store,
        member,
        (id, 1),
        fields.request_id,
        received,
        fields.api_token_id,
        wrote_object,
    )
    .await?;
    let upload = upload_by_request(tx, member, fields.request_id, fields.api_token_id)
        .await?
        .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))?;
    Ok(Staged::Created(upload))
}

/// The signed-in operator bound to this upload request, and the document title it names.
async fn new_document_scope(
    state: &AppState,
    headers: &HeaderMap,
    input: Option<&NewDocument>,
) -> Result<(Transaction<'static, Postgres>, Member, String), AppError> {
    let (tx, member) = documents_operator(state, headers, None).await?;
    let input = input.ok_or_else(invalid)?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let title = text(&input.title, TITLE_LIMIT)?;
    Ok((tx, member, title))
}

#[utoipa::path(
    post, path = "/api/documents/{id}/versions", operation_id = "uploadEvidenceDocumentVersion",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("fileName" = String, Query, description = "Original file name"),
        ("sha256" = String, Query, description = "SHA-256 of the file computed by the client, prefixed with sha256:")
    ),
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the allow-list, and the file name extension and leading bytes must match it.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original version for the exact request", body = DocumentUpload),
        (status = 201, description = "New immutable version stored; earlier versions are unchanged", body = DocumentUpload),
        (status = 400, description = "Invalid metadata, a file name with control or bidirectional characters, an empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused; a role refusal is recorded", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or leading bytes do not match it", body = ApiError),
        (status = 500, description = "Version could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn upload_version(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<NewVersion>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection or document lock held: access is checked before
    // it is read and again, in the transaction that stores it, after it arrived.
    let (tx, _, _) = new_version_scope(&state, &headers, &id, input.as_ref(), false).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    storage(&state)?;
    let limits = configured(limits);
    let received = receive(
        &limits,
        &headers,
        &input.file_name,
        Some(&input.sha256),
        body,
    )
    .await?;
    let (mut tx, member, id) = new_version_scope(&state, &headers, &id, Some(&input), true).await?;

    if let Some(upload) = upload_by_request(&mut tx, &member, &input.request_id, None).await? {
        let same = upload.document.id == id.to_string() && received.matches(&upload.version);
        return finish(tx, member, upload, same, StatusCode::OK).await;
    }
    let version = sqlx::query_scalar::<_, i32>(
        "SELECT COALESCE(max(version), 0) + 1 FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    store_and_finish(
        &state,
        tx,
        member,
        (id, version),
        &input.request_id,
        received,
    )
    .await
}

/// The signed-in operator bound to this upload request, on a document of the workspace, locked
/// when the version is about to be written, and the document's ID.
async fn new_version_scope(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    input: Option<&NewVersion>,
    lock: bool,
) -> Result<(Transaction<'static, Postgres>, Member, i64), AppError> {
    let (mut tx, member) = documents_operator(state, headers, Some(id)).await?;
    let id = positive_id(id)?;
    workspace_document(&mut tx, &member, id, lock).await?;
    let input = input.ok_or_else(invalid)?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    Ok((tx, member, id))
}

#[utoipa::path(
    get, path = "/api/documents/{id}/versions/{version}/download", operation_id = "downloadEvidenceDocumentVersion",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number")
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
) -> Result<Response, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, Some(&id)).await?;
    let id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let stored = sqlx::query_as::<_, DocumentVersion>(&format!(
        "SELECT {VERSION_FIELDS} FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id, v.version) = ($1, $2, $3)"
    ))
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
    let bytes = read_stored_or_tombstoned(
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
    record(
        &mut tx,
        &member,
        "document_downloaded",
        Some(id),
        Some(version),
    )
    .await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(attachment(&stored.content_type, &stored.file_name, bytes))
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

/// Reads stored bytes from `EvidenceStore` without holding a database row lock across disk I/O.
/// If the read fails, re-checks `tombstoned_at` on the owning row and maps a tombstoned row to
/// `409 evidence_tombstoned`, while preserving `500` (`unavailable_code`) when the row is still
/// live, missing, or the fallback lookup fails.
pub async fn read_stored_or_tombstoned<'e, E>(
    executor: E,
    store: &EvidenceStore,
    row: StoredBlobRow<'_>,
    digest: &str,
    unavailable_code: ErrorCode,
) -> Result<Vec<u8>, AppError>
where
    E: sqlx::PgExecutor<'e>,
{
    if let Ok(bytes) = store.read(digest).await {
        return Ok(bytes);
    }
    let tombstoned: bool = match row {
        StoredBlobRow::DocumentVersion {
            workspace_id,
            document_id,
            version,
        } => {
            sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL
             FROM evidence_document_versions
             WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
            )
            .bind(workspace_id)
            .bind(document_id)
            .bind(version)
            .fetch_optional(executor)
            .await
        }
        StoredBlobRow::DocumentRedaction {
            workspace_id,
            redaction_id,
        } => {
            sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL
             FROM evidence_redactions
             WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(redaction_id)
            .fetch_optional(executor)
            .await
        }
        StoredBlobRow::ProwlerScanImport {
            workspace_id,
            scan_id,
        } => {
            sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL
             FROM prowler_scan_imports
             WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(scan_id)
            .fetch_optional(executor)
            .await
        }
    }
    .ok()
    .flatten()
    .unwrap_or(false);
    if tombstoned {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    tracing::error!(
        code = unavailable_code.as_str(),
        "Stored evidence bytes are missing or changed"
    );
    Err(AppError::internal(unavailable_code))
}

/// The stored bytes for a digest, checked against it on read.
pub async fn read_stored(store: &EvidenceStore, digest: &str) -> Result<Vec<u8>, AppError> {
    store.read(digest).await.map_err(|_| {
        tracing::error!("Stored evidence document bytes are missing or changed");
        AppError::internal(ErrorCode::DocumentUnavailable)
    })
}

/// Response headers that keep a stored document from rendering or running in the browser.
pub fn attachment(content_type: &str, file_name: &str, bytes: Vec<u8>) -> Response {
    let content_type = HeaderValue::from_str(content_type)
        .unwrap_or(HeaderValue::from_static("application/octet-stream"));
    let disposition = HeaderValue::from_str(&content_disposition(file_name))
        .unwrap_or(HeaderValue::from_static("attachment"));
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disposition),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("sandbox; default-src 'none'"),
            ),
        ],
        bytes,
    )
        .into_response()
}

fn content_disposition(file_name: &str) -> String {
    let fallback: String = file_name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || "-_. ".contains(character) {
                character
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for byte in file_name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// A document in the member's workspace. Another workspace's document is reported exactly
/// like a missing one.
async fn workspace_document(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<Document, AppError> {
    let lock = if lock { "FOR UPDATE OF d" } else { "" };
    sqlx::query_as::<_, Document>(&format!(
        "SELECT {DOCUMENT_FIELDS}, current.version_count, {VERSION_FIELDS}
         FROM evidence_documents d
         CROSS JOIN LATERAL (
             SELECT count(*)::integer AS version_count FROM evidence_document_versions c
             WHERE (c.workspace_id, c.document_id) = (d.workspace_id, d.id)
         ) current
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (d.workspace_id, d.id, current.version_count)
         WHERE (d.workspace_id, d.id) = ($1, $2) {lock}"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

/// Whether the version exists in the member's workspace.
pub async fn version_exists(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
    version: i32,
) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM evidence_document_versions
         WHERE (workspace_id, document_id, version) = ($1, $2, $3))",
    )
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)
}

/// The upload limits the router carries, resolved only after the caller is authorized. A router
/// built without them serves the documented defaults, so a refusal never depends on them.
pub fn configured(limits: Option<Extension<DocumentLimits>>) -> DocumentLimits {
    limits.map_or_else(DocumentLimits::default, |Extension(limits)| limits)
}

/// The limits a reader is shown: none when private document storage is not configured, because
/// then no file can be stored or read.
pub(crate) fn offered(
    state: &AppState,
    limits: Option<Extension<DocumentLimits>>,
) -> Option<DocumentLimits> {
    state.evidence_store.is_some().then(|| configured(limits))
}

/// Signed-in operator outside the demo workspace. Any other role is refused with 403 and
/// the attempt is recorded, before the document ID is read; a target document outside the
/// member's workspace stays a 404.
pub async fn documents_operator(
    state: &AppState,
    headers: &HeaderMap,
    document: Option<&str>,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let (mut tx, member) = match access::guard_recording_refusal(state, headers).await? {
        Guarded::Admitted(tx, member) => return Ok((tx, member)),
        Guarded::WrongRole(tx, member) => (tx, member),
    };
    // The refusal is the same whether or not the document exists; the record names it only when
    // it is one of the workspace's documents.
    let mut named = None;
    if let Some(id) = document.and_then(|id| positive_id(id).ok()) {
        named = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM evidence_documents WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    }
    Err(deny(tx, &member, named, None).await)
}

/// Records the refused attempt and returns the refusal.
pub async fn deny(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    document: Option<i64>,
    version: Option<i32>,
) -> AppError {
    let recorded = async {
        record(&mut tx, member, "document_access_denied", document, version).await?;
        tx.commit().await.map_err(database_unavailable)
    }
    .await;
    match recorded {
        Ok(()) => AppError::new(route_guard::WRONG_ROLE, ErrorCode::DocumentAccessDenied),
        Err(failure) => failure,
    }
}

pub(crate) async fn record(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    document: Option<i64>,
    version: Option<i32>,
) -> Result<(), AppError> {
    insert_event(connection, member, kind, None, document, version).await
}

/// Records an operator download of a document version (or its redacted derivative) in Activity.
pub async fn record_download(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
    version: i32,
) -> Result<(), AppError> {
    record(
        connection,
        member,
        "document_downloaded",
        Some(document),
        Some(version),
    )
    .await
}

/// Records a version read through an audit engagement, naming the engagement it was read for.
pub async fn record_engagement_download(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    document: i64,
    version: i32,
) -> Result<(), AppError> {
    insert_event(
        connection,
        member,
        "document_downloaded",
        Some(engagement_id),
        Some(document),
        Some(version),
    )
    .await
}

async fn insert_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    engagement_id: Option<&str>,
    document: Option<i64>,
    version: Option<i32>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, audit_engagement_id, document_id, document_version)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement_id)
    .bind(document)
    .bind(version)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

pub fn bind_request(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

pub fn storage(state: &AppState) -> Result<&EvidenceStore, AppError> {
    state
        .evidence_store
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable(ErrorCode::DocumentStorageUnavailable))
}

/// Checks name, type, size, content and, when the client declares one, its hash before anything
/// is stored. The digest kept is always the one the server computes over the bytes it received.
pub async fn receive(
    limits: &DocumentLimits,
    headers: &HeaderMap,
    file_name: &str,
    declared: Option<&str>,
    body: Body,
) -> Result<Received, AppError> {
    let file_name = text(file_name, FILE_NAME_LIMIT)?;
    if file_name.chars().any(file_type::unsafe_name_character) {
        return Err(invalid());
    }
    let declared = declared
        .map(|declared| {
            declared
                .strip_prefix(DIGEST_PREFIX)
                .filter(|digest| evidence_store::validate_digest(digest).is_ok())
                .ok_or_else(invalid)
        })
        .transpose()?;
    let type_not_allowed = || {
        AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        )
    };
    let content_type = limits
        .allowed_type(headers)
        .filter(|content_type| file_type::name_matches(content_type, &file_name))
        .ok_or_else(type_not_allowed)?;
    let bytes = read_limited(body, limits.max_bytes()).await?;
    if bytes.is_empty() {
        return Err(errors::invalid_code(ErrorCode::DocumentEmpty));
    }
    if !file_type::content_matches(&content_type, &bytes) {
        return Err(type_not_allowed());
    }
    let digest = evidence_store::sha256(&bytes);
    if declared.is_some_and(|declared| declared != digest) {
        return Err(errors::invalid_code(ErrorCode::DocumentHashMismatch));
    }
    Ok(Received {
        digest,
        content_type,
        file_name,
        bytes,
    })
}

/// Reads the request body, refusing it as soon as it exceeds the configured size limit.
pub async fn read_limited(mut body: Body, max_bytes: usize) -> Result<Bytes, AppError> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let Ok(data) = frame.map_err(|_| invalid())?.into_data() else {
            continue;
        };
        if data.len() > max_bytes - bytes.len() {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Bytes::from(bytes))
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

    fn matches(&self, version: &DocumentVersion) -> bool {
        version.digest.trim_start_matches(DIGEST_PREFIX) == self.digest
            && version.content_type == self.content_type
            && version.file_name == self.file_name
    }
}

/// Whether an earlier document upload with this request ID carries the same title,
/// classification, owner and file as the request being replayed.
pub fn same_document_upload(
    upload: &Upload,
    fields: &NewDocumentFields<'_>,
    received: &Received,
) -> bool {
    upload.document.title == fields.title
        && upload.document.classification == fields.classification
        && upload.document.owner_member_id == fields.owner_member_id
        && upload.version.version == 1
        && received.matches(&upload.version)
}

/// Stores the version and commits. When the request fails after its object was written, rolls
/// back `tx` before removing the object unless a stored version or capture still names it.
async fn store_and_finish(
    state: &AppState,
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    (document, version): (i64, i32),
    request_id: &str,
    received: Received,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let store = storage(state)?;
    let digest = received.digest.clone();
    let mut wrote_object = false;
    let stored = store_version(
        &mut tx,
        store,
        &member,
        (document, version),
        request_id,
        received,
        None,
        &mut wrote_object,
    )
    .await;
    let upload = match stored {
        Ok(()) => upload_by_request(&mut tx, &member, request_id, None)
            .await
            .and_then(|upload| {
                upload.ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
            }),
        Err(failure) => Err(failure),
    };
    let upload = match upload {
        Ok(upload) => upload,
        Err(failure) => {
            let _ = tx.rollback().await;
            if wrote_object {
                discard_unreferenced(&state.pool, store, &digest).await;
            }
            return Err(failure);
        }
    };
    let outcome = finish(tx, member, upload, true, StatusCode::CREATED).await;
    if outcome.is_err() && wrote_object {
        discard_unreferenced(&state.pool, store, &digest).await;
    }
    outcome
}

/// A file verified against the evidence document allow-list, size ceiling and safe-name rules.
pub struct VerifiedImportFile {
    pub file_name: String,
    pub content_type: String,
    pub digest: String,
}

/// Why an imported evidence file was rejected by the document store rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportFileError {
    Empty,
    TooLarge,
    UnsafeFileName,
    UnsupportedType,
}

/// Checks a file name and raw bytes against the same rules as `POST /api/documents`.
pub fn verify_import_file(
    limits: &DocumentLimits,
    file_name: &str,
    bytes: &[u8],
) -> Result<VerifiedImportFile, ImportFileError> {
    let trimmed = file_name.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > FILE_NAME_LIMIT
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(file_type::unsafe_name_character)
    {
        return Err(ImportFileError::UnsafeFileName);
    }
    if bytes.is_empty() {
        return Err(ImportFileError::Empty);
    }
    if bytes.len() > limits.max_bytes() {
        return Err(ImportFileError::TooLarge);
    }
    let Some(content_type) = limits.content_types().iter().find(|media_type| {
        file_type::name_matches(media_type, trimmed)
            && file_type::content_matches(media_type, bytes)
    }) else {
        return Err(ImportFileError::UnsupportedType);
    };
    Ok(VerifiedImportFile {
        file_name: trimmed.to_owned(),
        content_type: content_type.clone(),
        digest: evidence_store::sha256(bytes),
    })
}

/// True when `character` is a control or Unicode bidirectional control disallowed in file names.
pub fn unsafe_file_name_char(character: char) -> bool {
    file_type::unsafe_name_character(character)
}

/// Removes an object no version row, report file or capture names. A failed check keeps the object.
pub async fn discard_unreferenced_object(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    discard_unreferenced(pool, store, digest).await;
}

/// Holds a transaction-scoped shared advisory lock on `digest` until the caller's transaction
/// commits or rolls back, so `discard_unreferenced` cannot remove an object that a concurrent
/// uncommitted upload has written and is about to commit.
pub async fn lock_evidence_object_shared(
    connection: &mut PgConnection,
    digest: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('evidence-object:' || $1, 0))",
    )
    .bind(digest)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

/// Removes an object no version row, report file or capture names. Acquires an exclusive
/// transaction-scoped advisory lock on `digest` so every in-flight writer holding the shared lock
/// commits or rolls back before references are checked and no new writer writes `digest` while it
/// is being removed. The caller must have rolled back or dropped its own transaction first. A
/// failed check keeps the object.
pub(crate) async fn discard_unreferenced(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    let Ok(mut tx) = pool.begin().await else {
        tracing::error!("Evidence document object references could not be checked");
        return;
    };
    if sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('evidence-object:' || $1, 0))")
        .bind(digest)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        tracing::error!("Evidence document object references could not be checked");
        return;
    }
    let referenced = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM evidence_document_versions
             WHERE content_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM evidence_redactions
             WHERE redacted_content_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM external_finding_report_files
             WHERE content_digest = $1
         )
         OR EXISTS (
             SELECT 1 FROM github_change_captures
             WHERE artifact_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM prowler_scan_imports
             WHERE source_sha256 = $1 AND tombstoned_at IS NULL
         )",
    )
    .bind(digest)
    .fetch_one(&mut *tx)
    .await;
    match referenced {
        Ok(false) => {
            if store.remove(digest).await.is_err() {
                tracing::error!("An unreferenced evidence document object could not be removed");
            }
        }
        Ok(true) => {}
        Err(_) => tracing::error!("Evidence document object references could not be checked"),
    }
    let _ = tx.commit().await;
}

/// Test-only entry point for `discard_unreferenced`, used by DB concurrency and pool-deadlock tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn discard_unreferenced_for_test(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    discard_unreferenced(pool, store, digest).await;
}

/// Writes the bytes and the version, and records the upload in Activity: under the member, and
/// naming the API token when the member's token uploaded it.
#[allow(clippy::too_many_arguments)]
async fn store_version(
    connection: &mut PgConnection,
    store: &EvidenceStore,
    member: &Member,
    (document, version): (i64, i32),
    request_id: &str,
    received: Received,
    api_token_id: Option<i64>,
    wrote_object: &mut bool,
) -> Result<(), AppError> {
    let size = received.size()?;
    lock_evidence_object_shared(connection, &received.digest).await?;
    received.write(store).await?;
    *wrote_object = true;
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name,
             uploaded_by_member_id, request_id, api_token_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .bind(&received.digest)
    .bind(size)
    .bind(&received.content_type)
    .bind(&received.file_name)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(api_token_id)
    .execute(&mut *connection)
    .await
    .map_err(database_input)?;
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, document_id, document_version, api_token_id)
         VALUES ($1,$2,'document_uploaded',$3,$4,$5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(document)
    .bind(version)
    .bind(api_token_id)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

pub struct Upload {
    pub document: Document,
    pub version: DocumentVersion,
}

/// The document and version an earlier upload with this request ID and credential created.
async fn upload_by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    api_token_id: Option<i64>,
) -> Result<Option<Upload>, AppError> {
    let found = sqlx::query_as::<_, (String, i32)>(
        "SELECT document_id::text, version FROM evidence_document_versions
         WHERE workspace_id = $1 AND uploaded_by_member_id = $2 AND request_id = $3
           AND api_token_id IS NOT DISTINCT FROM $4",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(api_token_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let Some((document, version)) = found else {
        return Ok(None);
    };
    let document = positive_id(&document)?;
    let current = workspace_document(connection, member, document, false).await?;
    let version = sqlx::query_as::<_, DocumentVersion>(&format!(
        "SELECT {VERSION_FIELDS} FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id, v.version) = ($1, $2, $3)"
    ))
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    Ok(Some(Upload {
        document: current,
        version,
    }))
}

async fn finish(
    tx: Transaction<'static, Postgres>,
    member: Member,
    upload: Upload,
    same_request: bool,
    status: StatusCode,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    if !same_request {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok((
        status,
        Json(DocumentUpload {
            access: member,
            document: upload.document,
            version: upload.version,
        }),
    ))
}
