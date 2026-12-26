use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use sqlx::{Postgres, Transaction};

use super::{
    TITLE_LIMIT,
    ingest::{
        bind_request, configured, receive, same_document_upload, store_and_finish, store_version,
        upload_by_request,
    },
    settings::DocumentLimits,
    storage::{discard_unreferenced, documents_operator, storage, workspace_document},
    types::{
        Classification, DocumentUpload, NewDocument, NewDocumentFields, NewVersion, OwnerCheck,
        Received, Staged, Upload,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    errors::{conflict, database_input, database_unavailable, invalid},
    validation::{positive_id, text},
};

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
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the allow-list, and the file name extension and contents must match it.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = DocumentUpload),
        (status = 201, description = "Document and its first version stored", body = DocumentUpload),
        (status = 400, description = "Invalid metadata, a file name with control or bidirectional characters, an empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused; a role refusal is recorded", body = ApiError),
        (status = 404, description = "Documents or the requested owner are unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "Document could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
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
    let (tx, member, _) = new_document_scope(&state, &headers, input.as_ref()).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    storage(&state)?;
    let limits = configured(limits);
    let received = receive(
        &state,
        &member,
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
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the allow-list, and the file name extension and contents must match it.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original version for the exact request", body = DocumentUpload),
        (status = 201, description = "New immutable version stored; earlier versions are unchanged", body = DocumentUpload),
        (status = 400, description = "Invalid metadata, a file name with control or bidirectional characters, an empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused; a role refusal is recorded", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "Version could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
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
    let (tx, member, _) = new_version_scope(&state, &headers, &id, input.as_ref(), false).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    storage(&state)?;
    let limits = configured(limits);
    let received = receive(
        &state,
        &member,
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

pub(super) async fn finish(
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
