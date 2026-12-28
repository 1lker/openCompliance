use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use serde_json::json;

use super::{
    masking::{
        declared_content_type, map_import_file_error, parse_redacted_fields_csv,
        parse_sha256_prefixed,
    },
    store::{
        insert_document_redaction, load_doc_version, load_doc_version_for_share,
        load_redaction_by_request,
    },
    types::{
        DIGEST_PREFIX, DocumentRedactionListResponse, REDACTION_COLUMNS, RedactionListQuery,
        RedactionRecord, RedactionResponse, RedactionRow, UploadDocumentRedactionQuery,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, database_unavailable, invalid, not_found},
    evidence_documents::{self, settings::DocumentLimits},
    evidence_retention::types::{PAGE_SIZE, bind_actor, canonical_request_digest},
    limits::TEXT_MAX,
    malware_scan, people, valid_id,
    validation::{positive_id, text},
};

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
    evidence_documents::require_readable(&mut tx, &member, document_id).await?;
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

    let mut rows: Vec<RedactionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
    )))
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
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "Redacted derivative could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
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
    malware_scan::check(&state.pool, &member, &verified.file_name, &bytes).await?;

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
