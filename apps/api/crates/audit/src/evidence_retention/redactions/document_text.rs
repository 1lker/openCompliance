use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::json;

use super::{
    csv::redact_csv_terms_bounded,
    masking::{
        map_import_file_error, normalize_redact_terms, normalize_redacted_fields,
        redacted_text_file_name,
    },
    store::{
        insert_document_redaction, load_doc_version, load_doc_version_for_share,
        load_redaction_by_request, redacted_attachment,
    },
    text_matcher::replace_case_insensitive_terms_bounded,
    types::{
        CreateTextDocumentRedactionRequest, DIGEST_PREFIX, DownloadRedactionRow, RedactionRecord,
        RedactionResponse,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{conflict, database_unavailable, invalid, not_found},
    evidence_documents::{self, settings::DocumentLimits},
    evidence_retention::types::{bind_actor, canonical_request_digest},
    limits::TEXT_MAX,
    people, valid_id,
    validation::{positive_id, text},
};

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
    let original_bytes = evidence_documents::read_stored_or_tombstoned(
        &state.pool,
        store,
        evidence_documents::StoredBlobRow::DocumentVersion {
            workspace_id: &member.workspace_id,
            document_id,
            version,
        },
        &version_meta.content_digest,
        ErrorCode::DocumentUnavailable,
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
    evidence_documents::require_readable(&mut tx, &member, document_id).await?;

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
    let file = evidence_documents::stored_pieces_or_tombstoned(
        &mut *tx,
        store,
        evidence_documents::StoredBlobRow::DocumentRedaction {
            workspace_id: &member.workspace_id,
            redaction_id,
        },
        &row.redacted_content_digest,
        ErrorCode::DocumentUnavailable,
    )
    .await?;
    evidence_documents::record_download(&mut tx, &member, document_id, version).await?;
    tx.commit().await.map_err(database_unavailable)?;

    Ok(redacted_attachment(
        &row.redacted_content_type,
        &row.redacted_file_name,
        file,
        &row.original_digest,
        &row.redacted_digest,
    ))
}
