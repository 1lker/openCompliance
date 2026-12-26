//! HTTP handlers for platform migration staged uploads, preview, confirmed import, import history,
//! and reports.
//!
//! Every route is admitted by `route_guard` with `Members(MANAGE_PROGRAM)` and checked inside
//! each handler with `access::guard(&state, &headers)` (which holds the sign-in policy lock on
//! writes). All queries are scoped strictly to `member.workspace_id`.

use std::{
    fs::File,
    future::poll_fn,
    io::{BufReader, ErrorKind, Read},
    pin::Pin,
};

use axum::{
    Extension, Json,
    body::{Body, Bytes, HttpBody},
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{Datelike, NaiveDate, Utc};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};
use tokio::sync::OwnedSemaphorePermit;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connection_wait,
    errors::{self, conflict, invalid, not_found},
    evidence_documents::{self, Classification, settings::DocumentLimits},
    evidence_store, file_turns, valid_id,
    validation::positive_id,
};

use super::{
    archive::{ArchiveError, parse_ciso_backup_archive, parse_ciso_backup_reader},
    constants::{
        DEFAULT_LIST_PAGE_SIZE, DEFAULT_REPORT_PAGE_SIZE, MAX_ARCHIVE_UPLOAD_BYTES,
        MAX_LIST_PAGE_SIZE, MAX_REPORT_PAGE_SIZE,
    },
    drata_snapshot::{parse_drata_snapshot, parse_drata_snapshot_reader},
    execute::{ParsedMigrationSource, execute_import, list_imports, read_report},
    plan::MigrationOptions,
    types::{
        CreateMigrationUploadRequest, MigrationImportPage, MigrationObservationPeriod,
        MigrationPreviewResponse, MigrationReportResponse, MigrationSourcePlatform,
        MigrationUploadSession,
    },
    uploads::{self, MigrationUploadConfig},
};

const DIGEST_PREFIX: &str = "sha256:";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListMigrationsQuery {
    before: Option<String>,
    limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MigrationReportQuery {
    limit: Option<u16>,
    after_link_id: Option<String>,
    after_unresolved_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendMigrationUploadChunkQuery {
    offset: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewMigrationQuery {
    source_platform: String,
    file_name: Option<String>,
    upload_id: Option<String>,
    period_from: Option<NaiveDate>,
    period_until: Option<NaiveDate>,
    as_of_on: Option<NaiveDate>,
    default_classification: Option<Classification>,
    default_next_review_on: Option<NaiveDate>,
    include_outside_period_evidence: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunMigrationQuery {
    workspace_id: String,
    member_id: String,
    request_id: String,
    source_platform: String,
    file_name: Option<String>,
    upload_id: Option<String>,
    period_from: Option<NaiveDate>,
    period_until: Option<NaiveDate>,
    as_of_on: Option<NaiveDate>,
    default_classification: Option<Classification>,
    default_next_review_on: Option<NaiveDate>,
    include_outside_period_evidence: Option<bool>,
    expected_archive_digest: Option<String>,
}

#[utoipa::path(
    get, path = "/api/migrations", operation_id = "listPlatformMigrations",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("limit" = Option<u16>, Query, description = "Page size from 1 to 100. Defaults to 30.")
    ),
    responses(
        (status = 200, description = "Past platform migrations in the workspace, newest first, with upload and evidence store limits", body = MigrationImportPage),
        (status = 400, description = "Invalid page cursor or limit", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Migrations unavailable in this scope", body = ApiError),
        (status = 500, description = "Migrations could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    upload_config: Option<Extension<MigrationUploadConfig>>,
    headers: HeaderMap,
    query: Result<Query<ListMigrationsQuery>, QueryRejection>,
) -> Result<Json<MigrationImportPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let limit = match query.limit {
        Some(value) if (1..=MAX_LIST_PAGE_SIZE as u16).contains(&value) => usize::from(value),
        Some(_) => return Err(invalid()),
        None => DEFAULT_LIST_PAGE_SIZE,
    };
    let (imports, next_before) = list_imports(&mut tx, &member, before, limit).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let doc_limits = evidence_documents::configured(limits);
    let upload_config = uploads::configured(upload_config);
    Ok(Json(MigrationImportPage {
        access: member,
        document_storage_available: state.evidence_store.is_some(),
        max_archive_bytes: MAX_ARCHIVE_UPLOAD_BYTES,
        max_chunk_bytes: MAX_ARCHIVE_UPLOAD_BYTES,
        max_staged_archive_bytes: upload_config.max_staged_archive_bytes(),
        max_evidence_file_bytes: doc_limits.max_bytes(),
        allowed_evidence_types: doc_limits.content_types().to_vec(),
        imports,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/migrations/uploads", operation_id = "createMigrationUpload",
    request_body = CreateMigrationUploadRequest,
    responses(
        (status = 201, description = "Staged chunked upload session opened for a migration archive", body = MigrationUploadSession),
        (status = 400, description = "Invalid platform or file name", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Migrations unavailable in this scope", body = ApiError),
        (status = 500, description = "Upload session could not be opened", body = ApiError)
    )
)]
pub async fn create_upload(
    State(state): State<AppState>,
    upload_config: Option<Extension<MigrationUploadConfig>>,
    headers: HeaderMap,
    payload: Result<Json<CreateMigrationUploadRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<MigrationUploadSession>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    let file_name = parse_file_name(payload.file_name.as_deref())?;
    let upload_config = uploads::configured(upload_config);

    let expired_ids = uploads::purge_expired_sessions(&mut tx).await?;
    let live_ids = uploads::live_session_ids(&mut tx).await?;
    let upload_id = uploads::generate_upload_id()?;
    let row = uploads::insert_session(
        &mut tx,
        &member,
        &upload_id,
        payload.source_platform,
        file_name.as_deref(),
    )
    .await?;

    let create_config = upload_config.clone();
    let create_id = upload_id.clone();
    let created_on_disk = tokio::task::spawn_blocking(move || {
        uploads::create_staged_file(&create_config, &create_id)
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))?;
    if let Err(error) = created_on_disk {
        uploads::log_unusable_directory(upload_config.directory(), &error);
        let _ = tx.rollback().await;
        return Err(AppError::internal(ErrorCode::MigrationFailed));
    }

    if let Err(error) = tx.commit().await {
        let cleanup_config = upload_config.clone();
        let cleanup_id = upload_id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            uploads::remove_staged_file(&cleanup_config, &cleanup_id);
        })
        .await;
        return Err(errors::database_unavailable(error));
    }

    let sweep_config = upload_config.clone();
    let _ = tokio::task::spawn_blocking(move || {
        for expired_id in expired_ids {
            uploads::remove_staged_file(&sweep_config, &expired_id);
        }
        uploads::remove_orphan_staged_files(&sweep_config, &live_ids);
    })
    .await;

    Ok((
        StatusCode::CREATED,
        Json(row.into_dto(member, &upload_config)?),
    ))
}

#[utoipa::path(
    put, path = "/api/migrations/uploads/{uploadId}/chunks", operation_id = "appendMigrationUploadChunk",
    params(
        ("uploadId" = String, Path, description = "Upload session ID returned by POST /api/migrations/uploads"),
        ("offset" = u64, Query, description = "Exact byte offset matching the session's current uploadedBytes")
    ),
    request_body(content = Vec<u8>, description = "Next raw byte chunk (1 byte up to maxChunkBytes)", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Chunk appended to the staged migration archive", body = MigrationUploadSession),
        (status = 400, description = "Invalid upload ID, missing offset, or empty chunk", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Upload session not found or expired in this workspace", body = ApiError),
        (status = 409, description = "Chunk offset does not match the session's current uploadedBytes", body = ApiError),
        (status = 413, description = "Chunk exceeds maxChunkBytes or total exceeds configured maxStagedArchiveBytes", body = ApiError),
        (status = 500, description = "Chunk could not be staged", body = ApiError)
    )
)]
pub async fn append_upload_chunk(
    State(state): State<AppState>,
    upload_config: Option<Extension<MigrationUploadConfig>>,
    Path(upload_id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<AppendMigrationUploadChunkQuery>, QueryRejection>,
    body: Body,
) -> Result<Json<MigrationUploadSession>, AppError> {
    // Verify session/capability, upload ownership, and expected offset before streaming chunk bytes.
    let (mut tx, initial_member) = access::guard(&state, &headers).await?;
    if !uploads::is_valid_upload_id(&upload_id) {
        return Err(invalid());
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let upload_config = uploads::configured(upload_config);
    let session = uploads::read_session(&mut tx, &initial_member, &upload_id, false).await?;
    if session.total_bytes_u64()? != query.offset {
        return Err(conflict(ErrorCode::UploadOffsetMismatch));
    }
    if let Some(limit) = upload_config.max_staged_archive_bytes()
        && query.offset >= limit
    {
        return Err(AppError::payload_too_large(ErrorCode::ArchiveTooLarge));
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    let chunk = read_limited(body, MAX_ARCHIVE_UPLOAD_BYTES).await?;
    if chunk.is_empty() {
        return Err(errors::invalid_code(ErrorCode::ArchiveEmpty));
    }

    // Re-acquire guard + sign-in policy lock and serialize concurrent appends via FOR UPDATE.
    connection_wait::restart();
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if member.workspace_id != initial_member.workspace_id
        || member.member_id != initial_member.member_id
    {
        return Err(errors::unauthorized(ErrorCode::SessionEnded));
    }
    let locked = uploads::read_session(&mut tx, &member, &upload_id, true).await?;
    if locked.total_bytes_u64()? != query.offset {
        return Err(conflict(ErrorCode::UploadOffsetMismatch));
    }
    let new_total = query
        .offset
        .checked_add(chunk.len() as u64)
        .ok_or_else(|| AppError::payload_too_large(ErrorCode::ArchiveTooLarge))?;
    if let Some(limit) = upload_config.max_staged_archive_bytes()
        && new_total > limit
    {
        return Err(AppError::payload_too_large(ErrorCode::ArchiveTooLarge));
    }
    let new_total_i64 = i64::try_from(new_total)
        .map_err(|_| AppError::payload_too_large(ErrorCode::ArchiveTooLarge))?;
    let new_chunk_count = locked
        .chunk_count
        .checked_add(1)
        .ok_or_else(|| AppError::payload_too_large(ErrorCode::ArchiveTooLarge))?;

    let write_config = upload_config.clone();
    let write_id = upload_id.clone();
    let write_offset = query.offset;
    let write_result = tokio::task::spawn_blocking(move || {
        uploads::write_chunk_at_offset(&write_config, &write_id, write_offset, &chunk)
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))?;
    if let Err(error) = write_result {
        return Err(if error.kind() == ErrorKind::NotFound {
            not_found()
        } else {
            AppError::internal(ErrorCode::MigrationFailed)
        });
    }

    let updated =
        uploads::advance_session(&mut tx, &member, &upload_id, new_total_i64, new_chunk_count)
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(updated.into_dto(member, &upload_config)?))
}

#[utoipa::path(
    delete, path = "/api/migrations/uploads/{uploadId}", operation_id = "deleteMigrationUpload",
    params(
        ("uploadId" = String, Path, description = "Upload session ID to discard")
    ),
    responses(
        (status = 204, description = "Staged upload session and temporary file discarded"),
        (status = 400, description = "Invalid upload ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Upload session not found in this workspace", body = ApiError),
        (status = 500, description = "Upload session could not be removed", body = ApiError)
    )
)]
pub async fn delete_upload(
    State(state): State<AppState>,
    upload_config: Option<Extension<MigrationUploadConfig>>,
    Path(upload_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    if !uploads::is_valid_upload_id(&upload_id) {
        return Err(invalid());
    }
    let upload_config = uploads::configured(upload_config);
    discard_upload(tx, &member, &upload_config, &upload_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends a staged upload: its session, then its file.
async fn discard_upload(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    upload_config: &MigrationUploadConfig,
    upload_id: &str,
) -> Result<(), AppError> {
    uploads::delete_session(&mut tx, member, upload_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let upload_config = upload_config.clone();
    let remove_id = upload_id.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        uploads::remove_staged_file(&upload_config, &remove_id);
    })
    .await;
    Ok(())
}

#[utoipa::path(
    post, path = "/api/migrations/preview", operation_id = "previewPlatformMigration",
    params(
        ("sourcePlatform" = MigrationSourcePlatform, Query, description = "Source compliance platform (ciso_assistant or drata)"),
        ("fileName" = Option<String>, Query, description = "Original archive file name for display"),
        ("uploadId" = Option<String>, Query, description = "Optional staged upload ID from POST /api/migrations/uploads; when set, send an empty request body"),
        ("periodFrom" = Option<NaiveDate>, Query, description = "First included UTC date of an operating observation period; requires periodUntil, not with asOfOn"),
        ("periodUntil" = Option<NaiveDate>, Query, description = "First excluded UTC date of an operating observation period; requires periodFrom, not with asOfOn"),
        ("asOfOn" = Option<NaiveDate>, Query, description = "Point-in-time UTC cutoff (evidence dated on or before this date); not with periodFrom/periodUntil"),
        ("defaultClassification" = Option<Classification>, Query, description = "Classification assigned to imported evidence documents; defaults to confidential"),
        ("defaultNextReviewOn" = Option<NaiveDate>, Query, description = "Next review date assigned to imported controls; defaults to today UTC"),
        ("includeOutsidePeriodEvidence" = Option<bool>, Query, description = "Whether evidence dated outside the observation period would still be imported; defaults to false")
    ),
    request_body(
        description = "Gzipped tar archive (.tar.gz) or Drata snapshot (.tar.gz or .json) when uploadId is omitted; empty body when uploadId is provided",
        content(
            (Option<Vec<u8>> = "application/gzip"),
            (Option<serde_json::Value> = "application/json")
        )
    ),
    responses(
        (status = 200, description = "Dry-run preview naming preserved records, missing links, unsupported fields and files, outside-period evidence, and provenance-only items; zero mutations performed", body = MigrationPreviewResponse),
        (status = 400, description = "Invalid options, empty archive, or malformed/unsafe source archive", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Migrations unavailable in this scope, or staged uploadId not found", body = ApiError),
        (status = 413, description = "Archive exceeds the upload or bounded decompression size limit", body = ApiError),
        (status = 500, description = "Preview could not be computed", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    upload_config: Option<Extension<MigrationUploadConfig>>,
    headers: HeaderMap,
    query: Result<Query<PreviewMigrationQuery>, QueryRejection>,
    body: Body,
) -> Result<Json<MigrationPreviewResponse>, AppError> {
    // Check session/capability and validate query before reading bytes (no connection held during read).
    let (mut tx, initial_member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let mut options = parse_options(
        &query.source_platform,
        query.file_name.as_deref(),
        query.period_from,
        query.period_until,
        query.as_of_on,
        query.default_classification,
        query.default_next_review_on,
        query.include_outside_period_evidence,
    )?;
    let upload_config = uploads::configured(upload_config);
    let staged_input = match query.upload_id.as_deref() {
        Some(upload_id) => {
            Some(resolve_staged_session(&mut tx, &initial_member, upload_id, &mut options).await?)
        }
        None => None,
    };
    drop(tx);

    // The evidence files stay in memory, and the turn with them, until the request is answered.
    let (source, _turn) = match staged_input {
        Some((upload_id, total_bytes)) => {
            require_empty_body(body).await?;
            let (source, turn) = parse_staged_source(
                &upload_config,
                &upload_id,
                total_bytes,
                options.source_platform,
            )
            .await?;
            (source, Some(turn))
        }
        None => (
            receive_and_parse_source(body, options.source_platform).await?,
            None,
        ),
    };

    let doc_limits = evidence_documents::configured(limits);

    connection_wait::restart();
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if member.workspace_id != initial_member.workspace_id
        || member.member_id != initial_member.member_id
    {
        return Err(errors::unauthorized(ErrorCode::SessionEnded));
    }
    let snapshot = source
        .load_workspace_snapshot(&mut tx, &member, &options)
        .await?;
    // Release the database connection before CPU-bound planning and policy HTML conversion;
    // preview performs zero writes.
    drop(tx);

    let member_for_plan = member.clone();
    let options_for_plan = options.clone();
    let plan = tokio::task::spawn_blocking(move || {
        source.plan_with_snapshot(snapshot, &member_for_plan, &doc_limits, &options_for_plan)
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))??;

    Ok(Json(plan.into_preview_response(member, &options)))
}

#[utoipa::path(
    post, path = "/api/migrations", operation_id = "runPlatformMigration",
    params(
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this migration request"),
        ("sourcePlatform" = MigrationSourcePlatform, Query, description = "Source compliance platform (ciso_assistant or drata)"),
        ("fileName" = Option<String>, Query, description = "Original archive file name for display"),
        ("uploadId" = Option<String>, Query, description = "Optional staged upload ID from POST /api/migrations/uploads; when set, send an empty request body"),
        ("periodFrom" = Option<NaiveDate>, Query, description = "First included UTC date of an operating observation period"),
        ("periodUntil" = Option<NaiveDate>, Query, description = "First excluded UTC date of an operating observation period"),
        ("asOfOn" = Option<NaiveDate>, Query, description = "Point-in-time UTC cutoff"),
        ("defaultClassification" = Option<Classification>, Query, description = "Classification assigned to imported evidence documents; defaults to confidential"),
        ("defaultNextReviewOn" = Option<NaiveDate>, Query, description = "Next review date assigned to imported controls; defaults to today UTC"),
        ("includeOutsidePeriodEvidence" = Option<bool>, Query, description = "Whether evidence outside the observation period is still imported; defaults to false"),
        ("expectedArchiveDigest" = Option<String>, Query, description = "Optional sha256:<64-hex> digest from preview; import is refused with 409 if the archive changed")
    ),
    request_body(
        description = "Gzipped tar archive (.tar.gz) or Drata snapshot (.tar.gz or .json) when uploadId is omitted; empty body when uploadId is provided",
        content(
            (Option<Vec<u8>> = "application/gzip"),
            (Option<serde_json::Value> = "application/json")
        )
    ),
    responses(
        (status = 200, description = "Identical archive and options (or exact requestId) were already imported; returns the persisted report with zero duplicate records", body = MigrationReportResponse),
        (status = 201, description = "Migration completed and persisted report recorded", body = MigrationReportResponse),
        (status = 400, description = "Invalid parameters, empty archive, or malformed/unsafe archive", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Workspace or migrations unavailable in this scope, or staged uploadId not found", body = ApiError),
        (status = 409, description = "Request ID reused with different inputs, or archive digest differs from preview", body = ApiError),
        (status = 413, description = "Archive exceeds the upload or bounded decompression size limit", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored, and a staged upload is discarded", body = ApiError),
        (status = 500, description = "Migration could not be recorded", body = ApiError),
        (status = 503, description = "Private document storage is required for evidence files in this archive, or the malware scanner did not answer (malware_scanner_unavailable); a staged upload stays for another try", body = ApiError)
    )
)]
pub async fn run(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    upload_config: Option<Extension<MigrationUploadConfig>>,
    headers: HeaderMap,
    query: Result<Query<RunMigrationQuery>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<MigrationReportResponse>), AppError> {
    // Guard and validate request binding before reading body (holds policy lock during check).
    let (mut tx, initial_member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    bind_write_request(
        &initial_member,
        &query.workspace_id,
        &query.member_id,
        &query.request_id,
    )?;
    let expected_digest = query
        .expected_archive_digest
        .as_deref()
        .map(parse_expected_digest)
        .transpose()?;
    let mut options = parse_options(
        &query.source_platform,
        query.file_name.as_deref(),
        query.period_from,
        query.period_until,
        query.as_of_on,
        query.default_classification,
        query.default_next_review_on,
        query.include_outside_period_evidence,
    )?;
    let upload_config = uploads::configured(upload_config);
    let staged_input = match query.upload_id.as_deref() {
        Some(upload_id) => {
            Some(resolve_staged_session(&mut tx, &initial_member, upload_id, &mut options).await?)
        }
        None => None,
    };
    tx.commit().await.map_err(errors::database_unavailable)?;

    // The evidence files stay in memory, and the turn with them, until the request is answered.
    let (source, _turn) = match staged_input {
        Some((upload_id, total_bytes)) => {
            require_empty_body(body).await?;
            let (source, turn) = parse_staged_source(
                &upload_config,
                &upload_id,
                total_bytes,
                options.source_platform,
            )
            .await?;
            (source, Some(turn))
        }
        None => (
            receive_and_parse_source(body, options.source_platform).await?,
            None,
        ),
    };
    if let Some(expected) = expected_digest
        && expected != source.archive_digest()
    {
        return Err(conflict(ErrorCode::ArchiveDigestMismatch));
    }

    if let Err(refusal) = source.check_files(&state, &initial_member).await {
        // A file the scanner refused is refused again, so its archive does not wait on the disk for
        // the session to expire. While the scanner is away the archive stays for another try.
        if refusal.status() == StatusCode::UNPROCESSABLE_ENTITY
            && let Some(upload_id) = &query.upload_id
        {
            connection_wait::restart();
            let discarded = async {
                let (tx, member) = access::guard(&state, &headers).await?;
                discard_upload(tx, &member, &upload_config, upload_id).await
            };
            if let Err(error) = discarded.await {
                tracing::warn!(
                    code = %error.code(),
                    "The staged archive of a refused import stays until its session expires"
                );
            }
        }
        return Err(refusal);
    }

    let doc_limits = evidence_documents::configured(limits);
    // Re-acquire guard + sign-in policy lock for the full atomic write transaction.
    connection_wait::restart();
    let (tx, member) = access::guard(&state, &headers).await?;
    bind_write_request(
        &member,
        &query.workspace_id,
        &query.member_id,
        &query.request_id,
    )?;
    let (status, report) = execute_import(
        &state,
        tx,
        member,
        &doc_limits,
        source,
        &options,
        &query.request_id,
    )
    .await?;
    Ok((status, Json(report)))
}

#[utoipa::path(
    get, path = "/api/migrations/{id}", operation_id = "getPlatformMigration",
    params(
        ("id" = String, Path, description = "Migration import ID"),
        ("limit" = Option<u16>, Query, description = "Maximum sourceLinks and unresolvedItems per page (1 to 500, default 200)"),
        ("afterLinkId" = Option<String>, Query, description = "Use nextAfterLinkId from the preceding page"),
        ("afterUnresolvedId" = Option<String>, Query, description = "Use nextAfterUnresolvedId from the preceding page")
    ),
    responses(
        (status = 200, description = "Persisted post-import report linking migrated records to source IDs and giving the reason for every unresolved item", body = MigrationReportResponse),
        (status = 400, description = "Invalid migration ID, limit, or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Migration import not found in this workspace", body = ApiError),
        (status = 500, description = "Migration report could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<MigrationReportQuery>, QueryRejection>,
) -> Result<Json<MigrationReportResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let limit = match query.limit {
        Some(value) if (1..=MAX_REPORT_PAGE_SIZE as u16).contains(&value) => usize::from(value),
        Some(_) => return Err(invalid()),
        None => DEFAULT_REPORT_PAGE_SIZE,
    };
    let after_link_id = query
        .after_link_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let after_unresolved_id = query
        .after_unresolved_id
        .as_deref()
        .map(positive_id)
        .transpose()?;

    let report = read_report(
        &mut tx,
        &member,
        id,
        false,
        limit,
        after_link_id,
        after_unresolved_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(report))
}

async fn resolve_staged_session(
    connection: &mut sqlx::PgConnection,
    member: &Member,
    upload_id: &str,
    options: &mut MigrationOptions,
) -> Result<(String, u64), AppError> {
    if !uploads::is_valid_upload_id(upload_id) {
        return Err(invalid());
    }
    let session = uploads::read_session(connection, member, upload_id, false).await?;
    if session.platform()? != options.source_platform {
        return Err(invalid());
    }
    let total_bytes = session.total_bytes_u64()?;
    if total_bytes == 0 {
        return Err(errors::invalid_code(ErrorCode::ArchiveEmpty));
    }
    if options.archive_file_name.is_none() {
        options.archive_file_name = session.file_name;
    }
    Ok((session.id, total_bytes))
}

fn bind_write_request(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

fn parse_file_name(file_name_raw: Option<&str>) -> Result<Option<String>, AppError> {
    file_name_raw
        .map(|raw| evidence_documents::validate_file_name(raw).map_err(|_| invalid()))
        .transpose()
}

#[allow(clippy::too_many_arguments)]
fn parse_options(
    source_platform_raw: &str,
    file_name_raw: Option<&str>,
    period_from: Option<NaiveDate>,
    period_until: Option<NaiveDate>,
    as_of_on: Option<NaiveDate>,
    default_classification: Option<Classification>,
    default_next_review_on: Option<NaiveDate>,
    include_outside_period_evidence: Option<bool>,
) -> Result<MigrationOptions, AppError> {
    let source_platform =
        MigrationSourcePlatform::parse(source_platform_raw).ok_or_else(invalid)?;
    let archive_file_name = parse_file_name(file_name_raw)?;

    let observation_period = match (period_from, period_until, as_of_on) {
        (None, None, None) => None,
        (Some(from), Some(until), None)
            if valid_date(from) && valid_date(until) && from < until =>
        {
            Some(MigrationObservationPeriod::Period {
                period_from: from,
                period_until: until,
            })
        }
        (None, None, Some(as_of)) if valid_date(as_of) && as_of.succ_opt().is_some() => {
            Some(MigrationObservationPeriod::AsOf { as_of_on: as_of })
        }
        _ => return Err(invalid()),
    };

    let is_next_review_named = default_next_review_on.is_some();
    let default_next_review_on = match default_next_review_on {
        Some(date) if valid_date(date) => date,
        Some(_) => return Err(invalid()),
        None => Utc::now().date_naive(),
    };

    Ok(MigrationOptions {
        source_platform,
        archive_file_name,
        observation_period,
        include_outside_period_evidence: include_outside_period_evidence.unwrap_or(false),
        default_classification: default_classification.unwrap_or(Classification::Confidential),
        default_next_review_on,
        is_next_review_named,
    })
}

fn valid_date(date: NaiveDate) -> bool {
    (1..=9999).contains(&date.year())
}

fn parse_expected_digest(raw: &str) -> Result<String, AppError> {
    let normalized = raw.trim().to_ascii_lowercase();
    let hex = normalized.strip_prefix(DIGEST_PREFIX).ok_or_else(invalid)?;
    evidence_store::validate_digest(hex).map_err(|_| invalid())?;
    Ok(hex.to_owned())
}

async fn receive_and_parse_source(
    body: Body,
    platform: MigrationSourcePlatform,
) -> Result<ParsedMigrationSource, AppError> {
    let bytes = read_limited(body, MAX_ARCHIVE_UPLOAD_BYTES).await?;
    if bytes.is_empty() {
        return Err(errors::invalid_code(ErrorCode::ArchiveEmpty));
    }
    tokio::task::spawn_blocking(move || match platform {
        MigrationSourcePlatform::CisoAssistant => parse_ciso_backup_archive(&bytes)
            .map(Box::new)
            .map(ParsedMigrationSource::CisoAssistant),
        MigrationSourcePlatform::Drata => parse_drata_snapshot(&bytes)
            .map(Box::new)
            .map(ParsedMigrationSource::Drata),
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))?
    .map_err(map_archive_error)
}

async fn parse_staged_source(
    upload_config: &MigrationUploadConfig,
    upload_id: &str,
    expected_bytes: u64,
    platform: MigrationSourcePlatform,
) -> Result<(ParsedMigrationSource, OwnedSemaphorePermit), AppError> {
    let config = upload_config.clone();
    let id = upload_id.to_owned();
    let turn = file_turns::migration_archive().await?;
    tokio::task::spawn_blocking(move || {
        let file =
            uploads::open_staged_file_for_read(&config, &id, expected_bytes).map_err(|error| {
                if error.kind() == ErrorKind::NotFound {
                    not_found()
                } else {
                    AppError::internal(ErrorCode::MigrationFailed)
                }
            })?;
        let source =
            parse_staged_file(file, expected_bytes, platform).map_err(map_archive_error)?;
        Ok((source, turn))
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))?
}

pub(crate) fn parse_staged_file(
    file: File,
    expected_bytes: u64,
    platform: MigrationSourcePlatform,
) -> Result<ParsedMigrationSource, ArchiveError> {
    let reader = BufReader::new(file.take(expected_bytes));
    match platform {
        MigrationSourcePlatform::CisoAssistant => parse_ciso_backup_reader(reader, expected_bytes)
            .map(Box::new)
            .map(ParsedMigrationSource::CisoAssistant),
        MigrationSourcePlatform::Drata => parse_drata_snapshot_reader(reader, expected_bytes)
            .map(Box::new)
            .map(ParsedMigrationSource::Drata),
    }
}

fn map_archive_error(error: ArchiveError) -> AppError {
    match error {
        ArchiveError::Empty | ArchiveError::Invalid(_) => errors::invalid_code(error.code()),
        ArchiveError::TooLarge => AppError::payload_too_large(error.code()),
    }
}

async fn require_empty_body(mut body: Body) -> Result<(), AppError> {
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let Ok(data) = frame.map_err(|_| invalid())?.into_data() else {
            continue;
        };
        if !data.is_empty() {
            return Err(invalid());
        }
    }
    Ok(())
}

async fn read_limited(mut body: Body, max_bytes: usize) -> Result<Bytes, AppError> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let Ok(data) = frame.map_err(|_| invalid())?.into_data() else {
            continue;
        };
        let remaining = max_bytes.saturating_sub(bytes.len());
        if data.len() > remaining {
            return Err(AppError::payload_too_large(ErrorCode::ArchiveTooLarge));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Bytes::from(bytes))
}
