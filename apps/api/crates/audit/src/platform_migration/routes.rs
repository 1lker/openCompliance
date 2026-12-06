//! HTTP handlers for platform migration preview, confirmed import, import history, and reports.
//!
//! Every route is admitted by `route_guard` with `Members(MANAGE_PROGRAM)` and checked inside
//! each handler with `access::guard(&state, &headers)` (which holds the sign-in policy lock on
//! writes). All queries are scoped strictly to `member.workspace_id`.

use std::{future::poll_fn, pin::Pin};

use axum::{
    Extension, Json,
    body::{Body, Bytes, HttpBody},
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{Datelike, NaiveDate, Utc};
use serde::Deserialize;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{invalid, not_found, positive_id},
    evidence_documents::{self, Classification, settings::DocumentLimits, unsafe_file_name_char},
    evidence_store, valid_id,
};

use super::{
    archive::{ArchiveError, ParsedArchive, parse_ciso_backup_archive},
    constants::{
        DEFAULT_LIST_PAGE_SIZE, DEFAULT_REPORT_PAGE_SIZE, FILE_NAME_MAX, MAX_ARCHIVE_UPLOAD_BYTES,
        MAX_LIST_PAGE_SIZE, MAX_REPORT_PAGE_SIZE,
    },
    execute::{execute_import, list_imports, read_report},
    plan::{MigrationOptions, build_plan},
    types::{
        MigrationImportPage, MigrationObservationPeriod, MigrationPreviewResponse,
        MigrationReportResponse, MigrationSourcePlatform,
    },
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
pub struct PreviewMigrationQuery {
    source_platform: String,
    file_name: Option<String>,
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
    headers: HeaderMap,
    query: Result<Query<ListMigrationsQuery>, QueryRejection>,
) -> Result<Json<MigrationImportPage>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let limit = match query.limit {
        Some(value) if (1..=MAX_LIST_PAGE_SIZE as u16).contains(&value) => usize::from(value),
        Some(_) => return Err(invalid()),
        None => DEFAULT_LIST_PAGE_SIZE,
    };
    let (imports, next_before) = list_imports(&mut tx, &member, before, limit).await?;
    tx.commit().await.map_err(access::unavailable)?;
    let doc_limits = evidence_documents::configured(limits);
    Ok(Json(MigrationImportPage {
        access: member,
        document_storage_available: state.evidence_store.is_some(),
        max_archive_bytes: MAX_ARCHIVE_UPLOAD_BYTES,
        max_evidence_file_bytes: doc_limits.max_bytes(),
        allowed_evidence_types: doc_limits.content_types().to_vec(),
        imports,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/migrations/preview", operation_id = "previewPlatformMigration",
    params(
        ("sourcePlatform" = MigrationSourcePlatform, Query, description = "Source compliance platform (ciso_assistant)"),
        ("fileName" = Option<String>, Query, description = "Original archive file name for display"),
        ("periodFrom" = Option<NaiveDate>, Query, description = "First included UTC date of an operating observation period; requires periodUntil, not with asOfOn"),
        ("periodUntil" = Option<NaiveDate>, Query, description = "First excluded UTC date of an operating observation period; requires periodFrom, not with asOfOn"),
        ("asOfOn" = Option<NaiveDate>, Query, description = "Point-in-time UTC cutoff (evidence dated on or before this date); not with periodFrom/periodUntil"),
        ("defaultClassification" = Option<Classification>, Query, description = "Classification assigned to imported evidence documents; defaults to confidential"),
        ("defaultNextReviewOn" = Option<NaiveDate>, Query, description = "Next review date assigned to imported controls; defaults to today UTC"),
        ("includeOutsidePeriodEvidence" = Option<bool>, Query, description = "Whether evidence dated outside the observation period would still be imported; defaults to false")
    ),
    request_body(content = Vec<u8>, description = "Gzipped tar archive (.tar.gz) from CISO Assistant clica.py backup-full", content_type = "application/gzip"),
    responses(
        (status = 200, description = "Dry-run preview naming preserved records, missing links, unsupported fields and files, outside-period evidence, and provenance-only items; zero mutations performed", body = MigrationPreviewResponse),
        (status = 400, description = "Invalid options, empty archive, or malformed/unsafe CISO Assistant archive", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Migrations unavailable in this scope", body = ApiError),
        (status = 413, description = "Archive exceeds the upload or bounded decompression size limit", body = ApiError),
        (status = 500, description = "Preview could not be computed", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    query: Result<Query<PreviewMigrationQuery>, QueryRejection>,
    body: Body,
) -> Result<Json<MigrationPreviewResponse>, ApiFailure> {
    // Check session/capability and validate query before streaming bytes (no connection held during read).
    let (tx, initial_member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let options = parse_options(
        &query.source_platform,
        query.file_name.as_deref(),
        query.period_from,
        query.period_until,
        query.as_of_on,
        query.default_classification,
        query.default_next_review_on,
        query.include_outside_period_evidence,
    )?;
    drop(tx);

    let archive = receive_and_parse_archive(body).await?;
    let doc_limits = evidence_documents::configured(limits);

    let (mut tx, member) = access::guard(&state, &headers).await?;
    if member.workspace_id != initial_member.workspace_id
        || member.member_id != initial_member.member_id
    {
        return Err(api_error(StatusCode::UNAUTHORIZED, "session_ended"));
    }
    let plan = build_plan(&mut tx, &member, &doc_limits, &archive, &options).await?;
    // Explicitly drop without committing: preview performs zero writes.
    drop(tx);

    Ok(Json(plan.into_preview_response(member, &options)))
}

#[utoipa::path(
    post, path = "/api/migrations", operation_id = "runPlatformMigration",
    params(
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this migration request"),
        ("sourcePlatform" = MigrationSourcePlatform, Query, description = "Source compliance platform (ciso_assistant)"),
        ("fileName" = Option<String>, Query, description = "Original archive file name for display"),
        ("periodFrom" = Option<NaiveDate>, Query, description = "First included UTC date of an operating observation period"),
        ("periodUntil" = Option<NaiveDate>, Query, description = "First excluded UTC date of an operating observation period"),
        ("asOfOn" = Option<NaiveDate>, Query, description = "Point-in-time UTC cutoff"),
        ("defaultClassification" = Option<Classification>, Query, description = "Classification assigned to imported evidence documents; defaults to confidential"),
        ("defaultNextReviewOn" = Option<NaiveDate>, Query, description = "Next review date assigned to imported controls; defaults to today UTC"),
        ("includeOutsidePeriodEvidence" = Option<bool>, Query, description = "Whether evidence outside the observation period is still imported; defaults to false"),
        ("expectedArchiveDigest" = Option<String>, Query, description = "Optional sha256:<64-hex> digest from preview; import is refused with 409 if the archive changed")
    ),
    request_body(content = Vec<u8>, description = "Gzipped tar archive (.tar.gz) from CISO Assistant clica.py backup-full", content_type = "application/gzip"),
    responses(
        (status = 200, description = "Identical archive and options (or exact requestId) were already imported; returns the persisted report with zero duplicate records", body = MigrationReportResponse),
        (status = 201, description = "Migration completed and persisted report recorded", body = MigrationReportResponse),
        (status = 400, description = "Invalid parameters, empty archive, or malformed/unsafe archive", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Workspace or migrations unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused with different inputs, or archive digest differs from preview", body = ApiError),
        (status = 413, description = "Archive exceeds the upload or bounded decompression size limit", body = ApiError),
        (status = 500, description = "Migration could not be recorded", body = ApiError),
        (status = 503, description = "Private document storage is required for evidence files in this archive", body = ApiError)
    )
)]
pub async fn run(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    query: Result<Query<RunMigrationQuery>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<MigrationReportResponse>), ApiFailure> {
    // Guard and validate request binding before streaming body (holds policy lock during check).
    let (tx, initial_member) = access::guard(&state, &headers).await?;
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
    let options = parse_options(
        &query.source_platform,
        query.file_name.as_deref(),
        query.period_from,
        query.period_until,
        query.as_of_on,
        query.default_classification,
        query.default_next_review_on,
        query.include_outside_period_evidence,
    )?;
    tx.commit().await.map_err(access::unavailable)?;

    let archive = receive_and_parse_archive(body).await?;
    if let Some(expected) = expected_digest
        && expected != archive.archive_digest
    {
        return Err(api_error(StatusCode::CONFLICT, "archive_digest_mismatch"));
    }

    let doc_limits = evidence_documents::configured(limits);
    // Re-acquire guard + sign-in policy lock for the full atomic write transaction.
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
        &archive,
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
) -> Result<Json<MigrationReportResponse>, ApiFailure> {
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
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(report))
}

fn bind_write_request(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), ApiFailure> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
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
) -> Result<MigrationOptions, ApiFailure> {
    let source_platform =
        MigrationSourcePlatform::parse(source_platform_raw).ok_or_else(invalid)?;
    let archive_file_name = match file_name_raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > FILE_NAME_MAX
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.chars().any(unsafe_file_name_char)
            {
                return Err(invalid());
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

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
        (None, None, Some(as_of))
            if valid_date(as_of) && as_of.succ_opt().is_some() =>
        {
            Some(MigrationObservationPeriod::AsOf { as_of_on: as_of })
        }
        _ => return Err(invalid()),
    };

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
    })
}

fn valid_date(date: NaiveDate) -> bool {
    (1..=9999).contains(&date.year())
}

fn parse_expected_digest(raw: &str) -> Result<String, ApiFailure> {
    let normalized = raw.trim().to_ascii_lowercase();
    let hex = normalized
        .strip_prefix(DIGEST_PREFIX)
        .ok_or_else(invalid)?;
    evidence_store::validate_digest(hex).map_err(|_| invalid())?;
    Ok(hex.to_owned())
}

async fn receive_and_parse_archive(body: Body) -> Result<ParsedArchive, ApiFailure> {
    let bytes = read_limited(body, MAX_ARCHIVE_UPLOAD_BYTES).await?;
    if bytes.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "archive_empty"));
    }
    tokio::task::spawn_blocking(move || parse_ciso_backup_archive(&bytes))
        .await
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "migration_failed"))?
        .map_err(map_archive_error)
}

fn map_archive_error(error: ArchiveError) -> ApiFailure {
    match error {
        ArchiveError::Empty => api_error(StatusCode::BAD_REQUEST, error.code()),
        ArchiveError::TooLarge => api_error(StatusCode::PAYLOAD_TOO_LARGE, error.code()),
        ArchiveError::Invalid(_) => api_error(StatusCode::BAD_REQUEST, error.code()),
    }
}

async fn read_limited(mut body: Body, max_bytes: usize) -> Result<Bytes, ApiFailure> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let Ok(data) = frame.map_err(|_| invalid())?.into_data() else {
            continue;
        };
        let remaining = max_bytes.checked_sub(bytes.len()).unwrap_or(0);
        if data.len() > remaining {
            return Err(api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "archive_too_large",
            ));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Bytes::from(bytes))
}
