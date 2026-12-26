//! HTTP route handlers for full Prowler AWS JSON-OCSF scan imports.

use std::{future::poll_fn, io::Cursor, pin::Pin, sync::Arc};

use axum::{
    Extension, Json,
    body::{Body, HttpBody},
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::Response,
};

use super::{
    catalog::{self, FrameworkTagKind},
    offline::FindingVerificationReceipt,
    parser::{self, ReportedVerdict},
    store::{self, PreparedScanImport},
    types::{
        CatalogQuery, ControlProwlerFindingsQuery, DecideProwlerFrameworkSuggestionRequest,
        DecideProwlerFrameworkSuggestionResponse, ImportUploadQuery, ListFindingsQuery,
        ListScansQuery, ListSuggestionsQuery, ProwlerCatalogCheckView, ProwlerCatalogResponse,
        ProwlerControlFindingsResponse, ProwlerFindingsPage, ProwlerFrameworkSuggestionsPage,
        ProwlerImportErrorBody, ProwlerImportSettingsResponse, ProwlerScanImportDetailResponse,
        ProwlerScanImportPage, ProwlerScanImportResponse, SuggestionStatus,
        UpdateProwlerImportSettingsRequest, supported_releases_view,
    },
    versions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, aws_connector,
    errors::{self, invalid},
    evidence_documents::{
        attachment, discard_unreferenced_object, lock_evidence_object_shared, validate_file_name,
    },
    evidence_store, malware_scan,
    validation::positive_id,
};

const DEFAULT_REPORT_FILE_NAME: &str = "prowler-report.ocsf.json";

#[utoipa::path(
    get,
    path = "/api/prowler-imports/settings",
    operation_id = "getProwlerImportSettings",
    responses(
        (status = 200, description = "Workspace Prowler import settings, resolved expected AWS account, and supported Prowler releases", body = ProwlerImportSettingsResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 500, description = "Prowler import settings could not be read", body = ApiError)
    )
)]
pub async fn get_settings(
    State(state): State<AppState>,
    aws: Option<Extension<Arc<aws_connector::Config>>>,
    headers: HeaderMap,
) -> Result<Json<ProwlerImportSettingsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let aws_config = aws.as_ref().map(|Extension(config)| config.as_ref());
    let settings = store::read_settings(&mut tx, &member.workspace_id, aws_config).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerImportSettingsResponse {
        access: member,
        settings,
        document_storage_available: state.evidence_store.is_some(),
        supported_version_range: versions::SUPPORTED_VERSION_RANGE,
        supported_releases: supported_releases_view(),
    }))
}

#[utoipa::path(
    put,
    path = "/api/prowler-imports/settings",
    operation_id = "updateProwlerImportSettings",
    request_body = UpdateProwlerImportSettingsRequest,
    responses(
        (status = 200, description = "Updated workspace Prowler import settings and expected scope", body = ProwlerImportSettingsResponse),
        (status = 400, description = "Invalid AWS account ID, catalog rule ID, or expected scope entry", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 409, description = "Account is managed by the configured AWS connector or locked after an import", body = ApiError),
        (status = 500, description = "Prowler import settings could not be updated", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    aws: Option<Extension<Arc<aws_connector::Config>>>,
    headers: HeaderMap,
    payload: Result<Json<UpdateProwlerImportSettingsRequest>, JsonRejection>,
) -> Result<Json<ProwlerImportSettingsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let aws_config = aws.as_ref().map(|Extension(config)| config.as_ref());
    let settings = store::update_settings(&mut tx, &member, aws_config, input).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerImportSettingsResponse {
        access: member,
        settings,
        document_storage_available: state.evidence_store.is_some(),
        supported_version_range: versions::SUPPORTED_VERSION_RANGE,
        supported_releases: supported_releases_view(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports/catalog",
    operation_id = "listProwlerImportCatalog",
    params(
        ("version" = Option<String>, Query, description = "Optional supported Prowler release version filter")
    ),
    responses(
        (status = 200, description = "Verified Prowler AWS checks, services, supported releases, and matching workspace controls", body = ProwlerCatalogResponse),
        (status = 400, description = "Invalid or unsupported version query parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 500, description = "Prowler catalog could not be read", body = ApiError)
    )
)]
pub async fn list_catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CatalogQuery>, QueryRejection>,
) -> Result<Json<ProwlerCatalogResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let version = match query.version.as_deref() {
        Some(raw) => {
            versions::find_release(raw.trim())
                .ok_or_else(invalid)?
                .version
        }
        None => versions::SUPPORTED_RELEASES
            .last()
            .map(|release| release.version)
            .ok_or_else(invalid)?,
    };
    let controls_by_rule =
        store::workspace_controls_by_catalog_rule(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let checks = catalog::checks_for_version(version)
        .into_iter()
        .map(|entry| ProwlerCatalogCheckView {
            prowler_check_id: entry.prowler_check_id,
            service: entry.service,
            scope_kind: entry.scope_kind,
            min_prowler_version: entry.min_prowler_version,
            catalog_rule_id: entry.catalog_rule_id.map(str::to_owned),
            catalog_rule_version: entry.catalog_rule_version.map(str::to_owned),
            matched_controls: entry
                .catalog_rule_id
                .and_then(|id| controls_by_rule.get(id))
                .cloned()
                .unwrap_or_default(),
        })
        .collect();

    Ok(Json(ProwlerCatalogResponse {
        access: member,
        version,
        supported_version_range: versions::SUPPORTED_VERSION_RANGE,
        supported_releases: supported_releases_view(),
        checks,
        services: catalog::services_for_version(version),
    }))
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports",
    operation_id = "listProwlerScanImports",
    params(
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "Paginated workspace Prowler scan imports ordered by observation time", body = ProwlerScanImportPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 500, description = "Prowler scan imports could not be read", body = ApiError)
    )
)]
pub async fn list_imports(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListScansQuery>, QueryRejection>,
) -> Result<Json<ProwlerScanImportPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (imports, next_after) =
        store::list_scans(&mut tx, &member.workspace_id, query.after.as_deref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerScanImportPage {
        access: member,
        imports,
        next_after,
    }))
}

#[utoipa::path(
    post,
    path = "/api/prowler-imports",
    operation_id = "importProwlerScan",
    params(
        ("fileName" = Option<String>, Query, description = "Original report file name (defaults to prowler-report.ocsf.json)")
    ),
    request_body(
        content = Vec<serde_json::Value>,
        description = "Raw Prowler AWS JSON-OCSF array report up to MAX_OBJECT_BYTES (8 MiB)",
        content_type = "application/json"
    ),
    responses(
        (status = 200, description = "Byte-identical report already imported; no new records created", body = ProwlerScanImportResponse),
        (status = 201, description = "Full Prowler scan report imported with IAN-82 check results and scope assessments", body = ProwlerScanImportResponse),
        (status = 400, description = "Truncated, malformed, empty, or schema-invalid report, or invalid file name", body = ProwlerImportErrorBody),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 409, description = "No AWS account configured for workspace Prowler imports, or scan source digest was previously tombstoned (evidence_tombstoned)", body = ApiError),
        (status = 413, description = "Report exceeds maximum evidence object size", body = ProwlerImportErrorBody),
        (status = 415, description = "Content-Type must be application/json", body = ApiError),
        (status = 422, description = "Unsupported Prowler version, unsupported provider, mismatched AWS account, or future observation timestamp, or the malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ProwlerImportErrorBody),
        (status = 500, description = "Prowler scan import could not be stored", body = ApiError),
        (status = 503, description = "Private evidence storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn import_scan(
    State(state): State<AppState>,
    aws: Option<Extension<Arc<aws_connector::Config>>>,
    headers: HeaderMap,
    query: Result<Query<ImportUploadQuery>, QueryRejection>,
    mut body: Body,
) -> Result<(StatusCode, Json<ProwlerScanImportResponse>), AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let file_name = normalize_file_name(query.file_name.as_deref())?;
    validate_json_content_type(&headers)?;

    let evidence_store = state
        .evidence_store
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable(ErrorCode::ProwlerStorageUnavailable))?;

    if let Some(content_length) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
        && content_length > evidence_store::MAX_OBJECT_BYTES as u64
    {
        return Err(ProwlerImportErrorBody::oversized(
            evidence_store::MAX_OBJECT_BYTES,
        ));
    }

    let mut raw_bytes = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let Ok(data) = frame
            .map_err(|_| AppError::invalid_code(ErrorCode::ProwlerReportTruncated))?
            .into_data()
        else {
            continue;
        };
        if raw_bytes
            .len()
            .checked_add(data.len())
            .is_none_or(|total| total > evidence_store::MAX_OBJECT_BYTES)
        {
            return Err(ProwlerImportErrorBody::oversized(
                evidence_store::MAX_OBJECT_BYTES,
            ));
        }
        raw_bytes.extend_from_slice(&data);
    }

    malware_scan::check(&state.pool, &member, &file_name, &raw_bytes).await?;
    let raw_bytes = Arc::new(raw_bytes);
    let parse_bytes = Arc::clone(&raw_bytes);
    let parsed = tokio::task::spawn_blocking(move || {
        parser::parse_stream(
            Cursor::new(parse_bytes.as_slice()),
            evidence_store::MAX_OBJECT_BYTES,
            None,
            false,
        )
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
    .map_err(ProwlerImportErrorBody::from_parse_error)?;

    let aws_config = aws.as_ref().map(|Extension(config)| config.as_ref());
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    store::lock_workspace_import(&mut tx, &member.workspace_id).await?;
    lock_evidence_object_shared(&mut tx, &parsed.source_sha256).await?;

    let ready = match store::prepare_scan_import(&mut tx, &member.workspace_id, aws_config, &parsed)
        .await?
    {
        PreparedScanImport::Duplicate(existing_id) => {
            let detail =
                store::read_scan_detail(&mut tx, &member.workspace_id, existing_id).await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Ok((
                StatusCode::OK,
                Json(ProwlerScanImportResponse {
                    access: member,
                    deduplicated: true,
                    import: detail.import,
                    scope_assessments: detail.scope_assessments,
                    framework_suggestions: detail.framework_suggestions,
                }),
            ));
        }
        PreparedScanImport::Ready(ready) => ready,
    };

    let bytes_to_write = Arc::try_unwrap(raw_bytes).unwrap_or_else(|shared| (*shared).clone());
    let stored_digest = evidence_store.write(bytes_to_write).await.map_err(|_| {
        tracing::error!(
            code = ErrorCode::ProwlerStorageUnavailable.as_str(),
            "Prowler scan report bytes could not be stored"
        );
        AppError::internal(ErrorCode::ProwlerStorageUnavailable)
    })?;
    if stored_digest != parsed.source_sha256 {
        let _ = tx.rollback().await;
        discard_unreferenced_object(&state.pool, evidence_store, &stored_digest).await;
        tracing::error!(
            code = ErrorCode::ProwlerStorageUnavailable.as_str(),
            "Stored Prowler scan report digest did not match parsed digest"
        );
        return Err(AppError::internal(ErrorCode::ProwlerStorageUnavailable));
    }

    let persisted = async {
        let scan_id =
            store::insert_scan_import(&mut tx, &member, &file_name, &parsed, &ready).await?;
        store::read_scan_detail(&mut tx, &member.workspace_id, scan_id).await
    }
    .await;

    let detail = match persisted {
        Ok(detail) => detail,
        Err(error) => {
            let _ = tx.rollback().await;
            discard_unreferenced_object(&state.pool, evidence_store, &parsed.source_sha256).await;
            return Err(error);
        }
    };

    if let Err(error) = tx.commit().await {
        discard_unreferenced_object(&state.pool, evidence_store, &parsed.source_sha256).await;
        return Err(errors::database_unavailable(error));
    }

    Ok((
        StatusCode::CREATED,
        Json(ProwlerScanImportResponse {
            access: member,
            deduplicated: false,
            import: detail.import,
            scope_assessments: detail.scope_assessments,
            framework_suggestions: detail.framework_suggestions,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports/{id}",
    operation_id = "readProwlerScanImport",
    params(
        ("id" = String, Path, description = "Prowler scan import ID")
    ),
    responses(
        (status = 200, description = "Scan import metadata, expected-scope assessments, and framework suggestion counts", body = ProwlerScanImportDetailResponse),
        (status = 400, description = "Invalid scan import ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scan import not found in this workspace", body = ApiError),
        (status = 500, description = "Prowler scan import could not be read", body = ApiError)
    )
)]
pub async fn read_import(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ProwlerScanImportDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let scan_id = positive_id(&id)?;
    let detail = store::read_scan_detail(&mut tx, &member.workspace_id, scan_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerScanImportDetailResponse {
        access: member,
        import: detail.import,
        scope_assessments: detail.scope_assessments,
        framework_suggestions: detail.framework_suggestions,
    }))
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports/{id}/findings",
    operation_id = "listProwlerScanFindings",
    params(
        ("id" = String, Path, description = "Prowler scan import ID"),
        ("checkId" = Option<String>, Query, description = "Filter by Prowler check ID"),
        ("region" = Option<String>, Query, description = "Filter by AWS region"),
        ("service" = Option<String>, Query, description = "Filter by AWS service"),
        ("verdict" = Option<ReportedVerdict>, Query, description = "Filter by reported verdict"),
        ("suppressed" = Option<bool>, Query, description = "Filter by scanner suppression flag"),
        ("controlId" = Option<String>, Query, description = "Filter to findings matching a workspace control"),
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "Paginated findings of one scan with live IAN-101 exception and supersession status", body = ProwlerFindingsPage),
        (status = 400, description = "Invalid scan ID, filter, or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scan import or filtered control not found in this workspace", body = ApiError),
        (status = 500, description = "Prowler scan findings could not be read", body = ApiError)
    )
)]
pub async fn list_findings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ListFindingsQuery>, QueryRejection>,
) -> Result<Json<ProwlerFindingsPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let scan_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (findings, next_after) =
        store::list_scan_findings(&mut tx, &member, scan_id, query).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerFindingsPage {
        access: member,
        findings,
        next_after,
    }))
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports/{id}/findings/{finding_id}/verification",
    operation_id = "getProwlerFindingVerification",
    params(
        ("id" = String, Path, description = "Prowler scan import ID"),
        ("finding_id" = String, Path, description = "Finding ID within the scan")
    ),
    responses(
        (status = 200, description = "Offline verification receipt in open-compliance.prowler-finding.v1 format for verify-prowler-evidence", body = FindingVerificationReceipt),
        (status = 400, description = "Invalid scan import ID or finding ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scan finding not found in this workspace", body = ApiError),
        (status = 500, description = "Verification receipt could not be read", body = ApiError)
    )
)]
pub async fn get_finding_verification(
    State(state): State<AppState>,
    Path((id, finding_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<FindingVerificationReceipt>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let scan_id = positive_id(&id)?;
    let finding_id = positive_id(&finding_id)?;
    let receipt =
        store::read_finding_verification(&mut tx, &member.workspace_id, scan_id, finding_id)
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(receipt))
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports/{id}/source",
    operation_id = "downloadProwlerScanSource",
    params(
        ("id" = String, Path, description = "Prowler scan import ID")
    ),
    responses(
        (
            status = 200,
            description = "Exact stored original Prowler JSON-OCSF array report with X-Content-SHA256 and Content-Disposition headers",
            content_type = "application/json",
            body = Vec<serde_json::Value>,
            headers(
                ("X-Content-SHA256" = String, description = "SHA-256 of the stored original report bytes, prefixed by sha256:"),
                ("Content-Disposition" = String, description = "Attachment filename for the stored original report")
            )
        ),
        (status = 400, description = "Invalid scan import ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scan import not found in this workspace", body = ApiError),
        (status = 409, description = "Raw Prowler scan report was tombstoned under retention or DSR erasure", body = ApiError),
        (status = 500, description = "Stored report bytes are missing or no longer match their digest", body = ApiError),
        (status = 503, description = "Private evidence storage is not configured", body = ApiError)
    )
)]
pub async fn download_source(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let scan_id = positive_id(&id)?;
    let (source_sha256, file_name) =
        store::read_scan_source_meta(&mut tx, &member.workspace_id, scan_id).await?;
    let evidence_store = state
        .evidence_store
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable(ErrorCode::ProwlerStorageUnavailable))?;
    let file = crate::evidence_documents::stored_pieces_or_tombstoned(
        &mut *tx,
        evidence_store,
        crate::evidence_documents::StoredBlobRow::ProwlerScanImport {
            workspace_id: &member.workspace_id,
            scan_id,
        },
        &source_sha256,
        ErrorCode::ProwlerSourceUnavailable,
    )
    .await?;
    store::record_source_download_event(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let mut response = attachment("application/json", &file_name, file);
    if let Ok(digest_header) = HeaderValue::from_str(&format!("sha256:{source_sha256}")) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-content-sha256"), digest_header);
    }
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/prowler-imports/{id}/framework-suggestions",
    operation_id = "listProwlerFrameworkSuggestions",
    params(
        ("id" = String, Path, description = "Prowler scan import ID"),
        ("framework" = Option<FrameworkTagKind>, Query, description = "Filter by target framework (soc2, iso27001, gdpr)"),
        ("status" = Option<SuggestionStatus>, Query, description = "Filter by suggestion review status"),
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "Paginated SOC 2, ISO 27001, and GDPR tag suggestions extracted from the scan", body = ProwlerFrameworkSuggestionsPage),
        (status = 400, description = "Invalid scan import ID, filter, or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scan import not found in this workspace", body = ApiError),
        (status = 500, description = "Framework tag suggestions could not be read", body = ApiError)
    )
)]
pub async fn list_framework_suggestions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ListSuggestionsQuery>, QueryRejection>,
) -> Result<Json<ProwlerFrameworkSuggestionsPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let scan_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (suggestions, next_after) =
        store::list_framework_suggestions(&mut tx, &member.workspace_id, scan_id, query).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerFrameworkSuggestionsPage {
        access: member,
        suggestions,
        next_after,
    }))
}

#[utoipa::path(
    post,
    path = "/api/prowler-imports/{id}/framework-suggestions/{suggestion_id}/decision",
    operation_id = "decideProwlerFrameworkSuggestion",
    params(
        ("id" = String, Path, description = "Prowler scan import ID"),
        ("suggestion_id" = String, Path, description = "Framework tag suggestion ID")
    ),
    request_body = DecideProwlerFrameworkSuggestionRequest,
    responses(
        (status = 200, description = "Suggestion confirmed (recording a requirement mapping) or dismissed", body = DecideProwlerFrameworkSuggestionResponse),
        (status = 400, description = "Invalid scan ID, suggestion ID, or decision payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Suggestion or control not found in this workspace", body = ApiError),
        (status = 409, description = "Suggestion already decided differently, stale control revision, or target framework pack not active", body = ApiError),
        (status = 422, description = "Target requirement is not mappable", body = ApiError),
        (status = 500, description = "Framework suggestion decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide_framework_suggestion(
    State(state): State<AppState>,
    Path((id, suggestion_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DecideProwlerFrameworkSuggestionRequest>, JsonRejection>,
) -> Result<Json<DecideProwlerFrameworkSuggestionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let scan_id = positive_id(&id)?;
    let suggestion_id = positive_id(&suggestion_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let suggestion =
        store::decide_framework_suggestion(&mut tx, &member, scan_id, suggestion_id, input).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DecideProwlerFrameworkSuggestionResponse {
        access: member,
        suggestion,
    }))
}

#[utoipa::path(
    get,
    path = "/api/controls/{id}/prowler-findings",
    operation_id = "listControlProwlerFindings",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("includeSuperseded" = Option<bool>, Query, description = "Include findings superseded by newer scans (defaults to false)"),
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "Live-resolved Prowler findings and expected-scope coverage for one control", body = ProwlerControlFindingsResponse),
        (status = 400, description = "Invalid control ID, query parameter, or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control not found in this workspace", body = ApiError),
        (status = 500, description = "Control Prowler findings could not be read", body = ApiError)
    )
)]
pub async fn list_control_findings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlProwlerFindingsQuery>, QueryRejection>,
) -> Result<Json<ProwlerControlFindingsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let control_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let data = store::read_control_prowler_findings(&mut tx, &member, control_id, query).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProwlerControlFindingsResponse {
        access: member,
        control_id: control_id.to_string(),
        catalog_rule_ids: data.catalog_rule_ids,
        summary: data.summary,
        scope_assessments: data.scope_assessments,
        findings: data.findings,
        next_after: data.next_after,
    }))
}

fn normalize_file_name(raw: Option<&str>) -> Result<String, AppError> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_REPORT_FILE_NAME.to_owned());
    };
    validate_file_name(raw).map_err(|_| invalid())
}

fn validate_json_content_type(headers: &HeaderMap) -> Result<(), AppError> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if media_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
        Ok(())
    } else {
        Err(AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::UnsupportedMediaType,
        ))
    }
}
