//! HTTP handlers for `people-joins` status, pre-employment screening imports, training completion
//! imports, synchronous rule evaluation, and run receipt retrieval.
//!
//! All five routes are registered behind `route_guard` (`Members(ADMINISTER)`). Upload routes
//! parse strictly whitelisted CSV or structured fields in memory and persist only sanitized rows
//! — never raw CSV bytes, report contents, or personal PII.

use std::{future::poll_fn, pin::Pin};

use axum::{
    Json,
    body::{Body, Bytes, HttpBody},
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::{
    COLLECTED, PROVIDER, SCREENING_IMPORTED, SETUP_NOTE, TRAINING_IMPORTED,
    parser::{
        ImportParseError, RawScreeningRecord, RawTrainingRecord, ScreeningSourceKind,
        TrainingSourceKind, looks_like_url_or_path, parse_screening_csv, parse_screening_records,
        parse_training_csv, parse_training_records,
    },
    rules::{
        self, ApiTrainingSnapshot, BACKGROUND_CHECK_PARAMETERS, ImportState, Receipt,
        RecordedRoster, RunInputs, RunSettings, TRAINING_ANNUAL_PARAMETERS,
        TRAINING_ON_HIRE_PARAMETERS,
    },
    store::{
        self, ApiTrainingSnapshotSummary, HrRosterSourcesSummary, NewRun, NewScreeningImport,
        NewTrainingImport, RunSummary, ScreeningImportSummary, TrainingImportSummary,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        health::{self, HealthChange, HealthState},
        store::{self as contract_store, StoreError},
    },
    errors::{self, invalid, not_found},
    hr_roster::{self, Latest},
    limits, test_settings, training_roster,
    validation::positive_id,
};

/// Structured `400 people_joins_import_invalid` response carrying only a structural parse reason
/// and 1-based row number — never raw CSV fragments or cell values.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsImportError)]
pub struct ImportErrorBody {
    #[schema(value_type = ErrorCode)]
    pub error: &'static str,
    pub detail: ImportParseError,
}

/// Body of a 400 refusal from a people-joins import endpoint: either [`ImportErrorBody`]
/// (`people_joins_import_invalid`) when CSV or structured records fail validation, or [`ApiError`]
/// (`invalid_request`) when the request body or query parameters are malformed.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[allow(dead_code)]
#[schema(as = PeopleJoinsImportBadRequest)]
pub enum ImportBadRequest {
    ImportInvalid(ImportErrorBody),
    InvalidRequest(ApiError),
}

/// The two kinds of file an operator imports for the people-joins checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleJoinsImportKind)]
pub enum ImportKind {
    Screening,
    Training,
}

/// Workspace status returned by `GET /api/people-joins`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsStatus)]
pub struct StatusResponse {
    pub access: Member,
    pub health: HealthState,
    #[schema(required = true)]
    pub hr_roster_sources: Option<HrRosterSourcesSummary>,
    /// Each HR system connected or configured for the workspace, whether or not it has recorded a
    /// roster yet, in provider order; empty when none is, also once the last one is disconnected.
    pub connected_hr_providers: Vec<Provider>,
    #[schema(required = true)]
    pub latest_screening_import: Option<ScreeningImportSummary>,
    #[schema(required = true)]
    pub latest_training_import: Option<TrainingImportSummary>,
    pub api_training_snapshots: Vec<ApiTrainingSnapshotSummary>,
    #[schema(required = true)]
    pub latest_run: Option<RunSummary>,
    /// Each kind whose latest import the latest run did not read, because it was imported after
    /// the run; empty before the first run and once a run has read the latest import of each kind.
    pub imports_after_latest_run: Vec<ImportKind>,
    pub setup_note: &'static str,
}

/// Each kind whose latest import came after what `receipt` records the run reading: the run read
/// none of that kind, or one imported earlier. An older import still kept after the one the run
/// read was purged (it stays only under a legal hold) predates the run, so its kind is not named.
fn imports_after_run(
    receipt: &Receipt,
    screening: Option<&ScreeningImportSummary>,
    training: Option<&TrainingImportSummary>,
) -> Vec<ImportKind> {
    let after = |read: Option<DateTime<Utc>>, latest: Option<DateTime<Utc>>| {
        latest.is_some_and(|latest| read.is_none_or(|read| latest > read))
    };
    let screening = screening.map(|latest| latest.imported_at);
    let training = training.map(|latest| latest.imported_at);
    let mut kinds = Vec::new();
    if after(receipt.inputs.screening_import.imported_at(), screening) {
        kinds.push(ImportKind::Screening);
    }
    if after(receipt.inputs.training_import.imported_at(), training) {
        kinds.push(ImportKind::Training);
    }
    kinds
}

/// Query parameters accepted only when uploading a raw `text/csv` screening export
/// (omit on `application/json` requests).
#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ScreeningCsvQuery {
    /// Source display name (applies only to `text/csv` uploads; omit on `application/json`).
    pub source_name: Option<String>,
    /// Original file name (applies only to `text/csv` uploads; omit on `application/json`).
    pub file_name: Option<String>,
    /// Whether the CSV export is complete (applies only to `text/csv` uploads; omit on `application/json`).
    pub complete: Option<bool>,
}

impl ScreeningCsvQuery {
    fn is_empty(&self) -> bool {
        self.source_name.is_none() && self.file_name.is_none() && self.complete.is_none()
    }
}

/// JSON request payload accepted by `POST /api/people-joins/screening-imports`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsScreeningImportRequest)]
pub struct ScreeningImportRequest {
    pub source_kind: ScreeningSourceKind,
    pub source_name: String,
    pub file_name: Option<String>,
    pub complete: Option<bool>,
    pub csv: Option<String>,
    pub records: Option<Vec<RawScreeningRecord>>,
}

/// Response returned by `POST /api/people-joins/screening-imports`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsScreeningImportResponse)]
pub struct ScreeningImportResponse {
    pub access: Member,
    pub import: ScreeningImportSummary,
}

/// Supported CSV sources accepted via query parameter on raw `text/csv` uploads to
/// `POST /api/people-joins/training-imports`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleJoinsTrainingCsvSourceKind)]
#[allow(clippy::enum_variant_names)]
pub enum TrainingCsvSourceKind {
    Knowbe4Csv,
    HrisTrainingCsv,
}

impl From<TrainingCsvSourceKind> for TrainingSourceKind {
    fn from(kind: TrainingCsvSourceKind) -> Self {
        match kind {
            TrainingCsvSourceKind::Knowbe4Csv => Self::Knowbe4Csv,
            TrainingCsvSourceKind::HrisTrainingCsv => Self::HrisTrainingCsv,
        }
    }
}

/// Query parameters accepted only when uploading a raw `text/csv` training export
/// (omit on `application/json` requests).
#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct TrainingCsvQuery {
    /// CSV source kind (applies only to `text/csv` uploads; omit on `application/json`).
    #[param(inline)]
    pub source_kind: Option<TrainingCsvSourceKind>,
    /// Source display name (applies only to `text/csv` uploads; omit on `application/json`).
    pub source_name: Option<String>,
    /// Original file name (applies only to `text/csv` uploads; omit on `application/json`).
    pub file_name: Option<String>,
    /// Whether the CSV export is complete (applies only to `text/csv` uploads; omit on `application/json`).
    pub complete: Option<bool>,
}

impl TrainingCsvQuery {
    fn is_empty(&self) -> bool {
        self.source_kind.is_none()
            && self.source_name.is_none()
            && self.file_name.is_none()
            && self.complete.is_none()
    }
}

/// JSON request payload accepted by `POST /api/people-joins/training-imports`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsTrainingImportRequest)]
pub struct TrainingImportRequest {
    pub source_kind: TrainingSourceKind,
    pub source_name: String,
    pub file_name: Option<String>,
    pub complete: Option<bool>,
    pub csv: Option<String>,
    pub records: Option<Vec<RawTrainingRecord>>,
}

/// Response returned by `POST /api/people-joins/training-imports`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsTrainingImportResponse)]
pub struct TrainingImportResponse {
    pub access: Member,
    pub import: TrainingImportSummary,
}

/// Optional empty JSON object accepted by `POST /api/people-joins/runs`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsRunChecksRequest)]
pub struct RunChecksRequest {}

/// Recorded check summary returned per rule by `POST /api/people-joins/runs`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsCheckCoverageSummary)]
pub struct CheckCoverageSummary {
    pub check_id: String,
    #[schema(value_type = String)]
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub reasons: Vec<CoverageReason>,
}

impl CheckCoverageSummary {
    fn from_result(check_id: String, result: &CheckResult) -> Self {
        let coverage = &result.collection().coverage;
        Self {
            check_id,
            outcome: result.outcome(),
            coverage: coverage.state(),
            reasons: coverage.reasons().to_vec(),
        }
    }
}

/// Response returned by `POST /api/people-joins/runs`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsRunChecksResponse)]
pub struct RunChecksResponse {
    pub access: Member,
    pub run: RunSummary,
    pub background_check: CheckCoverageSummary,
    pub training_on_hire: CheckCoverageSummary,
    pub training_annual: CheckCoverageSummary,
}

/// Sanitized run detail and offline-replayable receipt returned by `GET /api/people-joins/runs/{id}`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsRunDetail)]
pub struct RunDetailResponse {
    pub access: Member,
    pub run: RunSummary,
    #[schema(value_type = Object)]
    pub receipt: serde_json::Value,
}

enum UploadMediaType {
    Json,
    Csv,
}

fn upload_media_type(headers: &HeaderMap) -> Result<UploadMediaType, AppError> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    match media_type {
        Some(value) if value.eq_ignore_ascii_case("application/json") => Ok(UploadMediaType::Json),
        Some(value) if value.eq_ignore_ascii_case("text/csv") => Ok(UploadMediaType::Csv),
        _ => Err(AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::UnsupportedMediaType,
        )),
    }
}

async fn read_limited(
    mut body: Body,
    max_bytes: usize,
    too_large: ErrorCode,
) -> Result<Bytes, AppError> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let Ok(data) = frame.map_err(|_| invalid())?.into_data() else {
            continue;
        };
        let remaining = max_bytes.saturating_sub(bytes.len());
        if data.len() > remaining {
            return Err(AppError::payload_too_large(too_large));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Bytes::from(bytes))
}

fn normalize_source_name(raw: Option<&str>, fallback: &str) -> Result<String, AppError> {
    let chosen = raw.unwrap_or(fallback).trim();
    if chosen.is_empty()
        || chosen.chars().count() > limits::TITLE_MAX
        || chosen.chars().any(char::is_control)
        || looks_like_url_or_path(chosen)
    {
        return Err(invalid());
    }
    Ok(chosen.to_owned())
}

fn normalize_required_source_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > limits::TITLE_MAX
        || trimmed.chars().any(char::is_control)
        || looks_like_url_or_path(trimmed)
    {
        return Err(invalid());
    }
    Ok(trimmed.to_owned())
}

fn normalize_optional_file_name(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > limits::TITLE_MAX
        || trimmed.chars().any(char::is_control)
        || looks_like_url_or_path(trimmed)
    {
        return Err(invalid());
    }
    Ok(Some(trimmed.to_owned()))
}

fn map_import_parse_error(error: ImportParseError) -> AppError {
    if error == ImportParseError::PayloadTooLarge {
        return AppError::payload_too_large(ErrorCode::ImportTooLarge);
    }
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        ErrorCode::PeopleJoinsImportInvalid,
        ImportErrorBody {
            error: ErrorCode::PeopleJoinsImportInvalid.as_str(),
            detail: error,
        },
    )
}

fn map_store_error(error: StoreError) -> AppError {
    match error {
        StoreError::DemoWorkspace => errors::forbidden(ErrorCode::PermissionDenied),
        StoreError::ConflictingRecord => errors::conflict(ErrorCode::Conflict),
        StoreError::Serialization | StoreError::Database => {
            AppError::internal(ErrorCode::AccessUnavailable)
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/people-joins",
    operation_id = "readPeopleJoinsStatus",
    responses(
        (status = 200, description = "Workspace people-joins status, HR roster sources, latest screening/training imports, API training snapshots, latest run, and setup guidance", body = StatusResponse),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "People-joins status could not be read", body = ApiError)
    )
)]
pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let health = store::health_state(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let (roster, connected_hr_providers) =
        hr_roster::latest_with_active_providers(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
    let hr_roster_sources = match roster {
        Latest::One(recorded) => Some(HrRosterSourcesSummary::from_recorded(&recorded)),
        Latest::None | Latest::Multiple(_) => None,
    };
    // The run is read before the imports: an import and a run that read it can both commit
    // between two statements, and only this order never names a file the run shown did read.
    let latest_run = store::latest_run(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let latest_screening_import =
        store::latest_screening_import_summary(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
    let latest_training_import =
        store::latest_training_import_summary(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
    let api_training_snapshots = training_roster::latest(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|(provider, snapshot)| ApiTrainingSnapshotSummary::from_snapshot(provider, &snapshot))
        .collect();
    tx.commit().await.map_err(errors::database_unavailable)?;
    let imports_after_latest_run = latest_run
        .as_ref()
        .map(|run| {
            imports_after_run(
                &run.receipt,
                latest_screening_import.as_ref(),
                latest_training_import.as_ref(),
            )
        })
        .unwrap_or_default();

    Ok(Json(StatusResponse {
        access: member,
        health,
        hr_roster_sources,
        connected_hr_providers,
        latest_screening_import,
        latest_training_import,
        api_training_snapshots,
        latest_run: latest_run.map(|run| run.summary),
        imports_after_latest_run,
        setup_note: SETUP_NOTE,
    }))
}

#[utoipa::path(
    post,
    path = "/api/people-joins/screening-imports",
    operation_id = "importPeopleJoinsScreening",
    params(ScreeningCsvQuery),
    request_body(
        content(
            (ScreeningImportRequest = "application/json"),
            (String = "text/csv")
        ),
        description = "JSON screening import payload or raw text/csv screening export"
    ),
    responses(
        (status = 201, description = "Sanitized pre-employment screening records stored (no raw CSV or personal PII persisted)", body = ScreeningImportResponse),
        (status = 400, description = "Invalid request (invalid_request) or malformed/unparseable screening import (people_joins_import_invalid)", body = ImportBadRequest),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 413, description = "Upload exceeds BODY_LIMIT_3M (import_too_large)", body = ApiError),
        (status = 415, description = "Content-Type must be application/json or text/csv", body = ApiError),
        (status = 500, description = "Screening import could not be saved", body = ApiError)
    )
)]
pub async fn import_screening(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ScreeningCsvQuery>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<ScreeningImportResponse>), AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    if member.workspace_id == access::DEMO_WORKSPACE {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let media_type = upload_media_type(&headers)?;
    if matches!(media_type, UploadMediaType::Json) && !query.is_empty() {
        return Err(invalid());
    }
    let bytes = read_limited(body, limits::BODY_LIMIT_3M, ErrorCode::ImportTooLarge).await?;

    let (source_kind, source_name, file_name, complete, parsed) = match media_type {
        UploadMediaType::Json => {
            let req: ScreeningImportRequest =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            let source_name = normalize_required_source_name(&req.source_name)?;
            let file_name = normalize_optional_file_name(req.file_name.as_deref())?;
            let complete = req.complete.unwrap_or(true);
            let parsed = match (req.source_kind, req.csv.as_deref(), req.records.as_deref()) {
                (ScreeningSourceKind::ScreeningCsv, Some(csv), None) => {
                    parse_screening_csv(csv.as_bytes())
                }
                (ScreeningSourceKind::HrisFields, None, Some(records)) => {
                    parse_screening_records(records)
                }
                _ => return Err(invalid()),
            }
            .map_err(map_import_parse_error)?;
            (req.source_kind, source_name, file_name, complete, parsed)
        }
        UploadMediaType::Csv => {
            let source_name = normalize_source_name(
                query.source_name.as_deref(),
                "Pre-employment screening CSV",
            )?;
            let file_name = normalize_optional_file_name(query.file_name.as_deref())?;
            let complete = query.complete.unwrap_or(true);
            let parsed = parse_screening_csv(&bytes).map_err(map_import_parse_error)?;
            (
                ScreeningSourceKind::ScreeningCsv,
                source_name,
                file_name,
                complete,
                parsed,
            )
        }
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let import = store::insert_screening_import(
        &mut tx,
        NewScreeningImport {
            workspace_id: &member.workspace_id,
            source_kind,
            source_name: &source_name,
            file_name: file_name.as_deref(),
            source_sha256: &parsed.source_sha256,
            complete,
            records: &parsed.records,
            imported_by_member_id: &member.member_id,
        },
    )
    .await
    .map_err(errors::database_input)?;

    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCREENING_IMPORTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        StatusCode::CREATED,
        Json(ScreeningImportResponse {
            access: member,
            import,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/people-joins/training-imports",
    operation_id = "importPeopleJoinsTraining",
    params(TrainingCsvQuery),
    request_body(
        content(
            (TrainingImportRequest = "application/json"),
            (String = "text/csv")
        ),
        description = "JSON training import payload or raw text/csv training export"
    ),
    responses(
        (status = 201, description = "Sanitized training completion records stored (no raw CSV or personal PII persisted)", body = TrainingImportResponse),
        (status = 400, description = "Invalid request (invalid_request) or malformed/unparseable training import (people_joins_import_invalid)", body = ImportBadRequest),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 413, description = "Upload exceeds BODY_LIMIT_3M (import_too_large)", body = ApiError),
        (status = 415, description = "Content-Type must be application/json or text/csv", body = ApiError),
        (status = 500, description = "Training import could not be saved", body = ApiError)
    )
)]
pub async fn import_training(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<TrainingCsvQuery>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<TrainingImportResponse>), AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    if member.workspace_id == access::DEMO_WORKSPACE {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let media_type = upload_media_type(&headers)?;
    if matches!(media_type, UploadMediaType::Json) && !query.is_empty() {
        return Err(invalid());
    }
    let bytes = read_limited(body, limits::BODY_LIMIT_3M, ErrorCode::ImportTooLarge).await?;

    let (source_kind, source_name, file_name, complete, parsed) = match media_type {
        UploadMediaType::Json => {
            let req: TrainingImportRequest =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            let source_name = normalize_required_source_name(&req.source_name)?;
            let file_name = normalize_optional_file_name(req.file_name.as_deref())?;
            let complete = req.complete.unwrap_or(true);
            let parsed = match (req.source_kind, req.csv.as_deref(), req.records.as_deref()) {
                (
                    TrainingSourceKind::Knowbe4Csv | TrainingSourceKind::HrisTrainingCsv,
                    Some(csv),
                    None,
                ) => parse_training_csv(csv.as_bytes()),
                (TrainingSourceKind::HrisFields, None, Some(records)) => {
                    parse_training_records(records)
                }
                _ => return Err(invalid()),
            }
            .map_err(map_import_parse_error)?;
            (req.source_kind, source_name, file_name, complete, parsed)
        }
        UploadMediaType::Csv => {
            let source_kind: TrainingSourceKind = query
                .source_kind
                .unwrap_or(TrainingCsvSourceKind::Knowbe4Csv)
                .into();
            let source_name =
                normalize_source_name(query.source_name.as_deref(), "Training completion CSV")?;
            let file_name = normalize_optional_file_name(query.file_name.as_deref())?;
            let complete = query.complete.unwrap_or(true);
            let parsed = parse_training_csv(&bytes).map_err(map_import_parse_error)?;
            (source_kind, source_name, file_name, complete, parsed)
        }
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let import = store::insert_training_import(
        &mut tx,
        NewTrainingImport {
            workspace_id: &member.workspace_id,
            source_kind,
            source_name: &source_name,
            file_name: file_name.as_deref(),
            source_sha256: &parsed.source_sha256,
            complete,
            records: &parsed.records,
            imported_by_member_id: &member.member_id,
        },
    )
    .await
    .map_err(errors::database_input)?;

    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        TRAINING_IMPORTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        StatusCode::CREATED,
        Json(TrainingImportResponse {
            access: member,
            import,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/people-joins/runs",
    operation_id = "runPeopleJoinsChecks",
    request_body(
        content = Option<RunChecksRequest>,
        description = "Optional empty JSON object"
    ),
    responses(
        (status = 201, description = "All three people-joins checks evaluated and recorded with an offline-replayable receipt", body = RunChecksResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 409, description = "Conflicting check record", body = ApiError),
        (status = 413, description = "Request body exceeds BODY_LIMIT_8K (payload_too_large)", body = ApiError),
        (status = 500, description = "People-joins run could not be recorded", body = ApiError)
    )
)]
pub async fn run_checks(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<RunChecksResponse>), AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    if member.workspace_id == access::DEMO_WORKSPACE {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    let bytes = read_limited(body, limits::BODY_LIMIT_8K, ErrorCode::PayloadTooLarge).await?;
    if !bytes.is_empty() {
        let _: RunChecksRequest = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    }

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let started_at = Utc::now();
    let roster = match hr_roster::latest(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        Latest::One(recorded) => Some(RecordedRoster::from(recorded)),
        Latest::None | Latest::Multiple(_) => None,
    };
    let screening_import = match store::latest_screening_import(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        None => ImportState::Missing,
        Some((summary, _)) if !summary.complete => ImportState::Incomplete {
            source_name: summary.source_name,
            imported_at: summary.imported_at,
        },
        Some((summary, records)) => ImportState::Complete {
            source_name: summary.source_name,
            imported_at: summary.imported_at,
            records,
        },
    };
    let training_import = match store::latest_training_import(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        None => ImportState::Missing,
        Some((summary, _)) if !summary.complete => ImportState::Incomplete {
            source_name: summary.source_name,
            imported_at: summary.imported_at,
        },
        Some((summary, records)) => ImportState::Complete {
            source_name: summary.source_name,
            imported_at: summary.imported_at,
            records,
        },
    };
    let api_training_snapshots = training_roster::latest(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|(provider, snapshot)| ApiTrainingSnapshot { provider, snapshot })
        .collect();

    let background_check_settings =
        test_settings::resolve(&mut tx, &member.workspace_id, &BACKGROUND_CHECK_PARAMETERS)
            .await
            .map_err(errors::database_unavailable)?;
    let training_on_hire_settings =
        test_settings::resolve(&mut tx, &member.workspace_id, &TRAINING_ON_HIRE_PARAMETERS)
            .await
            .map_err(errors::database_unavailable)?;
    let training_annual_settings =
        test_settings::resolve(&mut tx, &member.workspace_id, &TRAINING_ANNUAL_PARAMETERS)
            .await
            .map_err(errors::database_unavailable)?;

    let inputs = RunInputs {
        roster,
        screening_import,
        training_import,
        api_training_snapshots,
    };
    let finished_at = Utc::now().max(started_at);
    let run_settings = RunSettings {
        background_check: &background_check_settings,
        training_on_hire: &training_on_hire_settings,
        training_annual: &training_annual_settings,
    };
    let evaluated = rules::evaluate_run(
        &member.workspace_id,
        &inputs,
        run_settings,
        started_at,
        finished_at,
    );

    let background_check_id =
        contract_store::record(&mut tx, &member.workspace_id, &evaluated.background_check)
            .await
            .map_err(map_store_error)?;
    let training_on_hire_check_id =
        contract_store::record(&mut tx, &member.workspace_id, &evaluated.training_on_hire)
            .await
            .map_err(map_store_error)?;
    let training_annual_check_id =
        contract_store::record(&mut tx, &member.workspace_id, &evaluated.training_annual)
            .await
            .map_err(map_store_error)?;

    let receipt = Receipt::from_evaluated(
        &member.workspace_id,
        started_at,
        finished_at,
        inputs,
        run_settings,
        &evaluated,
    );

    let run = store::insert_run(
        &mut tx,
        NewRun {
            workspace_id: &member.workspace_id,
            requested_by_member_id: &member.member_id,
            started_at,
            finished_at,
            complete: evaluated.complete,
            background_check_id: &background_check_id,
            training_on_hire_check_id: &training_on_hire_check_id,
            training_annual_check_id: &training_annual_check_id,
            receipt: &receipt,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;

    // `people_joins` has no external connection or credential of its own, so a clean run is always
    // Verified (never Degraded or Revoked for missing HR rosters or uploads).
    health::record_change(
        &mut tx,
        &member.workspace_id,
        PROVIDER,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;

    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        COLLECTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        StatusCode::CREATED,
        Json(RunChecksResponse {
            access: member,
            run,
            background_check: CheckCoverageSummary::from_result(
                background_check_id,
                &evaluated.background_check,
            ),
            training_on_hire: CheckCoverageSummary::from_result(
                training_on_hire_check_id,
                &evaluated.training_on_hire,
            ),
            training_annual: CheckCoverageSummary::from_result(
                training_annual_check_id,
                &evaluated.training_annual,
            ),
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/people-joins/runs/{id}",
    operation_id = "readPeopleJoinsRun",
    params(
        ("id" = String, Path, description = "People-joins run ID")
    ),
    responses(
        (status = 200, description = "Sanitized people-joins run summary and offline-replayable receipt", body = RunDetailResponse),
        (status = 400, description = "Malformed run ID", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "People-joins run not found in this workspace", body = ApiError),
        (status = 500, description = "People-joins run could not be read", body = ApiError)
    )
)]
pub async fn read_run(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RunDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let run_id = positive_id(&id)?;
    let stored = store::read_run(&mut tx, &member.workspace_id, run_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let receipt = serde_json::to_value(&stored.receipt)
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok(Json(RunDetailResponse {
        access: member,
        run: stored.summary,
        receipt,
    }))
}
