use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{conflict, database_input, database_unavailable, invalid, invalid_code},
    validation::text,
};

use open_compliance_parsers::change_records::csv_import::{
    ChangeCsv, ClassifiedRow, ParsedBatch, SystemLookup,
};
pub use open_compliance_parsers::change_records::csv_import::{
    compute_dedup_key, parse_category, parse_change_type, parse_flexible_timestamp, parse_outcome,
};

use super::{
    model::{
        CHECKLIST_LEN, ChangeCategory, ChangeHistoryAction, ChangeState, ChangeType,
        SOURCE_NAME_MAX, emergency_due_at, validate_request_id,
    },
    store::{append_history, read_emergency_window_hours, record_activity},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CsvPreviewRowStatus {
    New,
    Duplicate,
    Invalid,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewCsvImportRequest {
    pub source_name: String,
    pub csv_text: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommitCsvImportRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub source_name: String,
    pub csv_text: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvPreviewSummary {
    pub total_rows: i32,
    pub new_count: i32,
    pub duplicate_count: i32,
    pub invalid_count: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvPreviewRow {
    pub row_number: i32,
    pub status: CsvPreviewRowStatus,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub category: Option<ChangeCategory>,
    #[schema(required = true)]
    pub change_type: Option<ChangeType>,
    #[schema(required = true)]
    pub external_ref: Option<String>,
    #[schema(required = true)]
    pub system_name: Option<String>,
    #[schema(required = true)]
    pub existing_change_id: Option<String>,
    #[schema(required = true)]
    pub error: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvImportPreviewResponse {
    pub access: Member,
    pub source_name: String,
    pub summary: CsvPreviewSummary,
    pub rows: Vec<CsvPreviewRow>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvImportCommitResponse {
    pub access: Member,
    pub import_id: String,
    pub source_name: String,
    pub imported_at: DateTime<Utc>,
    pub total_rows: i32,
    pub created_count: i32,
    pub duplicate_count: i32,
    pub created_change_ids: Vec<String>,
}

async fn load_systems(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<SystemLookup, AppError> {
    sqlx::query_as::<_, (i64, String)>(
        "SELECT entry.id, entry.name
         FROM program_scope_current_entries entry
         WHERE entry.workspace_id = $1
           AND program_scope_entry_in_scope(entry.workspace_id, entry.id, program_scope_today(), 'infinity')
         ORDER BY entry.id ASC",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map(SystemLookup::new)
    .map_err(database_unavailable)
}

async fn analyze_csv(
    connection: &mut PgConnection,
    workspace_id: &str,
    source_name: &str,
    csv_text: &str,
) -> Result<(Vec<ClassifiedRow>, CsvPreviewSummary), AppError> {
    let csv = ChangeCsv::from_headers(csv_text)?;
    let systems = load_systems(connection, workspace_id).await?;
    let ParsedBatch {
        rows: parsed_rows,
        candidate_keys,
    } = csv.parse(source_name, &systems)?;
    let existing_rows = if candidate_keys.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as::<_, (String, i64)>(
            "SELECT import_dedup_key, id FROM change_records
             WHERE workspace_id = $1 AND import_dedup_key = ANY($2)",
        )
        .bind(workspace_id)
        .bind(&candidate_keys)
        .fetch_all(connection)
        .await
        .map_err(database_unavailable)?
    };
    let existing_by_key: HashMap<String, String> = existing_rows
        .into_iter()
        .map(|(k, id)| (k, id.to_string()))
        .collect();

    let mut seen_in_batch: HashSet<String> = HashSet::new();
    let mut classified = Vec::with_capacity(parsed_rows.len());
    let mut new_count: i32 = 0;
    let mut duplicate_count: i32 = 0;
    let mut invalid_count: i32 = 0;

    for entry in parsed_rows {
        match entry {
            Err(invalid_row) => {
                invalid_count = invalid_count.checked_add(1).ok_or_else(invalid)?;
                classified.push(invalid_row);
            }
            Ok(row) => {
                if let Some(existing_id) = existing_by_key.get(&row.dedup_key) {
                    duplicate_count = duplicate_count.checked_add(1).ok_or_else(invalid)?;
                    classified.push(ClassifiedRow::Duplicate {
                        row_number: row.row_number,
                        title: row.title,
                        category: row.category,
                        change_type: row.change_type,
                        external_ref: row.external_ref,
                        system_name: row.system_name,
                        existing_change_id: Some(existing_id.clone()),
                    });
                } else if !seen_in_batch.insert(row.dedup_key.clone()) {
                    duplicate_count = duplicate_count.checked_add(1).ok_or_else(invalid)?;
                    classified.push(ClassifiedRow::Duplicate {
                        row_number: row.row_number,
                        title: row.title,
                        category: row.category,
                        change_type: row.change_type,
                        external_ref: row.external_ref,
                        system_name: row.system_name,
                        existing_change_id: None,
                    });
                } else {
                    new_count = new_count.checked_add(1).ok_or_else(invalid)?;
                    classified.push(ClassifiedRow::New(Box::new(row)));
                }
            }
        }
    }

    let total_rows = new_count
        .checked_add(duplicate_count)
        .and_then(|n| n.checked_add(invalid_count))
        .ok_or_else(invalid)?;
    let summary = CsvPreviewSummary {
        total_rows,
        new_count,
        duplicate_count,
        invalid_count,
    };
    Ok((classified, summary))
}

#[utoipa::path(
    post, path = "/api/changes/imports/preview", operation_id = "previewChangeCsvImport",
    request_body = PreviewCsvImportRequest,
    responses(
        (status = 200, description = "Validated CSV preview classifying each row as new, duplicate or invalid without writing to the database", body = CsvImportPreviewResponse),
        (status = 400, description = "Invalid CSV, empty_csv or missing_required_columns", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 413, description = "import_too_large: request body exceeds OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES (default 2 MiB)", body = ApiError),
        (status = 500, description = "CSV preview failed", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PreviewCsvImportRequest>, JsonRejection>,
) -> Result<Json<CsvImportPreviewResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let source_name = text(&input.source_name, SOURCE_NAME_MAX)?;
    let (classified, summary) =
        analyze_csv(&mut tx, &member.workspace_id, &source_name, &input.csv_text).await?;
    let rows = classified
        .into_iter()
        .map(|row| match row {
            ClassifiedRow::New(parsed) => CsvPreviewRow {
                row_number: parsed.row_number,
                status: CsvPreviewRowStatus::New,
                title: Some(parsed.title),
                category: Some(parsed.category),
                change_type: Some(parsed.change_type),
                external_ref: parsed.external_ref,
                system_name: parsed.system_name,
                existing_change_id: None,
                error: None,
            },
            ClassifiedRow::Duplicate {
                row_number,
                title,
                category,
                change_type,
                external_ref,
                system_name,
                existing_change_id,
            } => CsvPreviewRow {
                row_number,
                status: CsvPreviewRowStatus::Duplicate,
                title: Some(title),
                category: Some(category),
                change_type: Some(change_type),
                external_ref,
                system_name,
                existing_change_id,
                error: None,
            },
            ClassifiedRow::Invalid {
                row_number,
                title,
                category,
                change_type,
                external_ref,
                error,
            } => CsvPreviewRow {
                row_number,
                status: CsvPreviewRowStatus::Invalid,
                title,
                category,
                change_type,
                external_ref,
                system_name: None,
                existing_change_id: None,
                error: Some(error),
            },
        })
        .collect();
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CsvImportPreviewResponse {
        access: member,
        source_name,
        summary,
        rows,
    }))
}

#[derive(sqlx::FromRow)]
struct SavedBatch {
    id: i64,
    source_name: String,
    csv_digest: String,
    imported_at: DateTime<Utc>,
    total_rows: i32,
    created_count: i32,
    duplicate_count: i32,
    created_change_ids: Vec<i64>,
}

async fn read_saved_batch(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<Option<SavedBatch>, AppError> {
    sqlx::query_as::<_, SavedBatch>(
        "SELECT id, source_name, csv_digest, imported_at, total_rows, created_count,
                duplicate_count, created_change_ids
         FROM change_import_batches
         WHERE workspace_id = $1 AND imported_by_member_id = $2 AND request_id = $3",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

fn replay_batch_response(
    member: Member,
    saved: SavedBatch,
    source_name: &str,
    csv_digest: &str,
) -> Result<(StatusCode, Json<CsvImportCommitResponse>), AppError> {
    if saved.source_name != source_name || saved.csv_digest != csv_digest {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    Ok((
        StatusCode::OK,
        Json(CsvImportCommitResponse {
            access: member,
            import_id: saved.id.to_string(),
            source_name: saved.source_name,
            imported_at: saved.imported_at,
            total_rows: saved.total_rows,
            created_count: saved.created_count,
            duplicate_count: saved.duplicate_count,
            created_change_ids: saved
                .created_change_ids
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/changes/imports", operation_id = "commitChangeCsvImport",
    request_body = CommitCsvImportRequest,
    responses(
        (status = 201, description = "CSV imported with source and date recorded; duplicates were skipped", body = CsvImportCommitResponse),
        (status = 200, description = "Idempotent re-import (0 new rows created) or exact requestId replay", body = CsvImportCommitResponse),
        (status = 400, description = "Invalid CSV, empty_csv, missing_required_columns or csv_has_invalid_rows", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "request_id_reused", body = ApiError),
        (status = 413, description = "import_too_large: request body exceeds OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES (default 2 MiB)", body = ApiError),
        (status = 500, description = "CSV import failed", body = ApiError)
    )
)]
pub async fn commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CommitCsvImportRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CsvImportCommitResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let source_name = text(&input.source_name, SOURCE_NAME_MAX)?;
    let csv_digest = sha256_hex(input.csv_text.as_bytes());

    if let Some(saved) = read_saved_batch(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &request_id,
    )
    .await?
    {
        let response = replay_batch_response(member, saved, &source_name, &csv_digest)?;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok(response);
    }

    let (classified, summary) =
        analyze_csv(&mut tx, &member.workspace_id, &source_name, &input.csv_text).await?;
    if summary.invalid_count > 0 {
        return Err(invalid_code(ErrorCode::CsvHasInvalidRows));
    }

    let inserted_batch = sqlx::query_as::<_, (i64, DateTime<Utc>)>(
        "INSERT INTO change_import_batches
             (workspace_id, source_name, csv_digest, total_rows, created_count, duplicate_count,
              created_change_ids, imported_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, 0, $4, '{}', $5, $6)
         ON CONFLICT (workspace_id, imported_by_member_id, request_id) DO NOTHING
         RETURNING id, imported_at",
    )
    .bind(&member.workspace_id)
    .bind(&source_name)
    .bind(&csv_digest)
    .bind(summary.total_rows)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;

    let (batch_id, imported_at) = match inserted_batch {
        Some(batch) => batch,
        None => {
            let saved = read_saved_batch(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                &request_id,
            )
            .await?
            .ok_or_else(|| AppError::internal(ErrorCode::AccessUnavailable))?;
            let response = replay_batch_response(member, saved, &source_name, &csv_digest)?;
            tx.commit().await.map_err(database_unavailable)?;
            return Ok(response);
        }
    };

    let window_hours = read_emergency_window_hours(&mut tx, &member.workspace_id).await?;
    let mut created_ids: Vec<i64> = Vec::new();
    let checklist = vec![false; CHECKLIST_LEN];

    for row in classified {
        let ClassifiedRow::New(parsed) = row else {
            continue;
        };
        let is_implemented = parsed.outcome.is_some() || parsed.actual_at.is_some();
        let (state, without_approval, emergency_window, emergency_due) = if is_implemented {
            match parsed.change_type {
                ChangeType::Normal => {
                    if let (Some(approved), Some(actual)) = (parsed.approved_at, parsed.actual_at)
                        && approved <= actual
                    {
                        (ChangeState::Implemented, false, None, None)
                    } else {
                        (ChangeState::ImplementedWithoutApproval, true, None, None)
                    }
                }
                ChangeType::Standard => (ChangeState::Implemented, false, None, None),
                ChangeType::Emergency => {
                    let (emg_window, emg_due) =
                        match (window_hours, parsed.actual_at, parsed.approved_at) {
                            (Some(hours), Some(actual), _) => {
                                let due = emergency_due_at(actual, hours)?;
                                (Some(hours), Some(due))
                            }
                            (Some(hours), None, None) => {
                                let due = emergency_due_at(imported_at, hours)?;
                                (Some(hours), Some(due))
                            }
                            _ => (None, None),
                        };
                    (ChangeState::Implemented, false, emg_window, emg_due)
                }
            }
        } else if parsed.approved_at.is_some() {
            (ChangeState::Approved, false, None, None)
        } else {
            (ChangeState::Draft, false, None, None)
        };

        let implemented_at = is_implemented.then_some(imported_at);
        let implemented_by = is_implemented.then_some(member.member_id.as_str());

        let inserted = sqlx::query_scalar::<_, i64>(
            "INSERT INTO change_records (
                 workspace_id, title, description, system_scope_entry_id, category, change_type,
                 state, implemented_without_approval, requester_member_id, planned_at, actual_at,
                 risk_impact_note, testing_note, rollback_plan, linked_ticket_ref, checklist_steps,
                 source, source_name, imported_at, import_batch_id, external_ref, import_dedup_key,
                 approved_at, implemented_at, implemented_by_member_id, outcome,
                 emergency_approval_window_hours, emergency_approval_due_at
             )
             VALUES (
                 $1, $2, $3, $4, $5, $6,
                 $7, $8, $9, $10, $11,
                 $12, $13, $14, $15, $16,
                 'csv_import', $17, $18, $19, $20, $21,
                 $22, $23, $24, $25,
                 $26, $27
             )
             ON CONFLICT (workspace_id, import_dedup_key) WHERE import_dedup_key IS NOT NULL
             DO NOTHING
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(&parsed.title)
        .bind(&parsed.description)
        .bind(parsed.system_scope_entry_id)
        .bind(parsed.category)
        .bind(parsed.change_type)
        .bind(state)
        .bind(without_approval)
        .bind(&member.member_id)
        .bind(parsed.planned_at)
        .bind(parsed.actual_at)
        .bind(&parsed.risk_impact_note)
        .bind(&parsed.testing_note)
        .bind(&parsed.rollback_plan)
        .bind(&parsed.linked_ticket_ref)
        .bind(&checklist)
        .bind(&source_name)
        .bind(imported_at)
        .bind(batch_id)
        .bind(&parsed.external_ref)
        .bind(&parsed.dedup_key)
        .bind(parsed.approved_at)
        .bind(implemented_at)
        .bind(implemented_by)
        .bind(parsed.outcome)
        .bind(emergency_window)
        .bind(emergency_due)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_input)?;

        if let Some(change_id) = inserted {
            created_ids.push(change_id);
            append_history(
                &mut tx,
                &member.workspace_id,
                change_id,
                ChangeHistoryAction::Imported,
                &member.member_id,
                None,
                state,
                Some(&format!("Imported from {source_name}")),
                None,
                None,
            )
            .await?;
        }
    }

    let created_count = i32::try_from(created_ids.len()).map_err(|_| invalid())?;
    let duplicate_count = summary
        .total_rows
        .checked_sub(created_count)
        .ok_or_else(invalid)?;

    sqlx::query(
        "UPDATE change_import_batches
         SET created_count = $3,
             duplicate_count = $4,
             created_change_ids = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(batch_id)
    .bind(created_count)
    .bind(duplicate_count)
    .bind(&created_ids)
    .execute(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if created_count > 0 {
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_imported",
            None,
        )
        .await?;
    }

    tx.commit().await.map_err(database_unavailable)?;
    let status = if created_count > 0 {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(CsvImportCommitResponse {
            access: member,
            import_id: batch_id.to_string(),
            source_name,
            imported_at,
            total_rows: summary.total_rows,
            created_count,
            duplicate_count,
            created_change_ids: created_ids.into_iter().map(|id| id.to_string()).collect(),
        }),
    ))
}
