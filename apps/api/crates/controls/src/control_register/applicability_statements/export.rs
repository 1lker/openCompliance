use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, header},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{PAGE_SIZE, StatementEntry, StatementHeader, read_entries, read_header};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, forbidden, invalid, not_found, unprocessable},
    validation::positive_id,
};

const MAX_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
const ENVELOPE_OVERHEAD: usize = r#"{"formatVersion":1,"statement":,"entries":[]}"#.len();

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportStatementRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApplicabilityStatementExport {
    #[schema(minimum = 1, maximum = 1)]
    format_version: u8,
    statement: StatementHeader,
    entries: Vec<StatementEntry>,
}

#[utoipa::path(
    post, path = "/api/program/applicability-statements/{id}/export", operation_id = "exportApplicabilityStatement",
    params(("id" = String, Path, description = "Statement ID")),
    request_body = ExportStatementRequest,
    responses(
        (status = 200, description = "JSON attachment with the complete saved statement and all pinned entries", body = ApplicabilityStatementExport,
         headers(("Content-Disposition" = String, description = "ID-based attachment filename"))),
        (status = 400, description = "Invalid actor binding or statement ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Statement unavailable in this scope", body = ApiError),
        (status = 422, description = "Statement exceeds 8 MiB of serialized JSON", body = ApiError),
        (status = 500, description = "Statement or export activity could not be recorded", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportStatementRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 2], Vec<u8>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    if binding.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if binding.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    let snapshot = read_snapshot(&mut tx, &member, id).await?;
    let bytes = serde_json::to_vec(&snapshot).map_err(|_| unavailable())?;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err(too_large());
    }
    let filename = HeaderValue::from_str(&format!(
        "attachment; filename=applicability-statement-{id}.json"
    ))
    .map_err(|_| unavailable())?;
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,applicability_statement_id)
         VALUES ($1,$2,'applicability_statement_exported',$3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::CONTENT_DISPOSITION, filename),
        ],
        bytes,
    ))
}

pub async fn read_snapshot(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<ApplicabilityStatementExport, AppError> {
    let statement = read_header(connection, member, id, false).await?;
    let entry_count = require_complete_header(&statement)?;
    let header_bytes = serde_json::to_vec(&statement)
        .map_err(|_| unavailable())?
        .len();
    let mut serialized_bytes = ENVELOPE_OVERHEAD
        .checked_add(header_bytes)
        .ok_or_else(too_large)?;
    if serialized_bytes > MAX_DOWNLOAD_BYTES {
        return Err(too_large());
    }
    let mut entries = Vec::with_capacity(entry_count.min(PAGE_SIZE));
    let mut before = None;
    loop {
        let page = read_entries(connection, member, id, before, PAGE_SIZE as i64).await?;
        if page.is_empty() {
            break;
        }
        let done = page.len() < PAGE_SIZE;
        for entry in page {
            let entry_bytes = serde_json::to_vec(&entry).map_err(|_| unavailable())?.len();
            let separator = usize::from(!entries.is_empty());
            serialized_bytes = serialized_bytes
                .checked_add(separator)
                .and_then(|total| total.checked_add(entry_bytes))
                .ok_or_else(too_large)?;
            if serialized_bytes > MAX_DOWNLOAD_BYTES {
                return Err(too_large());
            }
            entries.push(entry);
        }
        if done {
            break;
        }
        let last_id = entries
            .last()
            .ok_or_else(unavailable)
            .and_then(|entry| positive_id(&entry.control_id).map_err(|_| unavailable()))?;
        before = Some(last_id);
    }
    if entries.len() != entry_count {
        return Err(unavailable());
    }
    Ok(ApplicabilityStatementExport {
        format_version: 1,
        statement,
        entries,
    })
}

pub fn require_complete_header(statement: &StatementHeader) -> Result<usize, AppError> {
    usize::try_from(statement.entry_count)
        .ok()
        .filter(|count| *count > 0)
        .ok_or_else(unavailable)
}

fn too_large() -> AppError {
    unprocessable(ErrorCode::ApplicabilityStatementTooLarge)
}

fn unavailable() -> AppError {
    AppError::internal(ErrorCode::ApplicabilityStatementUnavailable)
}

/// Test helper: a statement header as the export carries it, without the author by name.
#[cfg(any(test, feature = "test-support"))]
pub fn exported_header(statement: &serde_json::Value) -> serde_json::Value {
    let mut header = statement.clone();
    header.as_object_mut().unwrap().remove("createdBy");
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(entry_count: i32) -> StatementHeader {
        StatementHeader {
            id: "48".to_owned(),
            title: "2026 Statement of Applicability".to_owned(),
            created_at: chrono::DateTime::UNIX_EPOCH,
            created_by_member_id: "operator".to_owned(),
            created_by: None,
            entry_count,
        }
    }

    #[test]
    fn envelope_overhead_matches_empty_export_serialization() {
        let statement = header(1);
        let header_bytes = serde_json::to_vec(&statement).unwrap().len();
        let empty = ApplicabilityStatementExport {
            format_version: 1,
            statement,
            entries: Vec::new(),
        };
        let actual = serde_json::to_vec(&empty).unwrap().len();
        assert_eq!(ENVELOPE_OVERHEAD + header_bytes, actual);
    }

    #[test]
    fn require_complete_header_accepts_more_than_250_entries_and_rejects_empty() {
        assert_eq!(require_complete_header(&header(1)).unwrap(), 1);
        assert_eq!(require_complete_header(&header(260)).unwrap(), 260);
        assert!(require_complete_header(&header(0)).is_err());
        assert!(require_complete_header(&header(-1)).is_err());
    }
}
