use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{MAX_ENTRIES, StatementEntry, StatementHeader, read_entries, read_header};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{invalid, not_found, operator, positive_id},
};

const MAX_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExportStatementRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApplicabilityStatementExport {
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
        (status = 422, description = "Statement exceeds 250 entries or 8 MiB of serialized JSON", body = ApiError),
        (status = 500, description = "Statement or export activity could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportStatementRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 2], Vec<u8>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let id = positive_id(&id)?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    if binding.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if binding.member_id != member.member_id {
        return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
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
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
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

pub(crate) async fn read_snapshot(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<ApplicabilityStatementExport, ApiFailure> {
    let statement = read_header(connection, member, id).await?;
    let entry_count = require_complete_header(&statement)?;
    let entries = read_entries(connection, member, id, None, (MAX_ENTRIES + 1) as i64).await?;
    if entries.len() > MAX_ENTRIES {
        return Err(too_large());
    }
    if entries.len() != entry_count {
        return Err(unavailable());
    }
    Ok(ApplicabilityStatementExport {
        format_version: 1,
        statement: StatementHeader {
            created_by: None,
            ..statement
        },
        entries,
    })
}

pub(crate) fn require_complete_header(statement: &StatementHeader) -> Result<usize, ApiFailure> {
    let entry_count = statement.entry_count as usize;
    if entry_count == 0 {
        return Err(unavailable());
    }
    if entry_count > MAX_ENTRIES {
        return Err(too_large());
    }
    Ok(entry_count)
}

fn too_large() -> ApiFailure {
    api_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "applicability_statement_too_large",
    )
}

fn unavailable() -> ApiFailure {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "applicability_statement_unavailable",
    )
}

/// Test helper: a statement header as the export carries it, without the author by name.
#[cfg(test)]
pub(crate) fn exported_header(statement: &serde_json::Value) -> serde_json::Value {
    let mut header = statement.clone();
    header.as_object_mut().unwrap().remove("createdBy");
    header
}
