use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::scoped_finding;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    evidence_documents::{self, Received, settings::DocumentLimits},
};

const FILE_FIELDS: &str = "f.id::text AS id, f.file_name, f.size_bytes, f.content_type,
    'sha256:' || f.content_digest AS digest, f.uploaded_at";

/// An original report file the server stored for a finding.
#[derive(Clone, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportFile {
    pub(super) id: String,
    file_name: String,
    size_bytes: i64,
    content_type: String,
    /// SHA-256 the server computed over the stored bytes, prefixed with sha256:.
    digest: String,
    uploaded_at: DateTime<Utc>,
}

impl ReportFile {
    fn matches(&self, received: &Received) -> bool {
        self.digest.strip_prefix("sha256:") == Some(received.digest.as_str())
            && self.content_type == received.content_type
            && self.file_name == received.file_name
    }
}

#[derive(FromRow)]
struct RequestedFile {
    finding_id: String,
    #[sqlx(flatten)]
    file: ReportFile,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewReportFile {
    workspace_id: String,
    member_id: String,
    request_id: String,
    file_name: String,
}

#[utoipa::path(
    post, path = "/api/external-findings/{id}/report-files", operation_id = "uploadExternalReportFile",
    params(
        ("id" = String, Path, description = "External finding ID"),
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in tester"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("fileName" = String, Query, description = "Original file name")
    ),
    request_body(content = Vec<u8>, description = "The original report bytes, checked like a document upload. The server computes the SHA-256 and takes no digest from the client.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = ReportFile),
        (status = 201, description = "Report file stored; name it as reportFileId when recording the report", body = ReportFile),
        (status = 400, description = "Invalid metadata, a file name with control or bidirectional characters, or an empty file", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Request origin or session binding refused", body = ApiError),
        (status = 404, description = "Finding unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the document size limit", body = ApiError),
        (status = 415, description = "File type is not on the document allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "File could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<NewReportFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<ReportFile>), AppError> {
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection held: access is checked before it is read and
    // again, in the transaction that stores it, after it arrived.
    let (tx, member) = upload_scope(&state, &headers, &id, input.as_ref()).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    let store = evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits);
    let received = evidence_documents::receive(
        &state,
        &member,
        &limits,
        &headers,
        &input.file_name,
        None,
        body,
    )
    .await?;
    let (mut tx, member) = upload_scope(&state, &headers, &id, Some(&input)).await?;
    if let Some(file) = by_request(&mut tx, &member, &id, &input.request_id).await? {
        return replay(tx, file, &received);
    }

    let digest = received.digest.clone();
    if let Err(failure) =
        evidence_documents::lock_evidence_object_shared(&mut tx, &received.digest).await
    {
        let _ = tx.rollback().await;
        return Err(failure);
    }
    if let Err(failure) = received.write(store).await {
        let _ = tx.rollback().await;
        return Err(failure);
    }
    let size = match received.size() {
        Ok(size) => size,
        Err(failure) => {
            let _ = tx.rollback().await;
            evidence_documents::discard_unreferenced(&state.pool, store, &digest).await;
            return Err(failure);
        }
    };
    let outcome = async {
        let file = sqlx::query_as::<_, ReportFile>(sqlx::AssertSqlSafe(format!(
            "WITH f AS (
                 INSERT INTO external_finding_report_files
                     (workspace_id, finding_id, content_digest, size_bytes, content_type, file_name,
                      uploaded_by_member_id, request_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (workspace_id, uploaded_by_member_id, request_id) DO NOTHING
                 RETURNING *
             )
             SELECT {FILE_FIELDS} FROM f"
        )))
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(&received.digest)
        .bind(size)
        .bind(&received.content_type)
        .bind(&received.file_name)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_input)?;
        let Some(file) = file else {
            let file = by_request(&mut tx, &member, &id, &input.request_id)
                .await?
                .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
            return replay(tx, file, &received);
        };
        tx.commit().await.map_err(database_unavailable)?;
        Ok((StatusCode::CREATED, Json(file)))
    }
    .await;
    if outcome.is_err() {
        evidence_documents::discard_unreferenced(&state.pool, store, &digest).await;
    }
    outcome
}

/// The signed-in tester, bound to this upload request and assigned to the finding.
async fn upload_scope(
    state: &AppState,
    headers: &HeaderMap,
    finding_id: &str,
    input: Option<&NewReportFile>,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let (mut tx, member) = access::guard(state, headers).await?;
    let input = input.ok_or_else(invalid)?;
    evidence_documents::bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    scoped_finding(&mut tx, &member, finding_id, false).await?;
    Ok((tx, member))
}

fn replay(
    tx: Transaction<'static, Postgres>,
    file: ReportFile,
    received: &Received,
) -> Result<(StatusCode, Json<ReportFile>), AppError> {
    if !file.matches(received) {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    drop(tx);
    Ok((StatusCode::OK, Json(file)))
}

/// The file an earlier upload with this request ID stored. A request ID used on another finding
/// belongs to a different upload.
async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    finding_id: &str,
    request_id: &str,
) -> Result<Option<ReportFile>, AppError> {
    let found = sqlx::query_as::<_, RequestedFile>(sqlx::AssertSqlSafe(format!(
        "SELECT f.finding_id, {FILE_FIELDS} FROM external_finding_report_files f
         WHERE f.workspace_id = $1 AND f.uploaded_by_member_id = $2 AND f.request_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?;
    match found {
        Some(found) if found.finding_id == finding_id => Ok(Some(found.file)),
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
        None => Ok(None),
    }
}

#[utoipa::path(
    get, path = "/api/external-findings/{id}/reports/{report_id}/file", operation_id = "downloadExternalReportFile",
    params(
        ("id" = String, Path, description = "External finding ID"),
        ("report_id" = String, Path, description = "Report ID")
    ),
    responses(
        (status = 200, description = "The stored report bytes as an attachment, never rendered inline", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Finding, report or stored file unavailable in this scope", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path((id, report_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    scoped_finding(&mut tx, &member, &id, false).await?;
    let response = stored(&state, &mut tx, &member, None, &id, &report_id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(response)
}

/// The report's stored file as a download, recorded with the finding, report and file, and the
/// audit engagement it was read through, if any. A report without a stored file, or in another
/// workspace, is reported like a missing one.
pub async fn stored(
    state: &AppState,
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: Option<&str>,
    finding_id: &str,
    report_id: &str,
) -> Result<Response, AppError> {
    let (file_id, digest, content_type, file_name) =
        sqlx::query_as::<_, (i64, String, String, String)>(
            "SELECT f.id, f.content_digest, f.content_type, f.file_name
             FROM external_finding_reports r
             JOIN external_finding_report_files f
               ON (f.workspace_id, f.finding_id, f.id) = (r.workspace_id, r.finding_id, r.file_id)
             WHERE (r.workspace_id, r.finding_id, r.id) = ($1, $2, $3)",
        )
        .bind(&member.workspace_id)
        .bind(finding_id)
        .bind(report_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    let store = evidence_documents::storage(state)?;
    let file = evidence_documents::stored_pieces(store, &digest).await?;
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, audit_engagement_id, external_finding_id, audit_item_id,
              report_file_id)
         VALUES ($1, $2, 'external_report_file_downloaded', $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(engagement_id)
    .bind(finding_id)
    .bind(report_id)
    .bind(file_id)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(evidence_documents::attachment(
        &content_type,
        &file_name,
        file,
    ))
}
