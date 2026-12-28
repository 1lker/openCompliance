//! A file uploaded for an evidence request. It is stored as a private document with its first
//! version, the same way as any other document upload; the request's assignee uploads it, whatever
//! their role, and then submits that version.

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use sqlx::{PgConnection, Postgres, Transaction};

use super::answerable_request;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{retirement::require_not_retired, revisions::require_control},
    errors::{self, conflict, invalid, not_found},
    evidence_documents::{
        self, Classification, DocumentUpload, NewDocumentFields, OwnerCheck, TITLE_LIMIT,
        settings::DocumentLimits,
    },
    people,
    validation::{positive_id, text},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestFile {
    workspace_id: String,
    member_id: String,
    request_id: String,
    title: String,
    classification: Classification,
    file_name: String,
    sha256: String,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-requests/{evidence_request_id}/documents",
    operation_id = "uploadEvidenceRequestDocument",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("evidence_request_id" = String, Path, description = "Evidence request ID"),
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("title" = String, Query, description = "Document title"),
        ("classification" = Classification, Query, description = "Document classification"),
        ("fileName" = String, Query, description = "Original file name"),
        ("sha256" = String, Query, description = "SHA-256 of the file computed by the client, prefixed with sha256:")
    ),
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the allow-list, and the file name extension and contents must match it.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = DocumentUpload),
        (status = 201, description = "Document and its first version stored for the assignee to submit; the operator who asked for the evidence owns it", body = DocumentUpload),
        (status = 400, description = "Invalid metadata, file name or empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or assignee refused", body = ApiError),
        (status = 404, description = "Control or request unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload, or the request does not wait for a submission", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "Document could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path((id, request_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<RequestFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let control_id = positive_id(&id)?;
    let evidence_request_id = positive_id(&request_id)?;
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection held: access is checked before it is read and
    // again, in the transaction that stores it, after it arrived.
    let (tx, member, _) = scope(
        &state,
        &headers,
        control_id,
        evidence_request_id,
        input.as_ref(),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits);
    let received = evidence_documents::receive(
        &state,
        &member,
        &limits,
        &headers,
        &input.file_name,
        Some(&input.sha256),
        body,
    )
    .await?;
    let (tx, member, owner) = scope(
        &state,
        &headers,
        control_id,
        evidence_request_id,
        Some(&input),
    )
    .await?;
    let title = text(&input.title, TITLE_LIMIT)?;
    let role = member.role;
    let key = upload_key(evidence_request_id, &input.request_id);
    let (status, Json(mut upload)) = evidence_documents::create_document(
        &state,
        tx,
        member,
        NewDocumentFields {
            title: &title,
            classification: input.classification,
            owner_member_id: &owner,
            request_id: &key,
            evidence_request: Some((control_id, evidence_request_id)),
            api_token_id: None,
        },
        received,
        OwnerCheck::FromRecord,
    )
    .await?;
    people::as_seen_by(role, [&mut upload]);
    Ok((status, Json(upload)))
}

/// The assignee bound to this upload, on a request that waits for their submission, and the
/// operator who asked for the evidence, who owns the stored document.
async fn scope(
    state: &AppState,
    headers: &HeaderMap,
    control_id: i64,
    request_id: i64,
    input: Option<&RequestFile>,
) -> Result<(Transaction<'static, Postgres>, Member, String), AppError> {
    let (mut tx, member) = access::guard(state, headers).await?;
    require_control(&mut tx, &member, control_id, false).await?;
    let request = answerable_request(&mut tx, &member, control_id, request_id).await?;
    let input = input.ok_or_else(invalid)?;
    evidence_documents::bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    require_not_retired(&mut tx, &member, control_id).await?;
    if !request.awaiting_submission() {
        return Err(request.not_waiting(ErrorCode::EvidenceRequestAlreadySubmitted));
    }
    Ok((tx, member, request.requested_by_member_id))
}

/// The custodian reference recorded for a submitted document version.
pub(super) fn document_reference(document: i64, version: i32) -> String {
    format!("document-{document}-version-{version}")
}

/// The idempotency key of an upload for an evidence request: the client's request ID within that
/// evidence request, so the same client key never answers for another request.
fn upload_key(evidence_request_id: i64, request_id: &str) -> String {
    format!("evidence-request-{evidence_request_id}-{request_id}")
}

/// The stored digest of a document version the member may submit for the request
/// (`control`, `request`): any version of the workspace for a member who reads uploaded documents; for any other only
/// a version they uploaded themselves for this request. Every other version, and any version of a
/// document the member may not read, reads as not found.
pub(super) async fn submittable_version(
    connection: &mut PgConnection,
    member: &Member,
    (control, request): (i64, i64),
    document: i64,
    version: i32,
) -> Result<String, AppError> {
    crate::evidence_documents::require_readable(&mut *connection, member, document).await?;
    let (digest, tombstoned_at): (String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT stored.content_digest, stored.tombstoned_at FROM evidence_document_versions stored
         WHERE (stored.workspace_id,stored.document_id,stored.version)=($1,$2,$3)
           AND ($4 OR (stored.uploaded_by_member_id=$5 AND EXISTS (
               SELECT 1 FROM control_evidence_request_documents belongs
               WHERE (belongs.workspace_id,belongs.document_id,belongs.control_id,belongs.evidence_request_id)
                   =(stored.workspace_id,stored.document_id,$6,$7))))
         FOR SHARE OF stored",
    )
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .bind(member.reads_uploaded_documents())
    .bind(&member.member_id)
    .bind(control)
    .bind(request)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    Ok(digest)
}
