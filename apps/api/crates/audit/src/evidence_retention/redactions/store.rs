use axum::{body::Body, http::HeaderValue, response::Response};
use serde_json::json;
use sqlx::PgConnection;

use super::types::{
    DocVersionMeta, HEADER_CONTENT_REDACTED, HEADER_ORIGINAL_DIGEST, HEADER_REDACTED_DIGEST,
    REDACTION_COLUMNS, RedactionRecord, RedactionReplayRow, RedactionRow, RedactionSummary,
    ResolvedCheckRedaction, ResolvedCheckRow, ResolvedDocRow, ResolvedDocumentRedaction,
};
use crate::{
    AppError,
    errors::{database_input, database_unavailable, not_found},
    evidence_documents,
    evidence_retention::{
        activity::{
            EVENT_EVIDENCE_REDACTED, LifecycleEvent, TARGET_DOCUMENT_VERSION,
            record_lifecycle_event,
        },
        types::EvidenceRetentionClass,
    },
    people::person_sql,
};

/// Wraps [`evidence_documents::attachment`] with explicit redaction provenance headers.
pub fn redacted_attachment(
    content_type: &str,
    file_name: &str,
    file: impl Into<Body>,
    original_digest: &str,
    redacted_digest: &str,
) -> Response {
    let mut response = evidence_documents::attachment(content_type, file_name, file);
    let headers = response.headers_mut();
    headers.insert(HEADER_CONTENT_REDACTED, HeaderValue::from_static("true"));
    if let Ok(value) = HeaderValue::from_str(original_digest) {
        headers.insert(HEADER_ORIGINAL_DIGEST, value);
    }
    if let Ok(value) = HeaderValue::from_str(redacted_digest) {
        headers.insert(HEADER_REDACTED_DIGEST, value);
    }
    response
}

/// Resolves the bound (or latest active) non-tombstoned redacted derivative for a document version.
pub(crate) async fn resolve_document_redaction(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
    document_version: i32,
    bound_redaction_id: Option<i64>,
) -> Result<Option<ResolvedDocumentRedaction>, AppError> {
    let row: Option<ResolvedDocRow> = if let Some(redaction_id) = bound_redaction_id {
        sqlx::query_as(
            "SELECT id AS redaction_id, id::text AS id, original_digest, redacted_digest,
                    redacted_content_digest, redacted_file_name, redacted_content_type,
                    redacted_size_bytes, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND id = $2
               AND target_kind = 'document_version'
               AND document_id = $3
               AND document_version = $4
               AND tombstoned_at IS NULL",
        )
        .bind(workspace_id)
        .bind(redaction_id)
        .bind(document_id)
        .bind(document_version)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    } else {
        sqlx::query_as(
            "SELECT id AS redaction_id, id::text AS id, original_digest, redacted_digest,
                    redacted_content_digest, redacted_file_name, redacted_content_type,
                    redacted_size_bytes, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND target_kind = 'document_version'
               AND document_id = $2
               AND document_version = $3
               AND tombstoned_at IS NULL
             ORDER BY evidence_redactions.id DESC
             LIMIT 1",
        )
        .bind(workspace_id)
        .bind(document_id)
        .bind(document_version)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    };
    Ok(row.map(|row| ResolvedDocumentRedaction {
        id: row.redaction_id,
        summary: RedactionSummary {
            id: row.id,
            original_digest: row.original_digest,
            redacted_digest: row.redacted_digest,
            redacted_fields: row.redacted_fields,
            reason: row.reason,
            created_at: row.created_at,
        },
        content_digest: row.redacted_content_digest,
        file_name: row.redacted_file_name,
        content_type: row.redacted_content_type,
        size_bytes: row.redacted_size_bytes,
    }))
}

/// Resolves the bound (or latest active) non-tombstoned redacted derivative for a check receipt.
pub(crate) async fn resolve_check_redaction(
    connection: &mut PgConnection,
    workspace_id: &str,
    check_id: &str,
    evidence_revision_digest: &str,
    bound_redaction_id: Option<i64>,
) -> Result<Option<ResolvedCheckRedaction>, AppError> {
    let row: Option<ResolvedCheckRow> = if let Some(redaction_id) = bound_redaction_id {
        sqlx::query_as(
            "SELECT id::text AS id, original_digest, redacted_digest,
                    redacted_payload, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND id = $2
               AND target_kind = 'check_receipt'
               AND check_id = $3
               AND evidence_revision_digest = $4
               AND tombstoned_at IS NULL",
        )
        .bind(workspace_id)
        .bind(redaction_id)
        .bind(check_id)
        .bind(evidence_revision_digest)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    } else {
        sqlx::query_as(
            "SELECT id::text AS id, original_digest, redacted_digest,
                    redacted_payload, redacted_fields, reason, created_at
             FROM evidence_redactions
             WHERE workspace_id = $1
               AND target_kind = 'check_receipt'
               AND check_id = $2
               AND evidence_revision_digest = $3
               AND tombstoned_at IS NULL
             ORDER BY evidence_redactions.id DESC
             LIMIT 1",
        )
        .bind(workspace_id)
        .bind(check_id)
        .bind(evidence_revision_digest)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
    };
    Ok(row.map(|row| {
        let mut payload = row.redacted_payload;
        payload.sort_all_objects();
        ResolvedCheckRedaction {
            summary: RedactionSummary {
                id: row.id,
                original_digest: row.original_digest,
                redacted_digest: row.redacted_digest,
                redacted_fields: row.redacted_fields,
                reason: row.reason,
                created_at: row.created_at,
            },
            payload,
        }
    }))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn insert_document_redaction(
    connection: &mut PgConnection,
    member: &crate::access::Member,
    document_id: i64,
    version: i32,
    original_digest: &str,
    redacted_digest: &str,
    redacted_content_digest: &str,
    redacted_file_name: &str,
    redacted_content_type: &str,
    redacted_size_bytes: i64,
    redacted_fields: &[String],
    reason: &str,
    request_id: &str,
    request_digest: &[u8],
) -> Result<Option<RedactionRecord>, AppError> {
    crate::audit_engagement::phases::evidence_changed(
        connection,
        &member.workspace_id,
        None,
        Some((document_id, version)),
    )
    .await?;
    let inserted: Option<RedactionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO evidence_redactions (
             workspace_id, target_kind, document_id, document_version,
             original_digest, redacted_digest, redacted_content_digest,
             redacted_file_name, redacted_content_type, redacted_size_bytes,
             redacted_fields, reason, created_by_member_id, request_id, request_digest
         )
         VALUES ($1, 'document_version', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id::text AS id, target_kind, document_id::text AS document_id,
                   document_version, check_id, evidence_revision_digest,
                   original_digest, redacted_digest, redacted_file_name,
                   redacted_content_type, redacted_size_bytes, redacted_fields, reason,
                   {person} AS created_by, created_at",
        person = person_sql!(
            "evidence_redactions.workspace_id",
            "evidence_redactions.created_by_member_id"
        ),
    )))
    .bind(&member.workspace_id)
    .bind(document_id)
    .bind(version)
    .bind(original_digest)
    .bind(redacted_digest)
    .bind(redacted_content_digest)
    .bind(redacted_file_name)
    .bind(redacted_content_type)
    .bind(redacted_size_bytes)
    .bind(redacted_fields)
    .bind(reason)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(request_digest)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_input)?;

    let Some(inserted) = inserted else {
        return Ok(None);
    };

    crate::audit_engagement::phases::evidence_changed(
        connection,
        &member.workspace_id,
        None,
        Some((document_id, version)),
    )
    .await?;
    let redaction: RedactionRecord = inserted.into();
    let target_ref = format!("{document_id}:v{version}");
    record_lifecycle_event(
        connection,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_EVIDENCE_REDACTED,
            evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
            target_kind: Some(TARGET_DOCUMENT_VERSION),
            target_ref: Some(&target_ref),
            reason: Some(reason),
            audit_engagement_id: None,
            metadata: json!({
                "redactionId": redaction.id,
                "documentId": document_id.to_string(),
                "version": version,
                "originalDigest": redaction.original_digest,
                "redactedDigest": redaction.redacted_digest,
                "redactedFields": redaction.redacted_fields,
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    Ok(Some(redaction))
}

pub(super) async fn load_doc_version(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
    version: i32,
) -> Result<DocVersionMeta, AppError> {
    sqlx::query_as(
        "SELECT content_digest, file_name, content_type, tombstoned_at
         FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
    )
    .bind(workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

pub(super) async fn load_doc_version_for_share(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
    version: i32,
) -> Result<DocVersionMeta, AppError> {
    sqlx::query_as(
        "SELECT content_digest, file_name, content_type, tombstoned_at
         FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3
         FOR SHARE",
    )
    .bind(workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

pub(super) async fn load_redaction_by_request(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<Option<RedactionReplayRow>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {REDACTION_COLUMNS}, r.request_digest
         FROM evidence_redactions r
         WHERE r.workspace_id = $1 AND r.created_by_member_id = $2 AND r.request_id = $3"
    )))
    .bind(workspace_id)
    .bind(member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}
