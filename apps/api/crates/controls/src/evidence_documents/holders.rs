use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{PAGE_SIZE, documents_operator, workspace_document};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    errors::{conflict, database_unavailable, invalid, not_found},
    validation::positive_id,
};

/// What keeps a document version: a control pin or evidence request submission, an open audit
/// engagement selection, an active legal hold, or an active Trust Center publication.
#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HolderKind {
    Control,
    AuditEngagement,
    LegalHold,
    TrustCenter,
}

impl TryFrom<String> for HolderKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "control" => Ok(Self::Control),
            "audit_engagement" => Ok(Self::AuditEngagement),
            "legal_hold" => Ok(Self::LegalHold),
            "trust_center" => Ok(Self::TrustCenter),
            _ => Err("unknown holder kind"),
        }
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VersionHolder {
    #[sqlx(try_from = "String")]
    kind: HolderKind,
    id: String,
    title: String,
}

/// Body of the 409 that refuses to delete a version.
#[derive(Serialize, ToSchema)]
pub struct VersionKept {
    error: ErrorCode,
    /// Controls that pin the version and engagements that selected it, up to 30.
    holders: Vec<VersionHolder>,
}

#[utoipa::path(
    delete, path = "/api/documents/{id}/versions/{version}", operation_id = "deleteEvidenceDocumentVersion",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("version" = String, Path, description = "Version number")
    ),
    responses(
        (status = 400, description = "Invalid document ID or version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused; a role refusal is recorded", body = ApiError),
        (status = 404, description = "Document version not found in this workspace", body = ApiError),
        (status = 409, description = "The version is kept: `document_version_held` lists the controls that pin it and the engagements that selected it; `document_version_retained` means stored versions are kept until a retention rule removes them", body = VersionKept),
        (status = 500, description = "Holders could not be read", body = ApiError)
    )
)]
pub async fn delete_version(
    State(state): State<AppState>,
    Path((id, version)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, Some(&id)).await?;
    let id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    workspace_document(&mut tx, &member, id, true).await?;
    let tombstoned: bool = sqlx::query_scalar(
        "SELECT tombstoned_at IS NOT NULL
         FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    if tombstoned {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    let holders = holders(&mut tx, &member.workspace_id, id, version).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let error = if holders.is_empty() {
        ErrorCode::DocumentVersionRetained
    } else {
        ErrorCode::DocumentVersionHeld
    };
    Err(AppError::with_payload(
        StatusCode::CONFLICT,
        error,
        VersionKept { error, holders },
    ))
}

/// Controls pinning the version or holding it as a submission, open engagements that selected it,
/// active legal holds, and active Trust Center publications.
pub(crate) async fn holders(
    connection: &mut PgConnection,
    workspace_id: &str,
    document: i64,
    version: i32,
) -> Result<Vec<VersionHolder>, AppError> {
    let record_id = format!("{document}:v{version}");
    sqlx::query_as(
        "SELECT kind, id, title FROM (
             SELECT 'control'::text AS kind, c.id::text AS id,
                    COALESCE(latest.definition->>'title', c.title) AS title,
                    1 AS kind_rank, c.id AS num_order, NULL::text AS text_order
             FROM program_controls c
             LEFT JOIN LATERAL (
                 SELECT definition FROM program_control_revisions r
                 WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE c.workspace_id = $1 AND (EXISTS (
                 SELECT 1 FROM control_document_pins p
                 WHERE (p.workspace_id, p.control_id, p.document_id, p.document_version) = (c.workspace_id, c.id, $2, $3)
             ) OR EXISTS (
                 SELECT 1 FROM control_evidence_request_submissions s
                 WHERE (s.workspace_id, s.control_id, s.document_id, s.document_version) = (c.workspace_id, c.id, $2, $3)
             ))
             UNION ALL
             SELECT 'audit_engagement'::text, e.id, e.title, 2, NULL::bigint, e.id
             FROM audit_engagements e
             WHERE e.workspace_id = $1
               AND e.completed_at IS NULL
               AND e.revoked_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM audit_engagement_document_versions s
                   WHERE (s.workspace_id, s.engagement_id, s.document_id, s.document_version) = (e.workspace_id, e.id, $2, $3)
               )
             UNION ALL
             SELECT 'legal_hold'::text, h.id::text, h.title, 3, h.id, NULL::text
             FROM evidence_legal_holds h
             WHERE h.workspace_id = $1
               AND h.released_at IS NULL
               AND h.evidence_class = 'uploaded_documents'
               AND (h.record_id IS NULL OR h.record_id = $4)
             UNION ALL
             SELECT 'trust_center'::text, t.id, t.public_title, 4, NULL::bigint, t.id
             FROM trust_center_documents t
             WHERE t.workspace_id = $1
               AND t.document_id = $2
               AND t.document_version = $3
               AND t.withdrawn_at IS NULL
         ) held
         ORDER BY kind_rank, num_order, text_order LIMIT $5",
    )
    .bind(workspace_id)
    .bind(document)
    .bind(version)
    .bind(&record_id)
    .bind(PAGE_SIZE as i64)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}
