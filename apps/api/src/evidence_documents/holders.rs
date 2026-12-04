use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{PAGE_SIZE, documents_operator, workspace_document};
use crate::{
    ApiError, ApiFailure, AppState, access,
    control_register::{invalid, not_found, positive_id},
};

/// What keeps a document version: a control pin or evidence request submission, or an audit
/// engagement selection.
#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HolderKind {
    Control,
    AuditEngagement,
}

impl TryFrom<String> for HolderKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "control" => Ok(Self::Control),
            "audit_engagement" => Ok(Self::AuditEngagement),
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
pub(crate) struct VersionKept {
    error: &'static str,
    /// Controls that pin the version and engagements that selected it, up to 30.
    holders: Vec<VersionHolder>,
}

pub(crate) enum DeleteFailure {
    Api(ApiFailure),
    Kept(VersionKept),
}

impl From<ApiFailure> for DeleteFailure {
    fn from(failure: ApiFailure) -> Self {
        Self::Api(failure)
    }
}

impl IntoResponse for DeleteFailure {
    fn into_response(self) -> Response {
        match self {
            Self::Api(failure) => failure.into_response(),
            Self::Kept(kept) => (StatusCode::CONFLICT, Json(kept)).into_response(),
        }
    }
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
pub(crate) async fn delete_version(
    State(state): State<AppState>,
    Path((id, version)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, DeleteFailure> {
    let id = positive_id(&id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let (mut tx, member) = documents_operator(&state, &headers, true, Some(id)).await?;
    workspace_document(&mut tx, &member, id, true).await?;
    if !super::version_exists(&mut tx, &member, id, version).await? {
        return Err(not_found().into());
    }
    let holders = holders(&mut tx, &member.workspace_id, id, version).await?;
    tx.commit().await.map_err(access::unavailable)?;
    let error = if holders.is_empty() {
        "document_version_retained"
    } else {
        "document_version_held"
    };
    Err(DeleteFailure::Kept(VersionKept { error, holders }))
}

/// Controls pinning the version or holding it as a submission, then engagements that selected it.
pub(crate) async fn holders(
    connection: &mut PgConnection,
    workspace_id: &str,
    document: i64,
    version: i32,
) -> Result<Vec<VersionHolder>, ApiFailure> {
    sqlx::query_as(
        "SELECT kind, id, title FROM (
             SELECT 'control'::text AS kind, c.id::text AS id,
                    COALESCE(latest.definition->>'title', c.title) AS title, c.id AS control_order, NULL AS engagement_order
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
             SELECT 'audit_engagement', e.id, e.title, NULL, e.id
             FROM audit_engagements e
             WHERE e.workspace_id = $1 AND EXISTS (
                 SELECT 1 FROM audit_engagement_document_versions s
                 WHERE (s.workspace_id, s.engagement_id, s.document_id, s.document_version) = (e.workspace_id, e.id, $2, $3)
             )
         ) held
         ORDER BY kind DESC, control_order, engagement_order LIMIT $4",
    )
    .bind(workspace_id)
    .bind(document)
    .bind(version)
    .bind(PAGE_SIZE as i64)
    .fetch_all(connection)
    .await
    .map_err(access::unavailable)
}
