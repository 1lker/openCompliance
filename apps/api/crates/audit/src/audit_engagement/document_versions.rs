use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    AuditEngagement, EngagementActor, MAX_SELECTIONS, engagement_in_scope,
    period::{Governing, GoverningDateKind},
    selection_unavailable,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, invalid, not_found},
    evidence_documents,
    validation::positive_id,
};

/// Frozen columns of a selected version with the document's current title. Alias `s` is the selection.
const SELECTED_FIELDS: &str = "s.control_id::text AS control_id, s.pin_id::text AS pin_id,
    s.document_id::text AS document_id, d.title AS document_title, s.document_version AS version,
    'sha256:' || s.content_digest AS digest, v.file_name, v.content_type, v.size_bytes, v.uploaded_at,
    s.evidence_on, s.withdrawn_by_member_id, withdrawn_by.display_name AS withdrawn_by_name, s.withdrawn_at,
    (SELECT token.name FROM api_tokens token
     WHERE (token.workspace_id, token.id) = (v.workspace_id, v.api_token_id)) AS uploaded_through";

const SELECTED_JOINS: &str = "JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (s.workspace_id, s.document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (s.workspace_id, s.document_id, s.document_version, s.content_digest)
         LEFT JOIN workspace_member_profiles withdrawn_by
           ON (withdrawn_by.workspace_id, withdrawn_by.member_id) = (s.workspace_id, s.withdrawn_by_member_id)";

/// A document version pinned to a control, chosen for the engagement by its pin.
#[derive(Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DocumentVersionSelection {
    pub(super) control_id: String,
    pub(super) pin_id: String,
}

impl DocumentVersionSelection {
    pub(super) fn valid(&self) -> bool {
        self.ids().is_ok()
    }

    fn ids(&self) -> Result<(i64, i64), AppError> {
        Ok((positive_id(&self.control_id)?, positive_id(&self.pin_id)?))
    }
}

/// The exact version and digest frozen when the engagement was created.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SelectedDocumentVersion {
    control_id: String,
    pin_id: String,
    document_id: String,
    document_title: String,
    version: i32,
    /// SHA-256 frozen at selection, prefixed with sha256:. It stays after access is withdrawn.
    digest: String,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    /// When the server stored this version.
    uploaded_at: DateTime<Utc>,
    /// The date the evidence is about; the period check uses it.
    evidence_on: NaiveDate,
    /// The name of the API token the version was uploaded through; absent when a member
    /// uploaded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    uploaded_through: Option<String>,
    #[schema(required = true)]
    withdrawn_by_member_id: Option<String>,
    #[schema(required = true)]
    withdrawn_by_name: Option<String>,
    /// Set once an operator withdraws the reviewer's access to this version.
    #[schema(required = true)]
    withdrawn_at: Option<DateTime<Utc>>,
}

impl SelectedDocumentVersion {
    pub(super) fn withdrawn(&self) -> bool {
        self.withdrawn_at.is_some()
    }

    pub(super) fn stored_digest(&self) -> &str {
        self.digest.trim_start_matches("sha256:")
    }

    pub(super) fn document_id(&self) -> Result<i64, AppError> {
        positive_id(&self.document_id)
    }

    pub(super) fn version(&self) -> i32 {
        self.version
    }

    pub(super) fn size_bytes(&self) -> Option<usize> {
        usize::try_from(self.size_bytes).ok()
    }

    pub(super) fn file_name(&self) -> &str {
        &self.file_name
    }
}

#[derive(Serialize, ToSchema)]
pub struct WithdrawnDocumentVersion {
    access: Member,
    selection: SelectedDocumentVersion,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/documents/{document_id}/versions/{version}/download",
    operation_id = "downloadAuditDocumentVersion",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("document_id" = String, Path, description = "Selected document ID"),
        ("version" = String, Path, description = "Selected version number")
    ),
    responses(
        (status = 200, description = "The selected version's bytes, matching the frozen digest, as an attachment", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid document ID or version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access to this version was withdrawn, or it is another version of a selected document; the attempt is recorded", body = ApiError),
        (status = 404, description = "Engagement or document unavailable in this scope", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match the frozen digest", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path((id, document_id, version)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let document = positive_id(&document_id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let selected = sqlx::query_as::<_, SelectedDocumentVersion>(&format!(
        "SELECT {SELECTED_FIELDS} FROM audit_engagement_document_versions s {SELECTED_JOINS}
         WHERE s.workspace_id = $1 AND s.engagement_id = $2 AND s.document_id = $3
         ORDER BY s.document_version = $4 DESC LIMIT 1"
    ))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(document)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if selected.version != version || selected.withdrawn() {
        let requested = evidence_documents::version_exists(&mut tx, &member, document, version)
            .await?
            .then_some(version);
        return Err(evidence_documents::deny(tx, &member, Some(document), requested).await);
    }
    let store = evidence_documents::storage(&state)?;
    let bytes = store.read(selected.stored_digest()).await.map_err(|_| {
        tracing::error!("Selected evidence document bytes are missing or changed");
        AppError::internal(ErrorCode::DocumentUnavailable)
    })?;
    evidence_documents::record_engagement_download(
        &mut tx,
        &member,
        &engagement.id,
        document,
        version,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(evidence_documents::attachment(
        &selected.content_type,
        &selected.file_name,
        bytes,
    ))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/documents/{document_id}/versions/{version}/withdraw",
    operation_id = "withdrawAuditDocumentVersion",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("document_id" = String, Path, description = "Selected document ID"),
        ("version" = String, Path, description = "Selected version number")
    ),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Reviewer access to the version withdrawn, or already withdrawn; the digest stays in the record", body = WithdrawnDocumentVersion),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or selected version unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed", body = ApiError)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path((id, document_id, version)): Path<(String, String, String)>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Json<WithdrawnDocumentVersion>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    binding.validate(&member)?;
    let document = positive_id(&document_id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    super::team::require_not_completed(&engagement)?;
    sqlx::query(
        "UPDATE audit_engagement_document_versions
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = $5
         WHERE (workspace_id, engagement_id, document_id, document_version) = ($1, $2, $3, $4)
           AND withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(document)
    .bind(version)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let selection = sqlx::query_as::<_, SelectedDocumentVersion>(&format!(
        "SELECT {SELECTED_FIELDS} FROM audit_engagement_document_versions s {SELECTED_JOINS}
         WHERE (s.workspace_id, s.engagement_id, s.document_id, s.document_version) = ($1, $2, $3, $4)"
    ))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(document)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WithdrawnDocumentVersion {
        access: member,
        selection,
    }))
}

pub(super) async fn selections(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedDocumentVersion>, AppError> {
    sqlx::query_as(&format!(
        "SELECT {SELECTED_FIELDS} FROM audit_engagement_document_versions s {SELECTED_JOINS}
         WHERE s.workspace_id = $1 AND s.engagement_id = $2
         ORDER BY s.document_id, s.document_version LIMIT $3"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind((MAX_SELECTIONS + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Governing date of a pinned document version: the date the evidence is about.
pub(super) async fn governing(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: &str,
    pin_id: &str,
) -> Result<Option<Governing>, AppError> {
    let (Ok(control), Ok(pin)) = (positive_id(control_id), positive_id(pin_id)) else {
        return Ok(None);
    };
    Ok(sqlx::query_scalar::<_, NaiveDate>(
        "SELECT evidence_on FROM control_document_pins WHERE workspace_id = $1 AND control_id = $2 AND id = $3",
    )
    .bind(workspace_id)
    .bind(control)
    .bind(pin)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|date| Governing {
        date,
        kind: GoverningDateKind::EvidenceDated,
    }))
}

/// Freezes the pinned version and digest into the engagement.
pub(super) async fn attach(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &DocumentVersionSelection,
) -> Result<(), AppError> {
    let (control, pin) = selection.ids()?;
    let evidence_on: NaiveDate = sqlx::query_scalar(
        "SELECT evidence_on FROM control_document_pins
         WHERE workspace_id = $1 AND control_id = $2 AND id = $3 FOR SHARE",
    )
    .bind(&engagement.workspace_id)
    .bind(control)
    .bind(pin)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let governing = Governing {
        date: evidence_on,
        kind: GoverningDateKind::EvidenceDated,
    };
    if !governing.inside(engagement.window()) {
        return Err(selection_unavailable());
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_document_versions
             (workspace_id, engagement_id, control_id, pin_id, document_id, document_version,
              content_digest, evidence_on)
         SELECT workspace_id, $2, control_id, id, document_id, document_version, content_digest, evidence_on
         FROM control_document_pins WHERE workspace_id = $1 AND control_id = $3 AND id = $4
         ON CONFLICT (workspace_id, engagement_id, document_id, document_version) DO NOTHING",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control)
    .bind(pin)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    if inserted.rows_affected() != 1 {
        return Err(invalid());
    }
    Ok(())
}
