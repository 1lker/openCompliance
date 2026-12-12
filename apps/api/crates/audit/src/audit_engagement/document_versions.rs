use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AuditEngagement, EngagementActor, MAX_SELECTIONS, engagement_in_scope,
    period::{Governing, GoverningDateKind},
    selection_unavailable,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::reviewer_guard::deny_audit_record_access,
    control_register::manual_evidence::ACCEPTING_DECISIONS,
    errors::{self, conflict, invalid, not_found},
    evidence_documents,
    evidence_retention::{
        activity::{
            EVENT_AUDIT_RECORD_ACCESS_DENIED, EVENT_AUDIT_RECORD_WITHDRAWN, LifecycleEvent,
            TARGET_DOCUMENT_VERSION, record_lifecycle_event,
        },
        redactions::{self, RedactionSummary},
        types::EvidenceRetentionClass,
    },
    limits::TEXT_MAX,
    people::{self, NamesPeople, PersonRef, person_sql, profile_display_name_sql},
    validation::{positive_id, text},
};

/// Frozen columns of a selected version with the document's current title. Alias `s` is the selection.
const SELECTED_FIELDS: &str = concat!(
    "s.control_id::text AS control_id, s.pin_id::text AS pin_id,
    s.evidence_request_id::text AS evidence_request_id, s.submission_attempt,
    s.document_id::text AS document_id, d.title AS document_title, s.document_version AS version,
    'sha256:' || s.content_digest AS digest, v.file_name, v.content_type, v.size_bytes, v.uploaded_at,
    s.evidence_on, s.withdrawn_by_member_id, ",
    profile_display_name_sql!("withdrawn_by"),
    " AS withdrawn_by_name, ",
    person_sql!("s.workspace_id", "s.withdrawn_by_member_id"),
    " AS withdrawn_by,
    s.withdrawn_at, s.withdrawn_reason, v.tombstoned_at, s.redaction_id,
    (SELECT token.name FROM api_tokens token
     WHERE (token.workspace_id, token.id) = (v.workspace_id, v.api_token_id)) AS uploaded_through"
);

const SELECTED_JOINS: &str = "JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (s.workspace_id, s.document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (s.workspace_id, s.document_id, s.document_version, s.content_digest)
         LEFT JOIN workspace_member_profiles withdrawn_by
           ON (withdrawn_by.workspace_id, withdrawn_by.member_id) = (s.workspace_id, s.withdrawn_by_member_id)";

fn is_false(value: &bool) -> bool {
    !*value
}

/// Optional download/read variant for engagement documents and checks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DownloadVariant {
    Original,
    Redacted,
}

/// Optional `?variant=original|redacted` query parameter for engagement reads and downloads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DownloadVariantQuery {
    pub variant: Option<DownloadVariant>,
}

/// Request body for `POST /api/audit-engagements/{id}/documents/{document_id}/versions/{version}/withdraw`.
/// `reason` is optional for backward compatibility with earlier callers; when provided it must
/// contain 1..=2000 non-whitespace characters.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawDocumentVersionRequest {
    #[serde(flatten)]
    actor: EngagementActor,
    #[serde(default)]
    #[schema(max_length = 2000)]
    reason: Option<String>,
}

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

/// A document version uploaded on an evidence request submission, frozen into the engagement.
#[derive(Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EvidenceRequestUploadSelection {
    pub(super) control_id: String,
    pub(super) evidence_request_id: String,
    pub(super) attempt: i32,
}

impl EvidenceRequestUploadSelection {
    pub(super) fn valid(&self) -> bool {
        self.ids().is_ok()
    }

    pub(super) fn ids(&self) -> Result<(i64, i64, i32), AppError> {
        if self.attempt <= 0 {
            return Err(invalid());
        }
        Ok((
            positive_id(&self.control_id)?,
            positive_id(&self.evidence_request_id)?,
            self.attempt,
        ))
    }
}

#[derive(FromRow)]
struct SelectedDocumentVersionRow {
    control_id: String,
    pin_id: Option<String>,
    evidence_request_id: Option<String>,
    submission_attempt: Option<i32>,
    document_id: String,
    document_title: String,
    version: i32,
    digest: String,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    uploaded_at: DateTime<Utc>,
    evidence_on: NaiveDate,
    uploaded_through: Option<String>,
    withdrawn_by_member_id: Option<String>,
    withdrawn_by_name: Option<String>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
    withdrawn_at: Option<DateTime<Utc>>,
    withdrawn_reason: Option<String>,
    tombstoned_at: Option<DateTime<Utc>>,
    redaction_id: Option<i64>,
}

/// The exact version and digest frozen when the engagement was created (or its immutable redacted
/// derivative when restricted export applies).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SelectedDocumentVersion {
    control_id: String,
    /// Control document pin ID when pinned from control documents; absent for evidence-request uploads.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pin_id: Option<String>,
    /// Evidence request ID when pinned from an evidence-request upload; absent for control pins.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    evidence_request_id: Option<String>,
    /// Submission attempt number when pinned from an evidence-request upload.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    submission_attempt: Option<i32>,
    document_id: String,
    document_title: String,
    version: i32,
    /// SHA-256 of the served bytes (frozen original, or redacted derivative digest when redacted),
    /// or `null` for reviewers when the selection is withdrawn or awaiting redaction under
    /// restricted export.
    #[schema(required = true)]
    digest: Option<String>,
    /// Original immutable SHA-256 digest when `redacted` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    original_digest: Option<String>,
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
    /// Person who withdrew access, carrying real membership status for operators; omitted from handoff JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_by: Option<PersonRef>,
    /// Set once an operator withdraws the reviewer's access to this version.
    #[schema(required = true)]
    withdrawn_at: Option<DateTime<Utc>>,
    /// Operator-supplied reason for withdrawing access to this version, if provided.
    #[schema(required = true)]
    withdrawn_reason: Option<String>,
    /// Set when retention or DSR erasure deleted the original stored bytes to a digest tombstone.
    #[serde(skip_serializing_if = "Option::is_none")]
    tombstoned_at: Option<DateTime<Utc>>,
    /// True when this selection resolves to an immutable redacted derivative.
    #[serde(default, skip_serializing_if = "is_false")]
    redacted: bool,
    /// Summary of the redacted derivative linked to the original digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    redaction: Option<RedactionSummary>,
    /// True when restricted export requires a redacted derivative and none exists yet.
    #[serde(default, skip_serializing_if = "is_false")]
    redaction_missing: bool,
    /// 64-hex `EvidenceStore` digest of the redacted derivative bytes when `redacted` is true.
    #[serde(skip)]
    redacted_content_digest: Option<String>,
}

impl NamesPeople for SelectedDocumentVersion {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.withdrawn_by.as_mut().into_iter().collect()
    }
}

impl SelectedDocumentVersion {
    pub(super) fn withdrawn(&self) -> bool {
        self.withdrawn_at.is_some()
    }

    pub(super) fn tombstoned(&self) -> bool {
        self.tombstoned_at.is_some()
    }

    pub(super) fn is_redacted(&self) -> bool {
        self.redacted
    }

    pub(super) fn redaction_missing(&self) -> bool {
        self.redaction_missing
    }

    pub(super) fn redaction(&self) -> Option<&RedactionSummary> {
        self.redaction.as_ref()
    }

    pub(super) fn stored_digest(&self) -> &str {
        self.redacted_content_digest
            .as_deref()
            .or_else(|| {
                self.digest
                    .as_deref()
                    .map(|digest| digest.trim_start_matches("sha256:"))
            })
            .unwrap_or_default()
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

    pub(super) fn is_evidence_request_upload(&self) -> bool {
        self.evidence_request_id.is_some()
    }

    pub(super) fn unavailable_for_review(&self) -> bool {
        self.withdrawn() || self.redaction_missing() || (self.tombstoned() && !self.is_redacted())
    }
}

async fn hydrate_selection(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    row: SelectedDocumentVersionRow,
    is_reviewer: bool,
    for_handoff: bool,
) -> Result<SelectedDocumentVersion, AppError> {
    let mut selection = SelectedDocumentVersion {
        control_id: row.control_id,
        pin_id: row.pin_id,
        evidence_request_id: row.evidence_request_id,
        submission_attempt: row.submission_attempt,
        document_id: row.document_id,
        document_title: row.document_title,
        version: row.version,
        digest: Some(row.digest),
        original_digest: None,
        file_name: row.file_name,
        content_type: row.content_type,
        size_bytes: row.size_bytes,
        uploaded_at: row.uploaded_at,
        evidence_on: row.evidence_on,
        uploaded_through: row.uploaded_through,
        withdrawn_by_member_id: row.withdrawn_by_member_id,
        withdrawn_by_name: row.withdrawn_by_name,
        withdrawn_by: if for_handoff { None } else { row.withdrawn_by },
        withdrawn_at: row.withdrawn_at,
        withdrawn_reason: row.withdrawn_reason,
        tombstoned_at: row.tombstoned_at,
        redacted: false,
        redaction: None,
        redaction_missing: false,
        redacted_content_digest: None,
    };

    let restricted = engagement.restricts_documents() || row.redaction_id.is_some();
    if restricted && !selection.withdrawn() {
        let doc_id = positive_id(&selection.document_id)?;
        if let Some(resolved) = redactions::resolve_document_redaction(
            connection,
            &engagement.workspace_id,
            doc_id,
            selection.version,
            row.redaction_id,
        )
        .await?
        {
            selection.original_digest = selection.digest.clone();
            selection.digest = Some(resolved.summary.redacted_digest.clone());
            selection.file_name = resolved.file_name;
            selection.content_type = resolved.content_type;
            selection.size_bytes = resolved.size_bytes;
            selection.redacted = true;
            selection.redaction = Some(resolved.summary);
            selection.redacted_content_digest = Some(resolved.content_digest);
        } else if !selection.tombstoned() {
            selection.redaction_missing = true;
        }
    }

    if is_reviewer && (selection.withdrawn() || selection.redaction_missing) {
        selection.document_title = if selection.withdrawn() {
            "Withdrawn document".to_owned()
        } else {
            "Restricted document (redaction pending)".to_owned()
        };
        selection.file_name.clear();
        selection.content_type = "application/octet-stream".to_owned();
        selection.size_bytes = 0;
        selection.digest = None;
        selection.original_digest = None;
    } else if for_handoff && selection.withdrawn() {
        selection.document_title = "Withdrawn document".to_owned();
        selection.file_name.clear();
        selection.content_type = "application/octet-stream".to_owned();
        selection.size_bytes = 0;
    }

    Ok(selection)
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
        ("version" = String, Path, description = "Selected version number"),
        ("variant" = Option<DownloadVariant>, Query, description = "Optional variant (`original` or `redacted`); reviewers are refused unredacted originals on restricted engagements")
    ),
    responses(
        (status = 200, description = "The selected version's bytes (or its immutable redacted derivative when restricted) as an attachment", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid document ID, version, or variant", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access to this version was withdrawn, restricted to redacted derivatives only, or another version was requested; the attempt is recorded", body = ApiError),
        (status = 404, description = "Engagement or document unavailable in this scope", body = ApiError),
        (status = 409, description = "Original bytes were tombstoned under retention, or a redacted derivative is required and not yet prepared", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match the frozen digest", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path((id, document_id, version)): Path<(String, String, String)>,
    headers: HeaderMap,
    query: Result<Query<DownloadVariantQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let document = positive_id(&document_id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let selected = sqlx::query_as::<_, SelectedDocumentVersionRow>(&format!(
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

    if selected.version != version || selected.withdrawn_at.is_some() {
        if selected.version == version && selected.withdrawn_at.is_some() {
            let target_ref = format!("{document}:v{version}");
            record_lifecycle_event(
                &mut tx,
                LifecycleEvent {
                    workspace_id: &member.workspace_id,
                    actor_member_id: &member.member_id,
                    kind: EVENT_AUDIT_RECORD_ACCESS_DENIED,
                    evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                    target_kind: Some(TARGET_DOCUMENT_VERSION),
                    target_ref: Some(&target_ref),
                    reason: Some("withdrawn"),
                    audit_engagement_id: Some(&engagement.id),
                    metadata: json!({
                        "denialReason": "withdrawn",
                        "errorCode": ErrorCode::DocumentAccessDenied.as_str(),
                    }),
                },
            )
            .await
            .map_err(errors::database_unavailable)?;
        }
        let requested = evidence_documents::version_exists(&mut tx, &member, document, version)
            .await?
            .then_some(version);
        return Err(evidence_documents::deny(tx, &member, Some(document), requested).await);
    }

    let restricted = engagement.restricts_documents() || selected.redaction_id.is_some();
    let target_ref = format!("{document}:v{version}");

    if restricted {
        if query.variant == Some(DownloadVariant::Original) {
            if member.is_reviewer() {
                return Err(deny_audit_record_access(
                    tx,
                    &member,
                    Some(&engagement.id),
                    "document_version",
                    &target_ref,
                    "unredacted_export_restricted",
                    ErrorCode::UnredactedExportRestricted,
                )
                .await);
            }
            if selected.tombstoned_at.is_some() {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            return serve_original(
                &state,
                tx,
                member,
                &engagement.id,
                document,
                version,
                selected,
            )
            .await;
        }

        if let Some(resolved) = redactions::resolve_document_redaction(
            &mut tx,
            &member.workspace_id,
            document,
            version,
            selected.redaction_id,
        )
        .await?
        {
            let store = evidence_documents::storage(&state)?;
            let bytes = evidence_documents::read_stored_or_tombstoned(
                &mut *tx,
                store,
                evidence_documents::StoredBlobRow::DocumentRedaction {
                    workspace_id: &member.workspace_id,
                    redaction_id: resolved.id,
                },
                &resolved.content_digest,
                ErrorCode::DocumentUnavailable,
            )
            .await?;
            evidence_documents::record_engagement_download(
                &mut tx,
                &member,
                &engagement.id,
                document,
                version,
            )
            .await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Ok(redactions::redacted_attachment(
                &resolved.content_type,
                &resolved.file_name,
                bytes,
                &resolved.summary.original_digest,
                &resolved.summary.redacted_digest,
            ));
        }

        if selected.tombstoned_at.is_some() {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }
        if member.is_reviewer() {
            return Err(deny_audit_record_access(
                tx,
                &member,
                Some(&engagement.id),
                "document_version",
                &target_ref,
                "unredacted_export_restricted",
                ErrorCode::UnredactedExportRestricted,
            )
            .await);
        }
        return Err(conflict(ErrorCode::RedactedDerivativeRequired));
    }

    if query.variant == Some(DownloadVariant::Redacted) {
        let Some(resolved) = redactions::resolve_document_redaction(
            &mut tx,
            &member.workspace_id,
            document,
            version,
            selected.redaction_id,
        )
        .await?
        else {
            if selected.tombstoned_at.is_some() {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            return Err(conflict(ErrorCode::RedactedDerivativeRequired));
        };
        let store = evidence_documents::storage(&state)?;
        let bytes = evidence_documents::read_stored_or_tombstoned(
            &mut *tx,
            store,
            evidence_documents::StoredBlobRow::DocumentRedaction {
                workspace_id: &member.workspace_id,
                redaction_id: resolved.id,
            },
            &resolved.content_digest,
            ErrorCode::DocumentUnavailable,
        )
        .await?;
        evidence_documents::record_engagement_download(
            &mut tx,
            &member,
            &engagement.id,
            document,
            version,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(redactions::redacted_attachment(
            &resolved.content_type,
            &resolved.file_name,
            bytes,
            &resolved.summary.original_digest,
            &resolved.summary.redacted_digest,
        ));
    }

    if selected.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    serve_original(
        &state,
        tx,
        member,
        &engagement.id,
        document,
        version,
        selected,
    )
    .await
}

async fn serve_original(
    state: &AppState,
    mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
    member: Member,
    engagement_id: &str,
    document: i64,
    version: i32,
    selected: SelectedDocumentVersionRow,
) -> Result<Response, AppError> {
    let store = evidence_documents::storage(state)?;
    let stored_digest = selected.digest.trim_start_matches("sha256:");
    let bytes = evidence_documents::read_stored_or_tombstoned(
        &mut *tx,
        store,
        evidence_documents::StoredBlobRow::DocumentVersion {
            workspace_id: &member.workspace_id,
            document_id: document,
            version,
        },
        stored_digest,
        ErrorCode::DocumentUnavailable,
    )
    .await?;
    evidence_documents::record_engagement_download(
        &mut tx,
        &member,
        engagement_id,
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
    request_body = WithdrawDocumentVersionRequest,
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
    payload: Result<Json<WithdrawDocumentVersionRequest>, JsonRejection>,
) -> Result<Json<WithdrawnDocumentVersion>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let reason = input
        .reason
        .as_deref()
        .map(|raw| text(raw, TEXT_MAX))
        .transpose()?;
    let document = positive_id(&document_id)?;
    let version = i32::try_from(positive_id(&version)?).map_err(|_| invalid())?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    super::team::require_not_completed(&engagement)?;
    let updated = sqlx::query(
        "UPDATE audit_engagement_document_versions
         SET withdrawn_at = statement_timestamp(),
             withdrawn_by_member_id = $5,
             withdrawn_reason = $6
         WHERE (workspace_id, engagement_id, document_id, document_version) = ($1, $2, $3, $4)
           AND withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(document)
    .bind(version)
    .bind(&member.member_id)
    .bind(&reason)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let row = sqlx::query_as::<_, SelectedDocumentVersionRow>(&format!(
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
    if updated.rows_affected() == 1 {
        let target_ref = format!("{document}:v{version}");
        let event_reason = reason
            .as_deref()
            .unwrap_or("Withdrawn from audit engagement");
        record_lifecycle_event(
            &mut tx,
            LifecycleEvent {
                workspace_id: &member.workspace_id,
                actor_member_id: &member.member_id,
                kind: EVENT_AUDIT_RECORD_WITHDRAWN,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                target_kind: Some(TARGET_DOCUMENT_VERSION),
                target_ref: Some(&target_ref),
                reason: Some(event_reason),
                audit_engagement_id: Some(&engagement.id),
                metadata: json!({
                    "engagementId": engagement.id,
                    "documentId": document.to_string(),
                    "version": version,
                }),
            },
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let mut selection = hydrate_selection(&mut tx, &engagement, row, false, false).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut selection]);
    Ok(Json(WithdrawnDocumentVersion {
        access: member,
        selection,
    }))
}

pub(super) async fn selections(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    is_reviewer: bool,
    for_handoff: bool,
) -> Result<Vec<SelectedDocumentVersion>, AppError> {
    let rows: Vec<SelectedDocumentVersionRow> = sqlx::query_as(&format!(
        "SELECT {SELECTED_FIELDS} FROM audit_engagement_document_versions s {SELECTED_JOINS}
         WHERE s.workspace_id = $1 AND s.engagement_id = $2
         ORDER BY s.document_id, s.document_version LIMIT $3"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind((MAX_SELECTIONS + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(hydrate_selection(connection, engagement, row, is_reviewer, for_handoff).await?);
    }
    Ok(out)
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
    let (evidence_on, tombstoned_at): (NaiveDate, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT p.evidence_on, v.tombstoned_at
         FROM control_document_pins p
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (p.workspace_id, p.document_id, p.document_version, p.content_digest)
         WHERE p.workspace_id = $1 AND p.control_id = $2 AND p.id = $3
         FOR SHARE OF p, v",
    )
    .bind(&engagement.workspace_id)
    .bind(control)
    .bind(pin)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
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

/// Governing date of an evidence-request uploaded document: the date the submission recorded it for.
pub(super) async fn governing_request_upload(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: &str,
    evidence_request_id: &str,
    attempt: i32,
) -> Result<Option<Governing>, AppError> {
    let (Ok(control), Ok(request_id)) = (positive_id(control_id), positive_id(evidence_request_id))
    else {
        return Ok(None);
    };
    if attempt <= 0 {
        return Ok(None);
    }
    let query = format!(
        "SELECT s.evidence_on
         FROM control_evidence_request_submissions s
         JOIN control_evidence_request_reviews rev
           ON (rev.workspace_id, rev.control_id, rev.evidence_request_id, rev.attempt)
            = (s.workspace_id, s.control_id, s.evidence_request_id, s.attempt)
         WHERE s.workspace_id = $1 AND s.control_id = $2
           AND s.evidence_request_id = $3 AND s.attempt = $4
           AND s.document_id IS NOT NULL
           AND rev.decision IN ({ACCEPTING_DECISIONS})"
    );
    Ok(sqlx::query_scalar::<_, NaiveDate>(&query)
        .bind(workspace_id)
        .bind(control)
        .bind(request_id)
        .bind(attempt)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .map(|date| Governing {
            date,
            kind: GoverningDateKind::EvidenceDated,
        }))
}

/// Freezes an accepted evidence-request uploaded document version and digest into the engagement.
pub(super) async fn attach_request_upload(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &EvidenceRequestUploadSelection,
) -> Result<(), AppError> {
    let (control, request_id, attempt) = selection.ids()?;
    let query = format!(
        "SELECT s.evidence_on, v.tombstoned_at
         FROM control_evidence_request_submissions s
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (s.workspace_id, s.document_id, s.document_version, s.content_digest)
         JOIN control_evidence_request_reviews rev
           ON (rev.workspace_id, rev.control_id, rev.evidence_request_id, rev.attempt)
            = (s.workspace_id, s.control_id, s.evidence_request_id, s.attempt)
         WHERE s.workspace_id = $1 AND s.control_id = $2
           AND s.evidence_request_id = $3 AND s.attempt = $4
           AND s.document_id IS NOT NULL
           AND rev.decision IN ({ACCEPTING_DECISIONS})
         FOR SHARE OF s, v"
    );
    let (evidence_on, tombstoned_at): (NaiveDate, Option<DateTime<Utc>>) = sqlx::query_as(&query)
        .bind(&engagement.workspace_id)
        .bind(control)
        .bind(request_id)
        .bind(attempt)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(selection_unavailable)?;
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    let governing = Governing {
        date: evidence_on,
        kind: GoverningDateKind::EvidenceDated,
    };
    if !governing.inside(engagement.window()) {
        return Err(selection_unavailable());
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_document_versions
             (workspace_id, engagement_id, control_id, evidence_request_id, submission_attempt,
              document_id, document_version, content_digest, evidence_on)
         SELECT workspace_id, $2, control_id, evidence_request_id, attempt,
                document_id, document_version, content_digest, evidence_on
         FROM control_evidence_request_submissions
         WHERE workspace_id = $1 AND control_id = $3
           AND evidence_request_id = $4 AND attempt = $5
           AND document_id IS NOT NULL
         ON CONFLICT (workspace_id, engagement_id, document_id, document_version) DO NOTHING",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control)
    .bind(request_id)
    .bind(attempt)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    if inserted.rows_affected() != 1 {
        return Err(invalid());
    }
    Ok(())
}

#[derive(FromRow)]
struct FeedbackDocRow {
    withdrawn_at: Option<DateTime<Utc>>,
    redaction_id: Option<i64>,
    tombstoned_at: Option<DateTime<Utc>>,
}

/// Verifies that `(document_id, version)` is pinned to `engagement` and currently available to
/// `member` before recording a disposition or follow-up on it.
pub(super) async fn verify_selected_for_feedback(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
    document_id: i64,
    version: i32,
) -> Result<Transaction<'static, Postgres>, AppError> {
    let row: Option<FeedbackDocRow> = sqlx::query_as(
        "SELECT s.withdrawn_at, s.redaction_id, v.tombstoned_at
         FROM audit_engagement_document_versions s
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (s.workspace_id, s.document_id, s.document_version, s.content_digest)
         WHERE (s.workspace_id, s.engagement_id, s.document_id, s.document_version)
             = ($1, $2, $3, $4)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(FeedbackDocRow {
        withdrawn_at,
        redaction_id,
        tombstoned_at,
    }) = row
    else {
        return Err(not_found());
    };
    let target_ref = format!("{document_id}:v{version}");
    if withdrawn_at.is_some() {
        return Err(deny_audit_record_access(
            tx,
            member,
            Some(&engagement.id),
            "document_version",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    let restricted = engagement.restricts_documents() || redaction_id.is_some();
    if restricted {
        let resolved = redactions::resolve_document_redaction(
            &mut tx,
            &member.workspace_id,
            document_id,
            version,
            redaction_id,
        )
        .await?;
        if resolved.is_none() {
            if tombstoned_at.is_some() {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            if member.is_reviewer() {
                return Err(deny_audit_record_access(
                    tx,
                    member,
                    Some(&engagement.id),
                    "document_version",
                    &target_ref,
                    "unredacted_export_restricted",
                    ErrorCode::UnredactedExportRestricted,
                )
                .await);
            }
        }
    } else if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    Ok(tx)
}
