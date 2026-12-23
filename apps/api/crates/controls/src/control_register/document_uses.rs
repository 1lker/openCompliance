//! What one stored document is evidence for: the controls and evidence items that hold a version of
//! it, and until when it counts there. Whoever may open the document may read every control, so the
//! answer names nothing its reader could not already open.
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::Serialize;
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    APPLICABLE_PIN, TODAY_UTC, current_control_definitions_including_retired,
    evidence_items::{
        EvidenceItemCadence, EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus,
        due_soon_days, item_state_with_fallback, latest_covering_evidence_on_sql, parse_interval,
    },
    evidence_schedule::EvidenceInterval,
};
use crate::{
    ApiError, AppError, AppState,
    access::Member,
    config::DueSoonWindow,
    errors::database_unavailable,
    evidence_documents::{documents_operator, workspace_document},
    validation::positive_id,
};

/// Whether the document still counts where it is used, on the server's clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DocumentUseState {
    /// It counts today.
    Current,
    /// It counts today and falls due within the deployment's due-soon window.
    DueSoon,
    /// Its evidence date is older than one interval of the item.
    Stale,
    /// Newer evidence covers the item.
    Replaced,
    /// It is pinned to an earlier revision of the control and no longer counts for the current one.
    EarlierRevision,
    /// The item or the control is marked not applicable.
    NotApplicable,
    /// The item or the control was retired.
    Retired,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentUse {
    control_id: String,
    control_title: String,
    /// The evidence item the document answers; null when it is pinned to the control itself.
    #[schema(required = true)]
    item_name: Option<String>,
    /// The newest version of the document used here.
    version: i32,
    /// The date that version is evidence for.
    evidence_on: NaiveDate,
    state: DocumentUseState,
    /// The day new evidence falls due; null when the item sets no interval, and for a document
    /// pinned to the control itself, whose schedule the control decides.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    /// How the evidence item is collected. Only `periodic` evidence can fall due. Null for a document
    /// pinned to the control itself.
    #[schema(required = true)]
    cadence: Option<EvidenceItemCadence>,
    /// How often the control asks for evidence, for a document pinned to the control itself; null
    /// for an evidence item, which keeps its own schedule.
    #[schema(required = true)]
    control_interval: Option<EvidenceInterval>,
}

#[derive(Serialize, ToSchema)]
pub struct DocumentUses {
    access: Member,
    uses: Vec<DocumentUse>,
}

#[derive(FromRow)]
struct Row {
    control_id: i64,
    control_title: String,
    is_control_excluded: bool,
    is_control_retired: bool,
    control_interval: Option<String>,
    is_current_revision: bool,
    item: Option<DbJson<EvidenceItemDefinition>>,
    item_status: Option<DbJson<EvidenceItemStatus>>,
    item_latest_on: Option<NaiveDate>,
    version: i32,
    evidence_on: NaiveDate,
    today: NaiveDate,
}

impl Row {
    fn into_use(self, due_soon_days: Option<u16>) -> DocumentUse {
        let control_interval = self.control_interval.as_deref().and_then(parse_interval);
        let status = self
            .item_status
            .map_or(EvidenceItemStatus::Active, |DbJson(status)| status);
        let (timed, due_on) =
            self.item
                .as_ref()
                .map_or((EvidenceItemState::Current, None), |DbJson(definition)| {
                    item_state_with_fallback(
                        definition,
                        control_interval,
                        status,
                        Some(self.evidence_on),
                        self.today,
                        due_soon_days,
                    )
                });
        let state = if self.is_control_retired || status == EvidenceItemStatus::Retired {
            DocumentUseState::Retired
        } else if self.is_control_excluded || status == EvidenceItemStatus::NotApplicable {
            DocumentUseState::NotApplicable
        } else if self.item.is_none() && !self.is_current_revision {
            DocumentUseState::EarlierRevision
        } else if self
            .item_latest_on
            .is_some_and(|latest| latest > self.evidence_on)
        {
            DocumentUseState::Replaced
        } else {
            match timed {
                EvidenceItemState::DueSoon => DocumentUseState::DueSoon,
                EvidenceItemState::Stale => DocumentUseState::Stale,
                EvidenceItemState::NotApplicable => DocumentUseState::NotApplicable,
                EvidenceItemState::Current | EvidenceItemState::Missing => {
                    DocumentUseState::Current
                }
            }
        };
        let is_counting = matches!(
            state,
            DocumentUseState::Current | DocumentUseState::DueSoon | DocumentUseState::Stale
        );
        let cadence = self.item.as_ref().map(|DbJson(item)| item.cadence);
        DocumentUse {
            control_id: self.control_id.to_string(),
            control_title: self.control_title,
            item_name: self.item.map(|DbJson(definition)| definition.name),
            version: self.version,
            evidence_on: self.evidence_on,
            state,
            due_on: due_on.filter(|_| is_counting),
            cadence,
            control_interval: control_interval.filter(|_| cadence.is_none()),
        }
    }
}

#[utoipa::path(
    get, path = "/api/documents/{id}/uses", operation_id = "listEvidenceDocumentUses",
    params(("id" = String, Path, description = "Document ID")),
    responses(
        (status = 200, description = "Each control or evidence item that uses the document, with its newest version there and until when it counts", body = DocumentUses),
        (status = 400, description = "Invalid document ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot open the document; the attempt is recorded", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError),
        (status = 500, description = "Uses could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<Json<DocumentUses>, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, Some(&id)).await?;
    let id = positive_id(&id)?;
    // The one lookup every document read uses, so whoever may not see the document sees no use of it.
    workspace_document(&mut tx, &member, id, false).await?;
    let item_latest_on =
        latest_covering_evidence_on_sql("i", "item.definition", "c.revision", None);
    // One row for each item, and one for the control itself when none of its items holds the
    // document. An item counts evidence from any revision of its control; a bare pin only from the
    // current one, so its newest revision is read first.
    let rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT used.control_id, c.definition->>'title' AS control_title,
                COALESCE(c.definition->>'applicability' = 'excluded', FALSE) AS is_control_excluded,
                control.retired_at IS NOT NULL AS is_control_retired,
                c.definition->>'evidenceInterval' AS control_interval,
                used.control_revision = c.revision AS is_current_revision,
                item.definition AS item, to_jsonb(item.status) AS item_status,
                CASE WHEN i.id IS NOT NULL THEN {item_latest_on} END AS item_latest_on,
                used.version, used.evidence_on, {TODAY_UTC} AS today
         FROM (
             SELECT DISTINCT ON (pin.control_id, link.item_id)
                    pin.control_id, link.item_id, pin.control_revision,
                    pin.document_version AS version, pin.evidence_on,
                    bool_or(link.item_id IS NOT NULL) OVER (PARTITION BY pin.control_id) AS has_item
             FROM control_document_pins pin
             LEFT JOIN control_evidence_item_documents link
               ON (link.workspace_id, link.pin_id) = (pin.workspace_id, pin.id)
             WHERE (pin.workspace_id, pin.document_id) = ($1, $2) AND {APPLICABLE_PIN}
             ORDER BY pin.control_id, link.item_id,
                      CASE WHEN link.item_id IS NULL THEN pin.control_revision END DESC,
                      pin.evidence_on DESC, pin.id DESC
         ) used
         JOIN ({controls}) c ON c.id = used.control_id
         JOIN program_controls control ON (control.workspace_id, control.id) = ($1, used.control_id)
         LEFT JOIN control_evidence_items i ON (i.workspace_id, i.id) = ($1, used.item_id)
         LEFT JOIN LATERAL (
             SELECT r.definition, r.status FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) item ON TRUE
         WHERE used.item_id IS NOT NULL OR NOT used.has_item
         ORDER BY lower(c.definition->>'title'), used.control_id, used.item_id",
        controls = current_control_definitions_including_retired(),
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let days = due_soon_days(window);
    Ok(Json(DocumentUses {
        access: member,
        uses: rows.into_iter().map(|row| row.into_use(days)).collect(),
    }))
}
