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
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    APPLICABLE_PIN, TODAY_UTC, current_control_definitions_including_retired,
    evidence_items::{
        EvidenceItemCadence, EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus,
        due_soon_days, item_state_with_fallback, latest_covering_evidence_on_sql, parse_interval,
    },
    evidence_schedule::{FreshnessState, freshness_join},
};
use crate::{
    ApiError, AppError, AppState,
    access::Member,
    config::DueSoonWindow,
    errors::database_unavailable,
    evidence_documents::{documents_operator, workspace_document},
    validation::positive_id,
};

/// Whether the document counts today where it is used, on the server's clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DocumentUseState {
    /// It counts today.
    Current,
    /// It counts today and new evidence falls due soon.
    DueSoon,
    /// It covers its own date but not today, and nothing else covers today.
    Stale,
    /// It covers its own date, and other evidence counts today.
    OtherEvidence,
    /// It was submitted for an evidence request that nobody has reviewed yet, so it is not
    /// evidence.
    AwaitingReview,
    /// Newer evidence took its place in an item that asks for the latest state only.
    Replaced,
    /// It was recorded on an earlier revision of the control and does not count for the current one.
    EarlierRevision,
    /// The file of the pinned version was deleted, so it counts for nothing.
    FileDeleted,
    /// The item or the control is marked not applicable.
    NotApplicable,
    /// The evidence item was retired.
    ItemRetired,
    /// The control was retired.
    ControlRetired,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentUse {
    control_id: String,
    control_title: String,
    /// The evidence item the document answers; null when it is evidence for the control itself.
    #[schema(required = true)]
    item_name: Option<String>,
    /// The newest version of the document used here.
    version: i32,
    /// Whether that version's file was deleted; its fingerprint remains.
    is_file_deleted: bool,
    /// The date that version is evidence for.
    evidence_on: NaiveDate,
    state: DocumentUseState,
    /// The last day it counts, or counted when it is stale; null when no date ends it, and for
    /// stale evidence of the control itself, whose end no record keeps.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    /// How the evidence item is collected. Only `periodic` evidence can fall due. Null for
    /// evidence of the control itself.
    #[schema(required = true)]
    cadence: Option<EvidenceItemCadence>,
}

#[derive(Serialize, ToSchema)]
pub struct DocumentUses {
    access: Member,
    uses: Vec<DocumentUse>,
}

#[derive(FromRow)]
struct ItemRow {
    control_id: i64,
    control_title: String,
    is_control_excluded: bool,
    is_control_retired: bool,
    control_interval: Option<String>,
    item: DbJson<EvidenceItemDefinition>,
    item_status: DbJson<EvidenceItemStatus>,
    item_latest_on: Option<NaiveDate>,
    version: i32,
    is_file_deleted: bool,
    evidence_on: NaiveDate,
    today: NaiveDate,
}

impl ItemRow {
    fn into_use(self, due_soon_days: Option<u16>) -> DocumentUse {
        let DbJson(item) = self.item;
        let DbJson(status) = self.item_status;
        let interval = self.control_interval.as_deref().and_then(parse_interval);
        let on = |evidence_on| {
            item_state_with_fallback(
                &item,
                interval,
                status,
                Some(evidence_on),
                self.today,
                due_soon_days,
            )
        };
        let (timed, due_on) = on(self.evidence_on);
        // The item's newer evidence counts today only when it is not late itself.
        let newer = self
            .item_latest_on
            .filter(|latest| *latest > self.evidence_on)
            .map(on);
        let state = if self.is_control_retired {
            DocumentUseState::ControlRetired
        } else if status == EvidenceItemStatus::Retired {
            DocumentUseState::ItemRetired
        } else if self.is_control_excluded || status == EvidenceItemStatus::NotApplicable {
            DocumentUseState::NotApplicable
        } else if self.is_file_deleted {
            DocumentUseState::FileDeleted
        } else {
            match (item.cadence, timed) {
                // Each event keeps its own evidence, whatever happened after it.
                (EvidenceItemCadence::WhenItHappens, _) => DocumentUseState::Current,
                (EvidenceItemCadence::KeptCurrent, _) if newer.is_some() => {
                    DocumentUseState::Replaced
                }
                _ if newer.is_some_and(|(state, _)| state != EvidenceItemState::Stale) => {
                    DocumentUseState::OtherEvidence
                }
                (_, EvidenceItemState::DueSoon) => DocumentUseState::DueSoon,
                (_, EvidenceItemState::Stale) => DocumentUseState::Stale,
                (_, EvidenceItemState::NotApplicable) => DocumentUseState::NotApplicable,
                (_, EvidenceItemState::Current | EvidenceItemState::Missing) => {
                    DocumentUseState::Current
                }
            }
        };
        DocumentUse {
            control_id: self.control_id.to_string(),
            control_title: self.control_title,
            version: self.version,
            is_file_deleted: self.is_file_deleted,
            evidence_on: self.evidence_on,
            state,
            // Behind late newer evidence, the item has been waiting since that evidence ran out.
            due_on: newer
                .map_or(due_on, |(_, due_on)| due_on)
                .filter(|_| state.has_last_day()),
            cadence: Some(item.cadence),
            item_name: Some(item.name),
        }
    }
}

impl DocumentUseState {
    /// Whether the day the evidence counts until says something true in this state.
    const fn has_last_day(self) -> bool {
        matches!(self, Self::Current | Self::DueSoon | Self::Stale)
    }
}

/// The document as evidence for a control itself: pinned to it, or submitted for one of its
/// evidence requests. The control's own freshness says what counts today.
#[derive(FromRow)]
struct ControlRow {
    control_id: i64,
    control_title: String,
    is_control_excluded: bool,
    is_control_retired: bool,
    is_current_revision: bool,
    is_waiting: bool,
    /// Whether it is a pin whose file was deleted. An accepted submission keeps counting then.
    is_lost: bool,
    version: i32,
    is_file_deleted: bool,
    evidence_on: NaiveDate,
    /// Whether this document alone covers the control's schedule period under way, or is valid
    /// today for a control without one.
    counts_today: bool,
    covers_previous_period: bool,
    freshness: DbJson<FreshnessState>,
    /// The day new evidence falls due while the control is due soon.
    freshness_on: Option<NaiveDate>,
    last_day: Option<NaiveDate>,
}

impl ControlRow {
    fn into_use(self) -> DocumentUse {
        let state = if self.is_control_retired {
            DocumentUseState::ControlRetired
        } else if self.is_control_excluded {
            DocumentUseState::NotApplicable
        } else if self.is_lost {
            DocumentUseState::FileDeleted
        } else if self.is_waiting {
            DocumentUseState::AwaitingReview
        } else if !self.is_current_revision {
            DocumentUseState::EarlierRevision
        } else if self.counts_today {
            DocumentUseState::Current
        } else {
            match self.freshness.0 {
                FreshnessState::DueSoon if self.covers_previous_period => DocumentUseState::DueSoon,
                FreshnessState::Current | FreshnessState::DueSoon => {
                    DocumentUseState::OtherEvidence
                }
                FreshnessState::Stale | FreshnessState::NeverProvided => DocumentUseState::Stale,
            }
        };
        let last_day = match state {
            DocumentUseState::DueSoon => self.freshness_on,
            // The control keeps no period from before its schedule began, so no day is known.
            DocumentUseState::Stale => None,
            _ => self.last_day,
        };
        DocumentUse {
            control_id: self.control_id.to_string(),
            control_title: self.control_title,
            item_name: None,
            version: self.version,
            is_file_deleted: self.is_file_deleted,
            evidence_on: self.evidence_on,
            state,
            due_on: last_day.filter(|_| state.has_last_day()),
            cadence: None,
        }
    }
}

/// SQL: whether the version `version_expr` of document `$2` had its file deleted.
fn file_deleted(version_expr: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM evidence_document_versions stored
            WHERE (stored.workspace_id, stored.document_id, stored.version) = ($1, $2, {version_expr})
              AND stored.tombstoned_at IS NOT NULL)"
    )
}

/// Each evidence item that holds the document, with its newest version there. An item counts
/// evidence from any revision of its control.
async fn item_uses(
    connection: &mut PgConnection,
    workspace: &str,
    document: i64,
) -> Result<Vec<ItemRow>, AppError> {
    let latest_on = latest_covering_evidence_on_sql("i", "item.definition", "c.revision", None);
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT used.control_id, c.definition->>'title' AS control_title,
                COALESCE(c.definition->>'applicability' = 'excluded', FALSE) AS is_control_excluded,
                control.retired_at IS NOT NULL AS is_control_retired,
                c.definition->>'evidenceInterval' AS control_interval,
                item.definition AS item, to_jsonb(item.status) AS item_status,
                {latest_on} AS item_latest_on,
                used.version, used.is_file_deleted, used.evidence_on, {TODAY_UTC} AS today
         FROM (
             SELECT DISTINCT ON (link.item_id)
                    pin.control_id, link.item_id, pin.document_version AS version, pin.evidence_on,
                    {pin_lost} AS is_file_deleted
             FROM control_document_pins pin
             JOIN control_evidence_item_documents link
               ON (link.workspace_id, link.pin_id) = (pin.workspace_id, pin.id)
             WHERE (pin.workspace_id, pin.document_id) = ($1, $2) AND pin.removed_at IS NULL AND ({APPLICABLE_PIN} OR {pin_lost})
             ORDER BY link.item_id, is_file_deleted, pin.evidence_on DESC, pin.id DESC
         ) used
         JOIN ({controls}) c ON c.id = used.control_id
         JOIN program_controls control ON (control.workspace_id, control.id) = ($1, used.control_id)
         JOIN control_evidence_items i ON (i.workspace_id, i.id) = ($1, used.item_id)
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) item
         ORDER BY lower(c.definition->>'title'), used.control_id, used.item_id",
        controls = current_control_definitions_including_retired(),
        pin_lost = file_deleted("pin.document_version"),
    )))
    .bind(workspace)
    .bind(document)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// Each control the document is evidence for itself, with its newest version there: a pin no
/// active evidence item holds, or an accepted submission for an evidence request. A submission
/// nobody has reviewed yet is a row of its own; a returned or rejected one is none.
async fn control_uses(
    connection: &mut PgConnection,
    workspace: &str,
    document: i64,
) -> Result<Vec<ControlRow>, AppError> {
    let freshness = freshness_join("$1", "used.control_id", "c.revision", "c.definition");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT used.control_id, c.definition->>'title' AS control_title,
                COALESCE(c.definition->>'applicability' = 'excluded', FALSE) AS is_control_excluded,
                control.retired_at IS NOT NULL AS is_control_retired,
                used.control_revision = c.revision AS is_current_revision,
                used.is_waiting, used.is_lost, used.version, {used_lost} AS is_file_deleted,
                used.evidence_on,
                COALESCE((period.under_way IS NULL OR used.covers && period.under_way)
                         AND (used.valid_until IS NULL OR used.valid_until >= {TODAY_UTC}), FALSE) AS counts_today,
                COALESCE(used.covers && period.previous
                         AND (used.valid_until IS NULL OR used.valid_until >= upper(period.previous) - 1), FALSE)
                    AS covers_previous_period,
                to_jsonb(freshness.freshness) AS freshness, freshness.freshness_on,
                LEAST(used.valid_until,
                      CASE WHEN period.under_way IS NOT NULL
                           THEN GREATEST(period.last_covered_day, upper(used.covers) - 1) END) AS last_day
         FROM (
             SELECT DISTINCT ON (record.control_id, record.is_waiting) record.*
             FROM (
                 SELECT pin.control_id, pin.control_revision, pin.document_version AS version,
                        pin.evidence_on, daterange(pin.evidence_on, pin.evidence_on, '[]') AS covers,
                        NULL::date AS valid_until, FALSE AS is_waiting,
                        {pin_lost} AS is_lost, pin.pinned_at AS recorded_at
                 FROM control_document_pins pin
                 WHERE (pin.workspace_id, pin.document_id) = ($1, $2) AND pin.removed_at IS NULL AND ({APPLICABLE_PIN} OR {pin_lost})
                   AND NOT EXISTS (
                       SELECT 1 FROM control_evidence_item_documents link
                       CROSS JOIN LATERAL (
                           SELECT r.status FROM control_evidence_item_revisions r
                           WHERE (r.workspace_id, r.item_id) = (link.workspace_id, link.item_id)
                           ORDER BY r.revision DESC LIMIT 1
                       ) item
                       WHERE (link.workspace_id, link.pin_id) = (pin.workspace_id, pin.id)
                         AND item.status = 'active')
                 UNION ALL
                 SELECT submission.control_id, submission.control_revision, submission.document_version,
                        submission.evidence_on,
                        daterange(COALESCE(submission.covers_from, submission.evidence_on),
                                  COALESCE(submission.covers_to, submission.evidence_on), '[]'),
                        submission.valid_until, submission.manual_evidence_id IS NULL, FALSE,
                        submission.submitted_at
                 FROM control_evidence_request_submissions submission
                 WHERE (submission.workspace_id, submission.document_id) = ($1, $2)
                   AND (submission.manual_evidence_id IS NOT NULL OR NOT EXISTS (
                       SELECT 1 FROM control_evidence_request_reviews review
                       WHERE (review.workspace_id, review.control_id, review.evidence_request_id, review.attempt)
                           = (submission.workspace_id, submission.control_id,
                              submission.evidence_request_id, submission.attempt)))
             ) record
             ORDER BY record.control_id, record.is_waiting, record.control_revision DESC, record.is_lost,
                      upper(record.covers) DESC, record.evidence_on DESC, record.recorded_at DESC
         ) used
         JOIN ({controls}) c ON c.id = used.control_id
         JOIN program_controls control ON (control.workspace_id, control.id) = ($1, used.control_id)
         CROSS JOIN LATERAL (
             SELECT (array_agg(listed ORDER BY lower(listed) DESC))[1] AS under_way,
                    (array_agg(listed ORDER BY lower(listed) DESC))[2] AS previous,
                    max(upper(listed)) FILTER (WHERE listed && used.covers) - 1 AS last_covered_day
             FROM control_evidence_schedule_periods($1, used.control_id, {TODAY_UTC}) listed
             WHERE c.definition->>'evidenceCadence' = 'periodic_manual'
         ) period
         {freshness}
         ORDER BY lower(c.definition->>'title'), used.control_id, used.is_waiting",
        controls = current_control_definitions_including_retired(),
        pin_lost = file_deleted("pin.document_version"),
        used_lost = file_deleted("used.version"),
    )))
    .bind(workspace)
    .bind(document)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

#[utoipa::path(
    get, path = "/api/documents/{id}/uses", operation_id = "listEvidenceDocumentUses",
    params(("id" = String, Path, description = "Document ID")),
    responses(
        (status = 200, description = "Each evidence item the document is linked to and each control it is evidence for itself, with its newest version there and until when it counts", body = DocumentUses),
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
    let items = item_uses(&mut tx, &member.workspace_id, id).await?;
    let controls = control_uses(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let days = due_soon_days(window);
    Ok(Json(DocumentUses {
        access: member,
        uses: items
            .into_iter()
            .map(|row| row.into_use(days))
            .chain(controls.into_iter().map(ControlRow::into_use))
            .collect(),
    }))
}
