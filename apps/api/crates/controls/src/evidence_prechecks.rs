//! The evidence pre-check: when a file is given as evidence for a control or an evidence request,
//! the workspace's own model reads it once and leaves a note for the reviewer. The note never
//! accepts or refuses anything, and no check, control or request reads it.

mod dates;
mod judge;
mod text;
mod worker;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    ai_drafting,
    errors::database_unavailable,
    evidence_documents::{documents_operator, workspace_document},
    validation::positive_id,
};
use judge::Finding;
pub use text::{TEXT_COMMAND, text_command};
pub use worker::{check_next, run};

/// Most files one workspace's model reads in 24 hours, tries included. It bounds the cost. Restricted
/// files and pictures, which no model reads, are not counted.
const CHECKS_PER_DAY: i64 = 100;
/// How often one file is tried. Saving the settings again gives a file that failed one more try.
const TRIES_MAX: i32 = 2;
/// Minutes before a failed file is tried again.
const RETRY_MINUTES: i32 = 10;
/// Minutes after which a running check is taken to have stopped with its server.
const LEASE_MINUTES: i32 = 5;
/// Most notes of one document that are listed.
const NOTES_MAX: i64 = 50;

/// SQL: every time a stored version was given as evidence, with the days it was given for: a
/// file added to a control has none. Files
/// moved in from another product were judged there, and an access review writes its own record.
const ASKS: &str = "
    SELECT given.* FROM (
        SELECT p.workspace_id, p.control_id, p.document_id, p.document_version, p.id AS pin_id,
               NULL::bigint AS evidence_request_id, NULL::integer AS attempt, p.pinned_at AS asked_at,
               NULL::date AS covers_from, NULL::date AS covers_to
        FROM control_document_pins p WHERE p.removed_at IS NULL AND p.request_id NOT LIKE 'migration:%'
        UNION ALL
        SELECT s.workspace_id, s.control_id, s.document_id, s.document_version, NULL::bigint,
               s.evidence_request_id, s.attempt, s.submitted_at,
               COALESCE(s.covers_from, s.evidence_on), COALESCE(s.covers_to, s.evidence_on)
        FROM control_evidence_request_submissions s WHERE s.document_id IS NOT NULL
    ) given
    WHERE NOT EXISTS (SELECT 1 FROM access_review_evidence review
                      WHERE (review.workspace_id, review.document_id) = (given.workspace_id, given.document_id))";

/// SQL: the newest wording of the evidence item the file of `ask` was added to, as `item`.
const ITEM_OF_ASK: &str = "LEFT JOIN LATERAL (
    SELECT r.definition FROM control_evidence_item_documents linked
    JOIN control_evidence_item_revisions r ON (r.workspace_id, r.item_id) = (linked.workspace_id, linked.item_id)
    WHERE (linked.workspace_id, linked.pin_id) = (ask.workspace_id, ask.pin_id)
    ORDER BY linked.linked_at, linked.item_id, r.revision DESC LIMIT 1
) item ON TRUE";

/// SQL: whether `ask` was given after an administrator turned the pre-check on, in the last week.
const IS_DUE: &str = "settings.evidence_prechecks_on_at IS NOT NULL
    AND ask.asked_at >= GREATEST(settings.evidence_prechecks_on_at, now() - interval '7 days')";

#[derive(Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PrecheckState)]
pub enum PrecheckState {
    /// The file waits for the model, or for another try.
    Waiting,
    Done,
    /// The model did not answer in a form the server could use.
    Failed,
    /// The document is restricted, so it was not sent.
    NotSent,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidencePrecheck {
    version: i32,
    control_id: String,
    control_title: String,
    /// The evidence item the file was added to; null when it answers none.
    #[schema(required = true)]
    item_name: Option<String>,
    /// The evidence request the file answers; null when it was added to the control itself.
    #[schema(required = true)]
    evidence_request_id: Option<String>,
    #[schema(required = true)]
    attempt: Option<i32>,
    state: PrecheckState,
    /// The model that read the file; null when none did.
    #[schema(required = true)]
    model: Option<String>,
    #[schema(required = true)]
    checked_at: Option<DateTime<Utc>>,
    findings: Vec<Finding>,
}

#[derive(Serialize, ToSchema)]
pub struct EvidencePrechecks {
    access: Member,
    /// Newest first. Empty while the pre-check is off and has never read the document.
    prechecks: Vec<EvidencePrecheck>,
}

#[derive(Serialize, ToSchema)]
pub struct EvidencePrecheckAvailability {
    access: Member,
    enabled: bool,
}

/// Tells a screen that could not read the notes whether there are any to miss.
#[utoipa::path(
    get, path = "/api/evidence-prechecks/availability", operation_id = "readEvidencePrecheckAvailability",
    responses(
        (status = 200, description = "Whether the workspace's model reads new evidence", body = EvidencePrecheckAvailability),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot open evidence documents", body = ApiError)
    )
)]
pub async fn availability(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EvidencePrecheckAvailability>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let enabled = ai_drafting::reads_evidence(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(EvidencePrecheckAvailability {
        access: member,
        enabled,
    }))
}

#[derive(FromRow)]
struct Row {
    document_version: i32,
    control_id: i64,
    control_title: String,
    item_name: Option<String>,
    evidence_request_id: Option<i64>,
    attempt: Option<i32>,
    state: Option<String>,
    will_run: bool,
    model: Option<String>,
    finished_at: Option<DateTime<Utc>>,
    findings: Option<DbJson<Vec<Finding>>>,
}

impl From<Row> for EvidencePrecheck {
    fn from(row: Row) -> Self {
        let state = match row.state.as_deref() {
            Some("done") => PrecheckState::Done,
            Some("not_sent") => PrecheckState::NotSent,
            _ if row.will_run => PrecheckState::Waiting,
            _ => PrecheckState::Failed,
        };
        Self {
            version: row.document_version,
            control_id: row.control_id.to_string(),
            control_title: row.control_title,
            item_name: row.item_name,
            evidence_request_id: row.evidence_request_id.map(|id| id.to_string()),
            attempt: row.attempt,
            model: row.model.filter(|_| state == PrecheckState::Done),
            state,
            checked_at: row.finished_at,
            findings: row.findings.map(|DbJson(found)| found).unwrap_or_default(),
        }
    }
}

#[utoipa::path(
    get, path = "/api/documents/{id}/prechecks", operation_id = "listEvidencePrechecks",
    params(("id" = String, Path, description = "Document ID")),
    responses(
        (status = 200, description = "What the workspace's model noted about the document for its reviewers", body = EvidencePrechecks),
        (status = 400, description = "Invalid document ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot open the document; the attempt is recorded", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EvidencePrechecks>, AppError> {
    let (mut tx, member) = documents_operator(&state, &headers, Some(&id)).await?;
    let id = positive_id(&id)?;
    workspace_document(&mut tx, &member, id, false).await?;
    let rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT ask.document_version, ask.control_id,
                COALESCE(latest.definition->>'title', control.title) AS control_title,
                item.definition->>'name' AS item_name, ask.evidence_request_id, ask.attempt, note.state, note.model, note.finished_at, note.findings,
                (COALESCE({IS_DUE}, FALSE) AND (note.id IS NULL OR note.tries < $3
                    OR note.settings_version < settings.version
                    OR (note.state = 'running' AND note.started_at > now() - make_interval(mins => $4)))) AS will_run
         FROM ({ASKS}) ask
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (ask.workspace_id, ask.document_id, ask.document_version)
         JOIN program_controls control ON (control.workspace_id, control.id) = (ask.workspace_id, ask.control_id)
         LEFT JOIN LATERAL (
             SELECT r.definition FROM program_control_revisions r
             WHERE (r.workspace_id, r.control_id) = (control.workspace_id, control.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE
         {ITEM_OF_ASK}
         LEFT JOIN ai_drafting_settings settings ON settings.workspace_id = ask.workspace_id
         LEFT JOIN evidence_prechecks note
           ON note.workspace_id = ask.workspace_id
          AND (note.pin_id = ask.pin_id
               OR (note.control_id, note.evidence_request_id, note.attempt) = (ask.control_id, ask.evidence_request_id, ask.attempt))
         WHERE (ask.workspace_id, ask.document_id) = ($1, $2) AND v.tombstoned_at IS NULL
           AND (note.id IS NOT NULL OR {IS_DUE})
         ORDER BY ask.asked_at DESC, ask.control_id LIMIT $5"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(TRIES_MAX)
    .bind(LEASE_MINUTES)
    .bind(NOTES_MAX)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(EvidencePrechecks {
        access: member,
        prechecks: rows.into_iter().map(EvidencePrecheck::from).collect(),
    }))
}
