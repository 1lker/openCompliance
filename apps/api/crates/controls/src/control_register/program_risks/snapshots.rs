//! Standalone immutable dated Risk Assessment Snapshots (ISO/IEC 27001:2022 Clauses 6.1.2 & 8.2).

use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    RiskLevel, RiskTreatment, SCOPE_JOIN, SUGGESTED_SQL, acceptances,
    method::{self, RiskAssessmentMethod},
    reviews, snapshot_report,
    treatment_items::RiskTreatmentItemStatus,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::{
        ControlQuery, LATEST_CONTROL_REVISION, PAGE_SIZE, TODAY_UTC,
        policies::pdf::MissingCharacters,
    },
    document_files,
    errors::{self, conflict, forbidden, invalid, not_found, unprocessable},
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{optional_text, positive_id, text},
};

const MAX_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
const CONTENT_DIGEST_HEADER: header::HeaderName =
    header::HeaderName::from_static("x-content-digest");

const HEADER_SELECT: &str = concat!(
    "s.id::text AS id, s.title, s.notes, s.captured_at, s.captured_on,
     s.captured_by_member_id, ",
    person_sql!("s.workspace_id", "s.captured_by_member_id"),
    " AS captured_by,
     s.risk_count, (s.method_snapshot IS NOT NULL) AS has_method, s.content_digest"
);

#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentSnapshotHeader {
    pub id: String,
    pub title: String,
    #[schema(required = true)]
    pub notes: Option<String>,
    pub captured_at: DateTime<Utc>,
    pub captured_on: NaiveDate,
    pub captured_by_member_id: String,
    #[sqlx(json)]
    pub captured_by: PersonRef,
    pub risk_count: i32,
    pub has_method: bool,
    pub content_digest: String,
}

impl NamesPeople for RiskAssessmentSnapshotHeader {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.captured_by]
    }
}

/// Frozen copy of the risk owner's acceptance (ISO/IEC 27001:2022 6.1.3 f) with `NamesPeople`
/// support so reviewer reads strip internal membership status.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrozenRiskOwnerAcceptance {
    pub risk_revision: i32,
    pub accepted_at: DateTime<Utc>,
    pub accepted_by_member_id: String,
    pub accepted_by: PersonRef,
}

impl NamesPeople for FrozenRiskOwnerAcceptance {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.accepted_by]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrozenTreatmentItem {
    pub id: String,
    pub title: String,
    #[schema(required = true)]
    pub description: Option<String>,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub due_on: NaiveDate,
    pub status: RiskTreatmentItemStatus,
    pub overdue_as_of_capture: bool,
    #[schema(required = true)]
    pub control_id: Option<String>,
    #[schema(required = true)]
    pub control_title: Option<String>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
}

impl NamesPeople for FrozenTreatmentItem {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrozenLinkedControl {
    pub control_id: String,
    pub control_revision: i32,
    pub control_title: String,
    pub annex_a_citations: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrozenScopeKind {
    System,
    Entity,
    Environment,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrozenScopeEntry {
    pub id: String,
    pub kind: FrozenScopeKind,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrozenRiskEntry {
    pub risk_id: String,
    pub risk_revision: i32,
    pub title: String,
    pub risk_statement: String,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub scope_entries: Vec<FrozenScopeEntry>,
    #[schema(required = true)]
    pub likelihood: Option<RiskLevel>,
    #[schema(required = true)]
    pub impact: Option<RiskLevel>,
    #[schema(required = true)]
    pub residual_likelihood: Option<RiskLevel>,
    #[schema(required = true)]
    pub residual_impact: Option<RiskLevel>,
    /// Inherent likelihood from 1 to 5; absent when not assessed, or on a snapshot frozen before
    /// scores were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1, maximum = 5)]
    pub likelihood_score: Option<i16>,
    /// Inherent impact from 1 to 5, absent like `likelihoodScore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1, maximum = 5)]
    pub impact_score: Option<i16>,
    /// Residual likelihood from 1 to 5, absent like `likelihoodScore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1, maximum = 5)]
    pub residual_likelihood_score: Option<i16>,
    /// Residual impact from 1 to 5, absent like `likelihoodScore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(minimum = 1, maximum = 5)]
    pub residual_impact_score: Option<i16>,
    /// The day the risk's next review was due; absent when none was set, or on a snapshot frozen
    /// before review dates were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_review_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub treatment: Option<RiskTreatment>,
    pub annex_a_codes: Vec<String>,
    pub treatment_items: Vec<FrozenTreatmentItem>,
    pub linked_controls: Vec<FrozenLinkedControl>,
    #[schema(required = true)]
    pub acceptance: Option<acceptances::RiskAcceptance>,
    #[schema(required = true)]
    pub owner_acceptance: Option<FrozenRiskOwnerAcceptance>,
}

impl NamesPeople for FrozenRiskEntry {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner];
        for item in &mut self.treatment_items {
            people.extend(item.people());
        }
        if let Some(acceptance) = &mut self.acceptance {
            people.extend(acceptance.people());
        }
        if let Some(owner_acceptance) = &mut self.owner_acceptance {
            people.extend(owner_acceptance.people());
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentSnapshot {
    #[serde(flatten)]
    pub header: RiskAssessmentSnapshotHeader,
    #[schema(required = true)]
    pub method: Option<RiskAssessmentMethod>,
    pub risks: Vec<FrozenRiskEntry>,
}

impl NamesPeople for RiskAssessmentSnapshot {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = self.header.people();
        if let Some(method) = &mut self.method {
            people.extend(method.people());
        }
        for risk in &mut self.risks {
            people.extend(risk.people());
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentSnapshotExport {
    #[schema(minimum = 1, maximum = 1)]
    pub format_version: u8,
    pub snapshot: RiskAssessmentSnapshot,
}

impl NamesPeople for RiskAssessmentSnapshotExport {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.snapshot.people()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRiskAssessmentSnapshot {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    title: String,
    notes: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportRiskSnapshotRequest {
    workspace_id: String,
    member_id: String,
    /// Leave it out for the JSON file.
    #[serde(default)]
    format: RiskSnapshotExportFormat,
    /// Take a PDF with a mark in the place of each character it cannot show. Without it such a file
    /// is refused with those characters named.
    #[serde(default)]
    allow_missing_characters: bool,
}

/// The file a risk assessment snapshot is downloaded as.
#[derive(Clone, Copy, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskSnapshotExportFormat {
    /// Every field of the snapshot, for other tools.
    #[default]
    Json,
    /// A report to read or print.
    Pdf,
    /// The same report as a Word document.
    Docx,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentSnapshotResponse {
    pub access: Member,
    pub snapshot: RiskAssessmentSnapshot,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentSnapshotPage {
    pub access: Member,
    pub snapshots: Vec<RiskAssessmentSnapshotHeader>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(FromRow)]
struct SnapshotRow {
    #[sqlx(flatten)]
    header: RiskAssessmentSnapshotHeader,
    method_snapshot: Option<DbJson<RiskAssessmentMethod>>,
    risks_snapshot: DbJson<Vec<FrozenRiskEntry>>,
}

impl From<SnapshotRow> for RiskAssessmentSnapshot {
    fn from(row: SnapshotRow) -> Self {
        Self {
            header: row.header,
            method: row.method_snapshot.map(|DbJson(method)| method),
            risks: row.risks_snapshot.0,
        }
    }
}

#[derive(FromRow)]
struct LiveRiskRow {
    risk_id: i64,
    risk_revision: i32,
    title: String,
    risk_statement: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    #[sqlx(json)]
    scope_entries: Vec<FrozenScopeEntry>,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    residual_likelihood: Option<RiskLevel>,
    residual_impact: Option<RiskLevel>,
    likelihood_score: Option<i16>,
    impact_score: Option<i16>,
    residual_likelihood_score: Option<i16>,
    residual_impact_score: Option<i16>,
    suggested: bool,
    next_review_on: Option<NaiveDate>,
    #[sqlx(json)]
    treatment: Option<RiskTreatment>,
    annex_a_codes: Vec<String>,
    #[sqlx(json(nullable))]
    acceptance: Option<acceptances::RiskAcceptance>,
    #[sqlx(json(nullable))]
    owner_acceptance: Option<FrozenRiskOwnerAcceptance>,
}

impl LiveRiskRow {
    /// A risk freezes without ratings and treatment that are only suggested, so it reads as not assessed.
    fn assessed(self) -> Self {
        if !self.suggested {
            return self;
        }
        Self {
            likelihood: None,
            impact: None,
            residual_likelihood: None,
            residual_impact: None,
            likelihood_score: None,
            impact_score: None,
            residual_likelihood_score: None,
            residual_impact_score: None,
            treatment: None,
            ..self
        }
    }
}

#[derive(FromRow)]
struct LiveTreatmentItemRow {
    risk_id: i64,
    id: i64,
    title: String,
    description: Option<String>,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    due_on: NaiveDate,
    status: RiskTreatmentItemStatus,
    control_id: Option<i64>,
    control_title: Option<String>,
    completed_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct LiveLinkedControlRow {
    risk_id: i64,
    control_id: i64,
    control_revision: i32,
    control_title: String,
}

#[derive(FromRow)]
struct ControlAnnexARow {
    control_id: i64,
    control_revision: i32,
    code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotDigestInput<'a> {
    title: &'a str,
    notes: Option<&'a str>,
    captured_on: NaiveDate,
    method: &'a Option<RiskAssessmentMethod>,
    risks: &'a [FrozenRiskEntry],
}

fn compute_digest(
    title: &str,
    notes: Option<&str>,
    captured_on: NaiveDate,
    method: &Option<RiskAssessmentMethod>,
    risks: &[FrozenRiskEntry],
) -> Result<String, AppError> {
    let mut canonical_method = method.clone();
    people::as_seen_by(Role::Reviewer, canonical_method.as_mut());
    let mut canonical_risks = risks.to_vec();
    people::as_seen_by(Role::Reviewer, &mut canonical_risks);
    let payload = SnapshotDigestInput {
        title,
        notes,
        captured_on,
        method: &canonical_method,
        risks: &canonical_risks,
    };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }
    Ok(sha256_hex(&bytes))
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    snapshot_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(snapshot_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn read_snapshot_raw(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<RiskAssessmentSnapshot, AppError> {
    let row: SnapshotRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}, s.method_snapshot, s.risks_snapshot
         FROM program_risk_assessment_snapshots s
         WHERE s.workspace_id = $1 AND s.id = $2"
    )))
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(RiskAssessmentSnapshot::from(row))
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<RiskAssessmentSnapshot>, AppError> {
    let row: Option<SnapshotRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}, s.method_snapshot, s.risks_snapshot
         FROM program_risk_assessment_snapshots s
         WHERE s.workspace_id = $1
           AND s.captured_by_member_id = $2
           AND s.request_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(row.map(RiskAssessmentSnapshot::from))
}

/// Reads a single snapshot header in `workspace_id`, returning `404` when absent or foreign.
pub async fn read_snapshot_header(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<RiskAssessmentSnapshotHeader, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}
         FROM program_risk_assessment_snapshots s
         WHERE s.workspace_id = $1 AND s.id = $2"
    )))
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// Reads a frozen snapshot for an audit engagement read or handoff, stripping internal person
/// membership status whenever `viewer_role != Role::Operator`.
pub async fn read_snapshot_for_engagement(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
    viewer_role: Role,
) -> Result<RiskAssessmentSnapshot, AppError> {
    let mut snapshot = read_snapshot_raw(connection, workspace_id, id).await?;
    people::as_seen_by(viewer_role, std::slice::from_mut(&mut snapshot));
    Ok(snapshot)
}

/// Reads snapshot headers by IDs (newest first), applying person-status visibility for `viewer_role`.
pub async fn list_snapshot_headers_by_ids(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
    viewer_role: Role,
) -> Result<Vec<RiskAssessmentSnapshotHeader>, AppError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut headers: Vec<RiskAssessmentSnapshotHeader> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {HEADER_SELECT}
         FROM program_risk_assessment_snapshots s
         WHERE s.workspace_id = $1 AND s.id = ANY($2)
         ORDER BY s.id DESC"
        )))
        .bind(workspace_id)
        .bind(ids)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    people::as_seen_by(viewer_role, headers.iter_mut());
    Ok(headers)
}

/// Reads the latest snapshot header and total snapshot count for the ISMS overview.
pub async fn read_latest_snapshot_header(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(Option<RiskAssessmentSnapshotHeader>, i64), AppError> {
    let latest = sqlx::query_as::<_, RiskAssessmentSnapshotHeader>(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}
         FROM program_risk_assessment_snapshots s
         WHERE s.workspace_id = $1
         ORDER BY s.id DESC
         LIMIT 1"
    )))
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM program_risk_assessment_snapshots WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((latest, count))
}

async fn freeze_workspace_risks(
    connection: &mut PgConnection,
    workspace_id: &str,
    captured_on: NaiveDate,
) -> Result<Vec<FrozenRiskEntry>, AppError> {
    let live_risks: Vec<LiveRiskRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        concat!(
            "SELECT risk.id AS risk_id,
                    snapshot.revision AS risk_revision,
                    snapshot.title,
                    snapshot.risk_statement,
                    snapshot.owner_member_id, ",
            person_sql!("risk.workspace_id", "snapshot.owner_member_id"),
            " AS owner,
                    COALESCE(scope.entries, '[]'::jsonb) AS scope_entries,
                    snapshot.likelihood,
                    snapshot.impact,
                    snapshot.residual_likelihood,
                    snapshot.residual_impact,
                    snapshot.likelihood_score,
                    snapshot.impact_score,
                    snapshot.residual_likelihood_score,
                    snapshot.residual_impact_score,
                    {suggested} AS suggested,
                    COALESCE(",
            reviews::accepted_review_on_sql!(),
            ", ",
            reviews::own_review_on_sql!(""),
            ") AS next_review_on,
                    CASE WHEN snapshot.treatment_strategy IS NULL THEN 'null'::jsonb ELSE
                        jsonb_build_object('strategy', snapshot.treatment_strategy, 'rationale', snapshot.treatment_rationale)
                    END AS treatment,
                    snapshot.annex_a_codes, ",
            acceptances::acceptance_sql!(),
            " AS acceptance, ",
            acceptances::owner_acceptance_sql!(),
            " AS owner_acceptance
             FROM program_risks risk
             JOIN LATERAL (
                 SELECT * FROM program_risk_snapshots
                 WHERE (workspace_id, risk_id) = (risk.workspace_id, risk.id)
                 ORDER BY revision DESC LIMIT 1
             ) snapshot ON TRUE
             {scope_join}
             WHERE risk.workspace_id = $1
               AND risk.closed_at IS NULL
             ORDER BY risk.id ASC"
        ),
        scope_join = SCOPE_JOIN,
        suggested = SUGGESTED_SQL
    )))
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let treatment_rows: Vec<LiveTreatmentItemRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        concat!(
            "SELECT item.risk_id, item.id, item.title, item.description, item.owner_member_id, ",
            person_sql!("item.workspace_id", "item.owner_member_id"),
            " AS owner,
                    item.due_on, item.status, item.control_id,
                    CASE WHEN c.id IS NULL THEN NULL
                         ELSE COALESCE(latest.definition->>'title', c.title)
                    END AS control_title,
                    item.completed_at
             FROM program_risk_treatment_items item
             JOIN program_risks risk
               ON (risk.workspace_id, risk.id) = (item.workspace_id, item.risk_id)
             LEFT JOIN program_controls c
               ON (c.workspace_id, c.id) = (item.workspace_id, item.control_id)
             {latest_control}
             WHERE item.workspace_id = $1
               AND risk.closed_at IS NULL
               AND item.cancelled_at IS NULL
             ORDER BY item.risk_id ASC, item.due_on ASC, item.id ASC"
        ),
        latest_control = LATEST_CONTROL_REVISION
    )))
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut items_by_risk: HashMap<i64, Vec<FrozenTreatmentItem>> = HashMap::new();
    for item in treatment_rows {
        let overdue =
            item.status != RiskTreatmentItemStatus::Completed && item.due_on < captured_on;
        items_by_risk
            .entry(item.risk_id)
            .or_default()
            .push(FrozenTreatmentItem {
                id: item.id.to_string(),
                title: item.title,
                description: item.description,
                owner_member_id: item.owner_member_id,
                owner: item.owner,
                due_on: item.due_on,
                status: item.status,
                overdue_as_of_capture: overdue,
                control_id: item.control_id.map(|cid| cid.to_string()),
                control_title: item.control_title,
                completed_at: item.completed_at,
            });
    }

    let linked_rows: Vec<LiveLinkedControlRow> = sqlx::query_as(
        "SELECT DISTINCT ON (link.risk_id, link.control_id)
                link.risk_id,
                link.control_id,
                link.control_revision,
                CASE WHEN link.control_revision = 1 THEN control.title
                     ELSE COALESCE(revision.definition->>'title', control.title)
                END AS control_title
         FROM risk_treatment_controls link
         JOIN program_risks risk
           ON (risk.workspace_id, risk.id) = (link.workspace_id, link.risk_id)
         JOIN program_controls control
           ON (control.workspace_id, control.id) = (link.workspace_id, link.control_id)
         LEFT JOIN program_control_revisions revision
           ON (revision.workspace_id, revision.control_id, revision.revision)
            = (link.workspace_id, link.control_id, link.control_revision)
         WHERE link.workspace_id = $1
           AND risk.closed_at IS NULL
           AND link.unlinked_at IS NULL
         ORDER BY link.risk_id ASC, link.control_id ASC, link.id DESC",
    )
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let pairs: BTreeSet<(i64, i32)> = linked_rows
        .iter()
        .map(|row| (row.control_id, row.control_revision))
        .collect();
    let (pair_control_ids, pair_control_revs): (Vec<i64>, Vec<i32>) = pairs.into_iter().unzip();

    let mut annex_a_by_control_rev: HashMap<(i64, i32), BTreeSet<String>> = HashMap::new();
    if !pair_control_ids.is_empty() {
        let citations: Vec<ControlAnnexARow> = sqlx::query_as(
            "WITH pairs AS (
                 SELECT control_id, control_revision
                 FROM unnest($2::bigint[], $3::integer[]) AS t(control_id, control_revision)
             )
             SELECT pairs.control_id, pairs.control_revision, upper(r.identifier) AS code
             FROM pairs
             JOIN framework_requirement_mappings m
               ON m.workspace_id = $1 AND m.control_id = pairs.control_id AND m.unmapped_at IS NULL
             JOIN framework_pack_requirements r
               ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
             JOIN framework_packs p
               ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
             WHERE NOT p.superseded
               AND COALESCE(
                       (SELECT a.active FROM framework_pack_activations a
                        WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                        ORDER BY a.id DESC LIMIT 1),
                       false
                   )
               AND (p.legacy_framework = 'iso27001'
                    OR lower(p.framework) IN ('iso-iec-27001', 'iso27001'))
               AND lower(p.edition) = '2022'
               AND upper(r.identifier) ~ '^A\\.[5-8]\\.[1-9][0-9]?$'
             UNION
             SELECT ref.control_id, ref.control_revision, upper(ref.reference_code) AS code
             FROM pairs
             JOIN control_framework_references ref
               ON ref.workspace_id = $1
              AND ref.control_id = pairs.control_id
              AND ref.control_revision = pairs.control_revision
             WHERE ref.framework = 'iso27001'
               AND lower(ref.edition) = '2022'
               AND upper(ref.reference_code) ~ '^A\\.[5-8]\\.[1-9][0-9]?$'",
        )
        .bind(workspace_id)
        .bind(&pair_control_ids)
        .bind(&pair_control_revs)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        for row in citations {
            if !crate::control_register::iso27001_soa::is_valid_annex_a_code(&row.code) {
                continue;
            }
            annex_a_by_control_rev
                .entry((row.control_id, row.control_revision))
                .or_default()
                .insert(row.code);
        }
    }

    let mut controls_by_risk: HashMap<i64, Vec<FrozenLinkedControl>> = HashMap::new();
    for link in linked_rows {
        let citations = annex_a_by_control_rev
            .get(&(link.control_id, link.control_revision))
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        controls_by_risk
            .entry(link.risk_id)
            .or_default()
            .push(FrozenLinkedControl {
                control_id: link.control_id.to_string(),
                control_revision: link.control_revision,
                control_title: link.control_title,
                annex_a_citations: citations,
            });
    }

    Ok(live_risks
        .into_iter()
        .map(LiveRiskRow::assessed)
        .map(|risk| FrozenRiskEntry {
            risk_id: risk.risk_id.to_string(),
            risk_revision: risk.risk_revision,
            title: risk.title,
            risk_statement: risk.risk_statement,
            owner_member_id: risk.owner_member_id,
            owner: risk.owner,
            scope_entries: risk.scope_entries,
            likelihood: risk.likelihood,
            impact: risk.impact,
            residual_likelihood: risk.residual_likelihood,
            residual_impact: risk.residual_impact,
            likelihood_score: risk.likelihood_score,
            impact_score: risk.impact_score,
            residual_likelihood_score: risk.residual_likelihood_score,
            residual_impact_score: risk.residual_impact_score,
            next_review_on: risk.next_review_on,
            treatment: risk.treatment,
            annex_a_codes: risk.annex_a_codes,
            treatment_items: items_by_risk.remove(&risk.risk_id).unwrap_or_default(),
            linked_controls: controls_by_risk.remove(&risk.risk_id).unwrap_or_default(),
            acceptance: risk.acceptance,
            owner_acceptance: risk.owner_acceptance,
        })
        .collect())
}

#[utoipa::path(
    get,
    path = "/api/program/risks/snapshots",
    operation_id = "listRiskAssessmentSnapshots",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 frozen risk assessment snapshot headers, newest first", body = RiskAssessmentSnapshotPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "Risk assessment snapshots could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<RiskAssessmentSnapshotPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut snapshots =
        sqlx::query_as::<_, RiskAssessmentSnapshotHeader>(sqlx::AssertSqlSafe(format!(
            "SELECT {HEADER_SELECT}
         FROM program_risk_assessment_snapshots s
         WHERE s.workspace_id = $1 AND ($2::bigint IS NULL OR s.id < $2)
         ORDER BY s.id DESC
         LIMIT $3"
        )))
        .bind(&member.workspace_id)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

    let next_before = if snapshots.len() > PAGE_SIZE {
        snapshots.truncate(PAGE_SIZE);
        snapshots.last().map(|snapshot| snapshot.id.clone())
    } else {
        None
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssessmentSnapshotPage {
        access: member,
        snapshots,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/risks/snapshots",
    operation_id = "createRiskAssessmentSnapshot",
    request_body = CreateRiskAssessmentSnapshot,
    responses(
        (status = 200, description = "Original frozen snapshot for an identical retry", body = RiskAssessmentSnapshotResponse),
        (status = 201, description = "Frozen dated risk assessment snapshot recorded", body = RiskAssessmentSnapshotResponse),
        (status = 400, description = "Invalid title, notes or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused with different title or notes", body = ApiError),
        (status = 422, description = "Snapshot payload exceeds the 8 MiB export bound", body = ApiError),
        (status = 500, description = "Risk assessment snapshot could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateRiskAssessmentSnapshot>, JsonRejection>,
) -> Result<(StatusCode, Json<RiskAssessmentSnapshotResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    let notes = optional_text(input.notes.as_deref(), limits::TEXT_MAX)?;

    if let Some(existing) = by_request(&mut tx, &member, &input.request_id).await? {
        if existing.header.title != title || existing.header.notes != notes {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(RiskAssessmentSnapshotResponse {
                access: member,
                snapshot: existing,
            }),
        ));
    }

    let captured_on: NaiveDate =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

    let method_snapshot = method::read_method(&mut tx, &member.workspace_id).await?;
    let risks_snapshot = freeze_workspace_risks(&mut tx, &member.workspace_id, captured_on).await?;
    let risk_count = i32::try_from(risks_snapshot.len())
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    let digest = compute_digest(
        &title,
        notes.as_deref(),
        captured_on,
        &method_snapshot,
        &risks_snapshot,
    )?;

    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_risk_assessment_snapshots
            (workspace_id, title, notes, captured_by_member_id, captured_on, risk_count,
             method_snapshot, risks_snapshot, content_digest, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (workspace_id, captured_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&title)
    .bind(&notes)
    .bind(&member.member_id)
    .bind(captured_on)
    .bind(risk_count)
    .bind(method_snapshot.as_ref().map(DbJson))
    .bind(DbJson(&risks_snapshot))
    .bind(&digest)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let (status, snapshot) = if let Some(id) = created {
        record_event(&mut tx, &member, "risk_snapshot_created", id).await?;
        let snapshot = read_snapshot_raw(&mut tx, &member.workspace_id, id).await?;
        let export_bytes = serde_json::to_vec(&RiskAssessmentSnapshotExport {
            format_version: 1,
            snapshot: snapshot.clone(),
        })
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
        if export_bytes.len() > MAX_DOWNLOAD_BYTES {
            return Err(unprocessable(ErrorCode::ExportTooLarge));
        }
        (StatusCode::CREATED, snapshot)
    } else {
        let existing = by_request(&mut tx, &member, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        if existing.header.title != title || existing.header.notes != notes {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, existing)
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(RiskAssessmentSnapshotResponse {
            access: member,
            snapshot,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/program/risks/snapshots/{id}",
    operation_id = "getRiskAssessmentSnapshot",
    params(("id" = String, Path, description = "Risk assessment snapshot ID")),
    responses(
        (status = 200, description = "Full immutable frozen risk assessment snapshot", body = RiskAssessmentSnapshotResponse),
        (status = 400, description = "Invalid snapshot ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Snapshot unavailable in this scope", body = ApiError),
        (status = 500, description = "Snapshot could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RiskAssessmentSnapshotResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let snapshot = read_snapshot_raw(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssessmentSnapshotResponse {
        access: member,
        snapshot,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/risks/snapshots/{id}/export",
    operation_id = "exportRiskAssessmentSnapshot",
    params(("id" = String, Path, description = "Risk assessment snapshot ID")),
    request_body = ExportRiskSnapshotRequest,
    responses(
        (status = 200, description = "The frozen risk assessment snapshot as an attachment: canonical JSON, or a report as PDF or DOCX",
         content(
             (RiskAssessmentSnapshotExport = "application/json"),
             (Vec<u8> = "application/pdf"),
             (Vec<u8> = "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
         ),
         headers(
             ("Content-Disposition" = String, description = "ID-based attachment filename"),
             ("X-Content-Digest" = String, description = "SHA-256 hex digest of the frozen snapshot content")
         )),
        (status = 400, description = "Invalid actor binding or snapshot ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Snapshot unavailable in this scope", body = ApiError),
        (status = 422, description = "The PDF cannot show some characters of the text (pdf_characters_missing), or the file exceeds the 8 MiB export limit (export_too_large)", body = MissingCharacters),
        (status = 500, description = "Snapshot export or activity could not be recorded", body = ApiError),
        (status = 503, description = "Other documents are being written (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export_download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRiskSnapshotRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let turn = open_compliance_core::file_turns::document(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    if binding.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if binding.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }

    let snapshot = read_snapshot_raw(&mut tx, &member.workspace_id, id).await?;
    let digest_header = HeaderValue::from_str(&snapshot.header.content_digest)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    let logo = match binding.format {
        RiskSnapshotExportFormat::Json => None,
        RiskSnapshotExportFormat::Pdf | RiskSnapshotExportFormat::Docx => {
            open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id)
                .await
                .map_err(errors::database_unavailable)?
        }
    };
    // The file is written with no transaction open: the sign-in policy row is held again only to
    // record the export once the file exists.
    tx.commit().await.map_err(errors::database_unavailable)?;
    let format = binding.format;
    let allow_missing_characters = binding.allow_missing_characters;
    let unavailable = || AppError::internal(ErrorCode::ExportUnavailable);
    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        let _turn = turn;
        let logo = logo.and_then(open_compliance_core::workspace_logo::StoredLogo::decode);
        match format {
            RiskSnapshotExportFormat::Json => serde_json::to_vec(&RiskAssessmentSnapshotExport {
                format_version: 1,
                snapshot,
            })
            .map_err(|_| unavailable()),
            RiskSnapshotExportFormat::Pdf => {
                document_files::pdf::render(&snapshot_report::document(&snapshot), logo.as_ref())
                    .map_err(|_| unavailable())?
                    .accepted(allow_missing_characters)
            }
            RiskSnapshotExportFormat::Docx => {
                document_files::docx::render(&snapshot_report::document(&snapshot), logo.as_ref())
                    .map_err(|_| unavailable())
            }
        }
    })
    .await
    .map_err(|_| unavailable())??;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }
    let (content_type, extension) = match format {
        RiskSnapshotExportFormat::Json => ("application/json", "json"),
        RiskSnapshotExportFormat::Pdf => ("application/pdf", "pdf"),
        RiskSnapshotExportFormat::Docx => (document_files::DOCX, "docx"),
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    record_event(&mut tx, &member, "risk_snapshot_exported", id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(open_compliance_core::attachment::response_with_headers(
        content_type,
        &format!("risk-assessment-snapshot-{id}.{extension}"),
        bytes,
        [(CONTENT_DIGEST_HEADER, digest_header)],
    ))
}
