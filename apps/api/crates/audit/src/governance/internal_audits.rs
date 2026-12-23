//! Internal audits (ISO/IEC 27001:2022 clause 9.2): audit programme entries, fieldwork records,
//! auditor independence checks against control ownership, and graded findings.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    PinTarget, ReadRecordQuery, ReadScope, Reader, RevisionQuery, WriteBinding, cadence,
    governance_member, normalize_framework_codes, normalize_id_list, record_event, request_digest,
    require_done_by_today, resolve_detail_read, reviewed_by, valid_date, valid_opt_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    audit_engagement::MAX_SELECTIONS,
    control_register::{LATEST_CONTROL_REVISION, PAGE_SIZE, date_overdue},
    errors::{self, conflict, invalid, not_found},
    limits::{EXTERNAL_CODE_MAX, TEXT_MAX, TITLE_MAX},
    people::{self, NamesPeople, PersonRef, person_json},
    valid_id,
    validation::{optional_text, positive_id, text},
};

const PIN_TARGET: PinTarget = PinTarget {
    table: "audit_engagement_internal_audits",
    id_column: "audit_id",
    rev_column: "audit_revision",
    read_event_kind: "audit_internal_audit_read",
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum InternalAuditStatus {
    Planned,
    InProgress,
    Completed,
}

impl InternalAuditStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AuditFindingGrade {
    MajorNonconformity,
    MinorNonconformity,
    Observation,
    Opportunity,
}

impl AuditFindingGrade {
    fn as_str(self) -> &'static str {
        match self {
            Self::MajorNonconformity => "major_nonconformity",
            Self::MinorNonconformity => "minor_nonconformity",
            Self::Observation => "observation",
            Self::Opportunity => "opportunity",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConflictedControl {
    pub control_id: String,
    pub title: String,
    pub owner: PersonRef,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IndependenceConflictError {
    pub error: ErrorCode,
    pub conflicted_controls: Vec<ConflictedControl>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditedControlRef {
    pub id: String,
    pub title: String,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub independence_conflict: bool,
}

impl NamesPeople for AuditedControlRef {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditScopeEntryRef {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditFinding {
    pub id: String,
    pub audit_id: String,
    pub audit_revision: i32,
    pub grade: AuditFindingGrade,
    pub title: String,
    pub description: String,
    #[schema(required = true)]
    pub control_id: Option<String>,
    #[schema(required = true)]
    pub control_title: Option<String>,
    #[schema(required = true)]
    pub clause_ref: Option<String>,
    pub recorded_by_member_id: String,
    #[sqlx(json)]
    pub recorded_by: PersonRef,
    pub recorded_at: DateTime<Utc>,
    #[sqlx(json)]
    pub nonconformity_ids: Vec<String>,
}

impl NamesPeople for InternalAuditFinding {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.recorded_by]
    }
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditSummary {
    pub id: String,
    pub revision: i32,
    pub title: String,
    pub scope: String,
    pub criteria: String,
    #[sqlx(json)]
    pub framework_codes: Vec<String>,
    pub planned_date: NaiveDate,
    pub status: InternalAuditStatus,
    pub overdue: bool,
    #[schema(required = true)]
    pub auditor_member_id: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub auditor: Option<PersonRef>,
    pub auditor_name: String,
    #[schema(required = true)]
    pub auditor_affiliation: Option<String>,
    pub independence_note: String,
    #[sqlx(json)]
    pub independence_conflict_control_ids: Vec<String>,
    #[schema(required = true)]
    pub independence_conflict_reason: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub independence_acknowledged_by: Option<PersonRef>,
    #[schema(required = true)]
    pub independence_acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub testing_guardrails: Option<String>,
    #[schema(required = true)]
    pub audit_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub areas_covered: Option<String>,
    #[schema(required = true)]
    pub evidence_reviewed: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    pub revised_by_member_id: String,
    #[sqlx(json)]
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub created_by_member_id: String,
    pub created_at: DateTime<Utc>,
    pub findings_count: i64,
    #[sqlx(json)]
    pub audited_control_ids: Vec<String>,
    #[sqlx(json)]
    pub scope_entry_ids: Vec<String>,
}

impl NamesPeople for InternalAuditSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.revised_by];
        if let Some(person) = &mut self.auditor {
            people.push(person);
        }
        if let Some(person) = &mut self.independence_acknowledged_by {
            people.push(person);
        }
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditDetail {
    pub id: String,
    pub revision: i32,
    pub revision_count: i64,
    pub title: String,
    pub scope: String,
    pub criteria: String,
    pub framework_codes: Vec<String>,
    pub planned_date: NaiveDate,
    pub status: InternalAuditStatus,
    pub overdue: bool,
    #[schema(required = true)]
    pub auditor_member_id: Option<String>,
    #[schema(required = true)]
    pub auditor: Option<PersonRef>,
    pub auditor_name: String,
    #[schema(required = true)]
    pub auditor_affiliation: Option<String>,
    pub independence_note: String,
    pub independence_conflict_control_ids: Vec<String>,
    #[schema(required = true)]
    pub independence_conflict_reason: Option<String>,
    #[schema(required = true)]
    pub independence_acknowledged_by: Option<PersonRef>,
    #[schema(required = true)]
    pub independence_acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub testing_guardrails: Option<String>,
    #[schema(required = true)]
    pub audit_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub areas_covered: Option<String>,
    #[schema(required = true)]
    pub evidence_reviewed: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    #[schema(required = true)]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    pub revised_by_member_id: String,
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub created_by_member_id: String,
    pub created_at: DateTime<Utc>,
    pub audited_controls: Vec<AuditedControlRef>,
    pub scope_entries: Vec<AuditScopeEntryRef>,
    pub findings: Vec<InternalAuditFinding>,
}

impl NamesPeople for InternalAuditDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.revised_by];
        if let Some(person) = &mut self.auditor {
            people.push(person);
        }
        if let Some(person) = &mut self.independence_acknowledged_by {
            people.push(person);
        }
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        for control in &mut self.audited_controls {
            people.extend(control.people());
        }
        for finding in &mut self.findings {
            people.extend(finding.people());
        }
        people
    }
}

/// Pinned internal audit snapshot returned inside an audit engagement or handoff package.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedInternalAudit {
    pub id: String,
    pub revision: i32,
    pub title: String,
    pub scope: String,
    pub criteria: String,
    pub framework_codes: Vec<String>,
    pub planned_date: NaiveDate,
    pub status: InternalAuditStatus,
    #[schema(required = true)]
    pub auditor_member_id: Option<String>,
    #[schema(required = true)]
    pub auditor: Option<PersonRef>,
    pub auditor_name: String,
    #[schema(required = true)]
    pub auditor_affiliation: Option<String>,
    pub independence_note: String,
    pub independence_conflict_control_ids: Vec<String>,
    #[schema(required = true)]
    pub independence_conflict_reason: Option<String>,
    #[schema(required = true)]
    pub independence_acknowledged_by: Option<PersonRef>,
    #[schema(required = true)]
    pub independence_acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub testing_guardrails: Option<String>,
    #[schema(required = true)]
    pub audit_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub areas_covered: Option<String>,
    #[schema(required = true)]
    pub evidence_reviewed: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    #[schema(required = true)]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub findings: Vec<InternalAuditFinding>,
}

impl NamesPeople for SelectedInternalAudit {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.revised_by];
        if let Some(person) = &mut self.auditor {
            people.push(person);
        }
        if let Some(person) = &mut self.independence_acknowledged_by {
            people.push(person);
        }
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        for finding in &mut self.findings {
            people.extend(finding.people());
        }
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditPage {
    pub access: Member,
    pub audits: Vec<InternalAuditSummary>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditResponse {
    pub access: Member,
    pub audit: InternalAuditDetail,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditRevisionPage {
    pub access: Member,
    pub revisions: Vec<InternalAuditSummary>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListInternalAuditsQuery {
    pub before: Option<String>,
    pub status: Option<InternalAuditStatus>,
    pub engagement_id: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateInternalAudit {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    pub scope: String,
    pub criteria: String,
    #[serde(default)]
    pub framework_codes: Vec<String>,
    #[serde(default)]
    pub scope_entry_ids: Vec<String>,
    pub planned_date: NaiveDate,
    #[serde(default)]
    pub status: Option<InternalAuditStatus>,
    #[serde(default)]
    pub auditor_member_id: Option<String>,
    pub auditor_name: String,
    #[serde(default)]
    pub auditor_affiliation: Option<String>,
    #[serde(default)]
    pub audited_control_ids: Vec<String>,
    pub independence_note: String,
    #[serde(default)]
    pub independence_conflict_reason: Option<String>,
    #[serde(default)]
    pub testing_guardrails: Option<String>,
    #[serde(default)]
    pub audit_date: Option<NaiveDate>,
    #[serde(default)]
    pub areas_covered: Option<String>,
    #[serde(default)]
    pub evidence_reviewed: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseInternalAudit {
    pub expected_revision: i32,
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    pub scope: String,
    pub criteria: String,
    #[serde(default)]
    pub framework_codes: Vec<String>,
    #[serde(default)]
    pub scope_entry_ids: Vec<String>,
    pub planned_date: NaiveDate,
    pub status: InternalAuditStatus,
    #[serde(default)]
    pub auditor_member_id: Option<String>,
    pub auditor_name: String,
    #[serde(default)]
    pub auditor_affiliation: Option<String>,
    #[serde(default)]
    pub audited_control_ids: Vec<String>,
    pub independence_note: String,
    #[serde(default)]
    pub independence_conflict_reason: Option<String>,
    #[serde(default)]
    pub testing_guardrails: Option<String>,
    #[serde(default)]
    pub audit_date: Option<NaiveDate>,
    #[serde(default)]
    pub areas_covered: Option<String>,
    #[serde(default)]
    pub evidence_reviewed: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAuditFinding {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub grade: AuditFindingGrade,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub control_id: Option<String>,
    #[serde(default)]
    pub clause_ref: Option<String>,
}

#[derive(Serialize)]
struct NormalizedAuditInput {
    title: String,
    scope: String,
    criteria: String,
    framework_codes: Vec<String>,
    scope_entry_ids: Vec<i64>,
    planned_date: NaiveDate,
    status: InternalAuditStatus,
    auditor_member_id: Option<String>,
    auditor_name: String,
    auditor_affiliation: Option<String>,
    audited_control_ids: Vec<i64>,
    independence_note: String,
    independence_conflict_reason: Option<String>,
    testing_guardrails: Option<String>,
    audit_date: Option<NaiveDate>,
    areas_covered: Option<String>,
    evidence_reviewed: Option<String>,
    summary: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn normalize_audit_fields(
    title: &str,
    scope: &str,
    criteria: &str,
    framework_codes: &[String],
    scope_entry_ids: &[String],
    planned_date: NaiveDate,
    status: InternalAuditStatus,
    auditor_member_id: Option<&str>,
    auditor_name: &str,
    auditor_affiliation: Option<&str>,
    audited_control_ids: &[String],
    independence_note: &str,
    independence_conflict_reason: Option<&str>,
    testing_guardrails: Option<&str>,
    audit_date: Option<NaiveDate>,
    areas_covered: Option<&str>,
    evidence_reviewed: Option<&str>,
    summary: Option<&str>,
) -> Result<NormalizedAuditInput, AppError> {
    if !valid_date(planned_date) || !valid_opt_date(audit_date) {
        return Err(invalid());
    }
    let auditor_member_id = match auditor_member_id.map(str::trim) {
        None | Some("") => None,
        Some(id) if valid_id(id) => Some(id.to_owned()),
        Some(_) => return Err(invalid()),
    };
    let normalized = NormalizedAuditInput {
        title: text(title, TITLE_MAX)?,
        scope: text(scope, TEXT_MAX)?,
        criteria: text(criteria, TEXT_MAX)?,
        framework_codes: normalize_framework_codes(framework_codes)?,
        scope_entry_ids: normalize_id_list(scope_entry_ids, MAX_SELECTIONS)?,
        planned_date,
        status,
        auditor_member_id,
        auditor_name: text(auditor_name, TITLE_MAX)?,
        auditor_affiliation: optional_text(auditor_affiliation, TITLE_MAX)?,
        audited_control_ids: normalize_id_list(audited_control_ids, MAX_SELECTIONS)?,
        independence_note: text(independence_note, TEXT_MAX)?,
        independence_conflict_reason: optional_text(independence_conflict_reason, TEXT_MAX)?,
        testing_guardrails: optional_text(testing_guardrails, TEXT_MAX)?,
        audit_date,
        areas_covered: optional_text(areas_covered, TEXT_MAX)?,
        evidence_reviewed: optional_text(evidence_reviewed, TEXT_MAX)?,
        summary: optional_text(summary, TEXT_MAX)?,
    };
    if normalized.status == InternalAuditStatus::Completed
        && (normalized.audit_date.is_none()
            || normalized.areas_covered.is_none()
            || normalized.evidence_reviewed.is_none())
    {
        return Err(errors::invalid_code(
            ErrorCode::AuditCompletionFieldsRequired,
        ));
    }
    Ok(normalized)
}

#[derive(FromRow)]
struct ControlOwnerRow {
    id: i64,
    title: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
}

/// Validates linked member, controls and scope entries belong to this workspace, and evaluates
/// whether `auditor_member_id` owns any of the audited controls (Acceptance 2).
async fn validate_references_and_conflicts(
    connection: &mut PgConnection,
    workspace_id: &str,
    input: &NormalizedAuditInput,
) -> Result<Vec<i64>, AppError> {
    if let Some(auditor_id) = &input.auditor_member_id {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM workspace_members WHERE workspace_id = $1 AND member_id = $2 FOR SHARE",
        )
        .bind(workspace_id)
        .bind(auditor_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
    }
    if !input.scope_entry_ids.is_empty() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM program_scope_entries
             WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(workspace_id)
        .bind(&input.scope_entry_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != input.scope_entry_ids.len() as i64 {
            return Err(not_found());
        }
    }
    if input.audited_control_ids.is_empty() {
        return Ok(Vec::new());
    }
    let controls = sqlx::query_as::<_, ControlOwnerRow>(sqlx::AssertSqlSafe(format!(
        "SELECT c.id,
                COALESCE(latest.definition->>'title', c.title) AS title,
                COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id) AS owner_member_id,
                {owner} AS owner
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id = $1 AND c.id = ANY($2)
         ORDER BY c.id",
        owner = person_json(
            "c.workspace_id",
            "COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)"
        ),
    )))
    .bind(workspace_id)
    .bind(&input.audited_control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if controls.len() != input.audited_control_ids.len() {
        return Err(not_found());
    }
    let Some(auditor_id) = input.auditor_member_id.as_deref() else {
        return Ok(Vec::new());
    };
    let conflicted: Vec<ConflictedControl> = controls
        .iter()
        .filter(|control| control.owner_member_id == auditor_id)
        .map(|control| ConflictedControl {
            control_id: control.id.to_string(),
            title: control.title.clone(),
            owner: control.owner.clone(),
        })
        .collect();
    if !conflicted.is_empty() && input.independence_conflict_reason.is_none() {
        let body = IndependenceConflictError {
            error: ErrorCode::IndependenceWarningAcknowledgementRequired,
            conflicted_controls: conflicted,
        };
        return Err(AppError::with_payload(
            StatusCode::CONFLICT,
            body.error,
            body,
        ));
    }
    Ok(controls
        .into_iter()
        .filter(|control| control.owner_member_id == auditor_id)
        .map(|control| control.id)
        .collect())
}

fn summary_select(findings_filter: &str) -> String {
    format!(
        "r.audit_id::text AS id,
         r.revision,
         r.title,
         r.scope,
         r.criteria,
         r.framework_codes,
         r.planned_date,
         r.status,
         (r.status <> 'completed' AND {overdue}) AS overdue,
         r.auditor_member_id,
         {auditor} AS auditor,
         r.auditor_name,
         r.auditor_affiliation,
         r.independence_note,
         COALESCE((
             SELECT jsonb_agg(cid::text ORDER BY cid)
             FROM unnest(r.independence_conflict_control_ids) AS cid
         ), '[]'::jsonb) AS independence_conflict_control_ids,
         r.independence_conflict_reason,
         {acknowledged_by} AS independence_acknowledged_by,
         r.independence_acknowledged_at,
         r.testing_guardrails,
         r.audit_date,
         r.areas_covered,
         r.evidence_reviewed,
         r.summary,
         {completed_by} AS completed_by,
         r.completed_at,
         r.revised_by_member_id,
         {revised_by} AS revised_by,
         r.revised_at,
         a.created_by_member_id,
         a.created_at,
         (SELECT count(*) FROM internal_audit_findings f
          WHERE (f.workspace_id, f.audit_id) = (r.workspace_id, r.audit_id)
            {findings_filter}) AS findings_count,
         COALESCE((
             SELECT jsonb_agg(link.control_id::text ORDER BY link.control_id)
             FROM internal_audit_revision_controls link
             WHERE (link.workspace_id, link.audit_id, link.revision)
                 = (r.workspace_id, r.audit_id, r.revision)
         ), '[]'::jsonb) AS audited_control_ids,
         COALESCE((
             SELECT jsonb_agg(link.scope_entry_id::text ORDER BY link.scope_entry_id)
             FROM internal_audit_revision_scope_entries link
             WHERE (link.workspace_id, link.audit_id, link.revision)
                 = (r.workspace_id, r.audit_id, r.revision)
         ), '[]'::jsonb) AS scope_entry_ids",
        overdue = date_overdue("r.planned_date"),
        auditor = person_json("r.workspace_id", "r.auditor_member_id"),
        acknowledged_by = person_json("r.workspace_id", "r.independence_acknowledged_by_member_id"),
        completed_by = person_json("r.workspace_id", "r.completed_by_member_id"),
        revised_by = person_json("r.workspace_id", "r.revised_by_member_id"),
    )
}

async fn load_findings(
    connection: &mut PgConnection,
    workspace_id: &str,
    audit_id: i64,
    max_revision: Option<i32>,
    scope: ReadScope<'_>,
) -> Result<Vec<InternalAuditFinding>, AppError> {
    let (nc_filter, scope_param) = match scope {
        ReadScope::Operator => (String::new(), None),
        ReadScope::Reviewer(member) => (
            format!(
                "AND EXISTS (
                    SELECT 1 FROM audit_engagement_nonconformities sel
                    WHERE (sel.workspace_id, sel.nonconformity_id) = (nc.workspace_id, nc.id)
                      AND {reviewed}
                )",
                reviewed = reviewed_by("sel", "$4"),
            ),
            Some(member.member_id.as_str()),
        ),
        ReadScope::Engagement(engagement_id) => (
            "AND EXISTS (
                SELECT 1 FROM audit_engagement_nonconformities sel
                WHERE (sel.workspace_id, sel.nonconformity_id) = (nc.workspace_id, nc.id)
                  AND sel.engagement_id = $4
            )"
            .to_owned(),
            Some(engagement_id),
        ),
    };
    let sql = format!(
        "SELECT f.id::text AS id,
                f.audit_id::text AS audit_id,
                f.audit_revision,
                f.grade,
                f.title,
                f.description,
                f.control_id::text AS control_id,
                CASE WHEN f.control_id IS NOT NULL THEN (
                    SELECT COALESCE(latest.definition->>'title', c.title)
                    FROM program_controls c
                    {LATEST_CONTROL_REVISION}
                    WHERE (c.workspace_id, c.id) = (f.workspace_id, f.control_id)
                ) END AS control_title,
                f.clause_ref,
                f.recorded_by_member_id,
                {recorded_by} AS recorded_by,
                f.recorded_at,
                COALESCE((
                    SELECT jsonb_agg(nc.id::text ORDER BY nc.id)
                    FROM nonconformities nc
                    WHERE nc.workspace_id = f.workspace_id
                      AND nc.internal_audit_id = f.audit_id
                      AND nc.internal_audit_finding_id = f.id
                      {nc_filter}
                ), '[]'::jsonb) AS nonconformity_ids
         FROM internal_audit_findings f
         WHERE f.workspace_id = $1 AND f.audit_id = $2
           AND ($3::integer IS NULL OR f.audit_revision <= $3)
         ORDER BY f.id",
        recorded_by = person_json("f.workspace_id", "f.recorded_by_member_id"),
    );
    let mut query = sqlx::query_as::<_, InternalAuditFinding>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace_id)
        .bind(audit_id)
        .bind(max_revision);
    if let Some(param) = scope_param {
        query = query.bind(param);
    }
    query
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct AuditedControlRow {
    id: String,
    title: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
}

async fn load_detail(
    connection: &mut PgConnection,
    workspace_id: &str,
    audit_id: i64,
    target_revision: Option<i32>,
    max_revision: Option<i32>,
    scope: ReadScope<'_>,
) -> Result<Option<InternalAuditDetail>, AppError> {
    let summary = sqlx::query_as::<_, InternalAuditSummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM internal_audits a
         JOIN internal_audit_revisions r
           ON (r.workspace_id, r.audit_id) = (a.workspace_id, a.id)
         WHERE a.workspace_id = $1 AND a.id = $2
           AND ($3::integer IS NULL OR r.revision = $3)
         ORDER BY r.revision DESC
         LIMIT 1",
        fields = summary_select("AND f.audit_revision <= r.revision"),
    )))
    .bind(workspace_id)
    .bind(audit_id)
    .bind(target_revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(summary) = summary else {
        return Ok(None);
    };
    let revision_count = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM internal_audit_revisions
         WHERE workspace_id = $1 AND audit_id = $2
           AND ($3::integer IS NULL OR revision <= $3)",
    )
    .bind(workspace_id)
    .bind(audit_id)
    .bind(max_revision)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let control_rows = sqlx::query_as::<_, AuditedControlRow>(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS id,
                COALESCE(latest.definition->>'title', c.title) AS title,
                COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id) AS owner_member_id,
                {owner} AS owner
         FROM internal_audit_revision_controls link
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE link.workspace_id = $1 AND link.audit_id = $2 AND link.revision = $3
         ORDER BY c.id",
        owner = person_json(
            "c.workspace_id",
            "COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)"
        ),
    )))
    .bind(workspace_id)
    .bind(audit_id)
    .bind(summary.revision)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let audited_controls = control_rows
        .into_iter()
        .map(|row| {
            let conflict = summary
                .independence_conflict_control_ids
                .iter()
                .any(|cid| cid == &row.id);
            AuditedControlRef {
                id: row.id,
                title: row.title,
                owner_member_id: row.owner_member_id,
                owner: row.owner,
                independence_conflict: conflict,
            }
        })
        .collect();

    let scope_entries = sqlx::query_as::<_, (String, String)>(
        "SELECT s.id::text, s.name
         FROM internal_audit_revision_scope_entries link
         JOIN program_scope_entries s
           ON (s.workspace_id, s.id) = (link.workspace_id, link.scope_entry_id)
         WHERE link.workspace_id = $1 AND link.audit_id = $2 AND link.revision = $3
         ORDER BY s.id",
    )
    .bind(workspace_id)
    .bind(audit_id)
    .bind(summary.revision)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(id, name)| AuditScopeEntryRef { id, name })
    .collect();

    let findings = load_findings(
        connection,
        workspace_id,
        audit_id,
        Some(summary.revision),
        scope,
    )
    .await?;

    Ok(Some(InternalAuditDetail {
        id: summary.id,
        revision: summary.revision,
        revision_count,
        title: summary.title,
        scope: summary.scope,
        criteria: summary.criteria,
        framework_codes: summary.framework_codes,
        planned_date: summary.planned_date,
        status: summary.status,
        overdue: summary.overdue,
        auditor_member_id: summary.auditor_member_id,
        auditor: summary.auditor,
        auditor_name: summary.auditor_name,
        auditor_affiliation: summary.auditor_affiliation,
        independence_note: summary.independence_note,
        independence_conflict_control_ids: summary.independence_conflict_control_ids,
        independence_conflict_reason: summary.independence_conflict_reason,
        independence_acknowledged_by: summary.independence_acknowledged_by,
        independence_acknowledged_at: summary.independence_acknowledged_at,
        testing_guardrails: summary.testing_guardrails,
        audit_date: summary.audit_date,
        areas_covered: summary.areas_covered,
        evidence_reviewed: summary.evidence_reviewed,
        summary: summary.summary,
        completed_by: summary.completed_by,
        completed_at: summary.completed_at,
        revised_by_member_id: summary.revised_by_member_id,
        revised_by: summary.revised_by,
        revised_at: summary.revised_at,
        created_by_member_id: summary.created_by_member_id,
        created_at: summary.created_at,
        audited_controls,
        scope_entries,
        findings,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn insert_revision(
    connection: &mut PgConnection,
    workspace_id: &str,
    audit_id: i64,
    revision: i32,
    actor_member_id: &str,
    request_id: &str,
    digest: &[u8; 32],
    input: &NormalizedAuditInput,
    conflict_control_ids: &[i64],
) -> Result<(), AppError> {
    // Amendment 4: clear acknowledgement columns whenever there are no independence conflicts.
    let (conflict_reason, ack_member, has_conflicts) = if conflict_control_ids.is_empty() {
        (None, None, false)
    } else {
        (
            input.independence_conflict_reason.as_deref(),
            Some(actor_member_id),
            true,
        )
    };
    let completed = input.status == InternalAuditStatus::Completed;
    let completed_by = completed.then_some(actor_member_id);
    let framework_codes = serde_json::to_value(&input.framework_codes).map_err(|_| invalid())?;

    sqlx::query(
        "INSERT INTO internal_audit_revisions (
             workspace_id, audit_id, revision, title, scope, criteria, framework_codes,
             planned_date, status, auditor_member_id, auditor_name, auditor_affiliation,
             independence_note, independence_conflict_control_ids, independence_conflict_reason,
             independence_acknowledged_by_member_id, independence_acknowledged_at,
             testing_guardrails, audit_date, areas_covered, evidence_reviewed, summary,
             completed_by_member_id, completed_at, revised_by_member_id, request_id, request_digest
         )
         VALUES (
             $1, $2, $3, $4, $5, $6, $7,
             $8, $9, $10, $11, $12,
             $13, $14, $15,
             $16, CASE WHEN $17 THEN statement_timestamp() ELSE NULL END,
             $18, $19, $20, $21, $22,
             $23, CASE WHEN $24 THEN statement_timestamp() ELSE NULL END,
             $25, $26, $27
         )",
    )
    .bind(workspace_id)
    .bind(audit_id)
    .bind(revision)
    .bind(&input.title)
    .bind(&input.scope)
    .bind(&input.criteria)
    .bind(framework_codes)
    .bind(input.planned_date)
    .bind(input.status.as_str())
    .bind(input.auditor_member_id.as_deref())
    .bind(&input.auditor_name)
    .bind(input.auditor_affiliation.as_deref())
    .bind(&input.independence_note)
    .bind(conflict_control_ids)
    .bind(conflict_reason)
    .bind(ack_member)
    .bind(has_conflicts)
    .bind(input.testing_guardrails.as_deref())
    .bind(input.audit_date)
    .bind(input.areas_covered.as_deref())
    .bind(input.evidence_reviewed.as_deref())
    .bind(input.summary.as_deref())
    .bind(completed_by)
    .bind(completed)
    .bind(actor_member_id)
    .bind(request_id)
    .bind(digest.as_slice())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if !input.audited_control_ids.is_empty() {
        sqlx::query(
            "INSERT INTO internal_audit_revision_controls (workspace_id, audit_id, revision, control_id)
             SELECT $1, $2, $3, cid FROM unnest($4::bigint[]) AS cid",
        )
        .bind(workspace_id)
        .bind(audit_id)
        .bind(revision)
        .bind(&input.audited_control_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    if !input.scope_entry_ids.is_empty() {
        sqlx::query(
            "INSERT INTO internal_audit_revision_scope_entries (workspace_id, audit_id, revision, scope_entry_id)
             SELECT $1, $2, $3, sid FROM unnest($4::bigint[]) AS sid",
        )
        .bind(workspace_id)
        .bind(audit_id)
        .bind(revision)
        .bind(&input.scope_entry_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

/// Loads all internal audits pinned to an audit engagement, at their pinned revisions, with
/// findings restricted to `audit_revision <= pinned.audit_revision`.
pub async fn selected_for_engagement(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
) -> Result<Vec<SelectedInternalAudit>, AppError> {
    let summaries = sqlx::query_as::<_, InternalAuditSummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM audit_engagement_internal_audits selected
         JOIN internal_audits a
           ON (a.workspace_id, a.id) = (selected.workspace_id, selected.audit_id)
         JOIN internal_audit_revisions r
           ON (r.workspace_id, r.audit_id, r.revision)
            = (selected.workspace_id, selected.audit_id, selected.audit_revision)
         WHERE selected.workspace_id = $1 AND selected.engagement_id = $2
         ORDER BY a.id",
        fields = summary_select("AND f.audit_revision <= selected.audit_revision"),
    )))
    .bind(workspace_id)
    .bind(engagement_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut out = Vec::with_capacity(summaries.len());
    for item in summaries {
        let audit_id = positive_id(&item.id)?;
        let findings = load_findings(
            connection,
            workspace_id,
            audit_id,
            Some(item.revision),
            ReadScope::Engagement(engagement_id),
        )
        .await?;
        out.push(SelectedInternalAudit {
            id: item.id,
            revision: item.revision,
            title: item.title,
            scope: item.scope,
            criteria: item.criteria,
            framework_codes: item.framework_codes,
            planned_date: item.planned_date,
            status: item.status,
            auditor_member_id: item.auditor_member_id,
            auditor: item.auditor,
            auditor_name: item.auditor_name,
            auditor_affiliation: item.auditor_affiliation,
            independence_note: item.independence_note,
            independence_conflict_control_ids: item.independence_conflict_control_ids,
            independence_conflict_reason: item.independence_conflict_reason,
            independence_acknowledged_by: item.independence_acknowledged_by,
            independence_acknowledged_at: item.independence_acknowledged_at,
            testing_guardrails: item.testing_guardrails,
            audit_date: item.audit_date,
            areas_covered: item.areas_covered,
            evidence_reviewed: item.evidence_reviewed,
            summary: item.summary,
            completed_by: item.completed_by,
            completed_at: item.completed_at,
            revised_by: item.revised_by,
            revised_at: item.revised_at,
            findings,
        });
    }
    Ok(out)
}

#[utoipa::path(
    get, path = "/api/internal-audits", operation_id = "listInternalAudits",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("status" = Option<InternalAuditStatus>, Query, description = "Filter by audit status"),
        ("engagementId" = Option<String>, Query, description = "Optional engagement ID filter for pinned records")
    ),
    responses(
        (status = 200, description = "Up to 30 internal audits, newest first; reviewers see only engagement-pinned audits", body = InternalAuditPage),
        (status = 400, description = "Invalid cursor or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or reviewer role required", body = ApiError),
        (status = 500, description = "Internal audits unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListInternalAuditsQuery>, QueryRejection>,
) -> Result<Json<InternalAuditPage>, AppError> {
    let (mut tx, member, reader) = governance_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let engagement_id = match query.engagement_id.as_deref() {
        None => None,
        Some(id) if valid_id(id) => Some(id),
        Some(_) => return Err(invalid()),
    };
    let status_filter = query.status.map(InternalAuditStatus::as_str);

    let (total, mut audits) = if reader == Reader::Reviewer {
        let reviewed = reviewed_by("selected", "$2");
        let cte = format!(
            "WITH visible AS (
                 SELECT selected.workspace_id, selected.audit_id,
                        max(selected.audit_revision) AS pinned_revision
                 FROM audit_engagement_internal_audits selected
                 WHERE selected.workspace_id = $1
                   AND {reviewed}
                   AND ($3::text IS NULL OR selected.engagement_id = $3)
                 GROUP BY selected.workspace_id, selected.audit_id
             )"
        );
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT count(*)
             FROM visible v
             JOIN internal_audit_revisions r
               ON (r.workspace_id, r.audit_id, r.revision) = (v.workspace_id, v.audit_id, v.pinned_revision)
             WHERE ($4::text IS NULL OR r.status = $4)"
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(engagement_id)
        .bind(status_filter)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let rows = sqlx::query_as::<_, InternalAuditSummary>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT {fields}
             FROM visible v
             JOIN internal_audits a
               ON (a.workspace_id, a.id) = (v.workspace_id, v.audit_id)
             JOIN internal_audit_revisions r
               ON (r.workspace_id, r.audit_id, r.revision) = (v.workspace_id, v.audit_id, v.pinned_revision)
             WHERE ($4::text IS NULL OR r.status = $4)
               AND ($5::bigint IS NULL OR a.id < $5)
             ORDER BY a.id DESC
             LIMIT $6",
            fields = summary_select("AND f.audit_revision <= v.pinned_revision"),
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(engagement_id)
        .bind(status_filter)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        (total, rows)
    } else {
        let cte = "WITH current_audits AS (
                 SELECT a.workspace_id, a.id AS audit_id,
                        (SELECT max(rev.revision) FROM internal_audit_revisions rev
                         WHERE (rev.workspace_id, rev.audit_id) = (a.workspace_id, a.id)) AS revision
                 FROM internal_audits a
                 WHERE a.workspace_id = $1
                   AND ($2::text IS NULL OR EXISTS (
                       SELECT 1 FROM audit_engagement_internal_audits sel
                       WHERE sel.workspace_id = a.workspace_id
                         AND sel.engagement_id = $2
                         AND sel.audit_id = a.id
                   ))
             )";
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT count(*)
             FROM current_audits c
             JOIN internal_audit_revisions r
               ON (r.workspace_id, r.audit_id, r.revision) = (c.workspace_id, c.audit_id, c.revision)
             WHERE ($3::text IS NULL OR r.status = $3)"
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(status_filter)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let rows = sqlx::query_as::<_, InternalAuditSummary>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT {fields}
             FROM current_audits c
             JOIN internal_audits a
               ON (a.workspace_id, a.id) = (c.workspace_id, c.audit_id)
             JOIN internal_audit_revisions r
               ON (r.workspace_id, r.audit_id, r.revision) = (c.workspace_id, c.audit_id, c.revision)
             WHERE ($3::text IS NULL OR r.status = $3)
               AND ($4::bigint IS NULL OR a.id < $4)
             ORDER BY a.id DESC
             LIMIT $5",
            fields = summary_select(""),
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(status_filter)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        (total, rows)
    };

    let next_before = if audits.len() > PAGE_SIZE {
        audits.truncate(PAGE_SIZE);
        audits.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut audits);
    Ok(Json(InternalAuditPage {
        access: member,
        audits,
        total,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/internal-audits", operation_id = "createInternalAudit",
    request_body = CreateInternalAudit,
    responses(
        (status = 200, description = "Original internal audit for an exact retry", body = InternalAuditResponse),
        (status = 201, description = "Internal audit programme entry recorded at revision 1", body = InternalAuditResponse),
        (status = 400, description = "Invalid audit fields or missing completion fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Workspace, auditor member, control or scope entry unavailable", body = ApiError),
        (status = 409, description = "Auditor owns an audited control without acknowledgement reason, or request ID reused", body = IndependenceConflictError),
        (status = 500, description = "Internal audit could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateInternalAudit>, JsonRejection>,
) -> Result<(StatusCode, Json<InternalAuditResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    let normalized = normalize_audit_fields(
        &input.title,
        &input.scope,
        &input.criteria,
        &input.framework_codes,
        &input.scope_entry_ids,
        input.planned_date,
        input.status.unwrap_or(InternalAuditStatus::Planned),
        input.auditor_member_id.as_deref(),
        &input.auditor_name,
        input.auditor_affiliation.as_deref(),
        &input.audited_control_ids,
        &input.independence_note,
        input.independence_conflict_reason.as_deref(),
        input.testing_guardrails.as_deref(),
        input.audit_date,
        input.areas_covered.as_deref(),
        input.evidence_reviewed.as_deref(),
        input.summary.as_deref(),
    )?;
    let digest = request_digest(&normalized);

    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('internal-audit-create'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let existing = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest FROM internal_audits
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (status, audit_id) = if let Some((id, stored_digest)) = existing {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, id)
    } else {
        let conflicts =
            validate_references_and_conflicts(&mut tx, &member.workspace_id, &normalized).await?;
        let audit_id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO internal_audits (workspace_id, created_by_member_id, request_id, request_digest)
             VALUES ($1, $2, $3, $4)
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        insert_revision(
            &mut tx,
            &member.workspace_id,
            audit_id,
            1,
            &member.member_id,
            &binding.request_id,
            &digest,
            &normalized,
            &conflicts,
        )
        .await?;

        if normalized.status == InternalAuditStatus::Completed
            && let Some(audit_date) = normalized.audit_date
        {
            require_done_by_today(&mut tx, audit_date, ErrorCode::ReviewDateInFuture).await?;
            cadence::advance_internal_audit_next_due(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                audit_date,
            )
            .await?;
        }
        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "internal_audit_created",
            Some(audit_id),
        )
        .await?;
        (StatusCode::CREATED, audit_id)
    };

    let audit = load_detail(
        &mut tx,
        &member.workspace_id,
        audit_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(InternalAuditResponse {
            access: member,
            audit,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/internal-audits/{id}", operation_id = "readInternalAudit",
    params(
        ("id" = String, Path, description = "Internal audit ID"),
        ("revision" = Option<i32>, Query, description = "Optional revision number to read"),
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID to read its pinned snapshot")
    ),
    responses(
        (status = 200, description = "Internal audit detail with audited controls, scope entries and findings", body = InternalAuditResponse),
        (status = 400, description = "Invalid internal audit ID or query parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or reviewer role required", body = ApiError),
        (status = 404, description = "Internal audit unavailable in this scope", body = ApiError),
        (status = 500, description = "Internal audit could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ReadRecordQuery>, QueryRejection>,
) -> Result<Json<InternalAuditResponse>, AppError> {
    let (mut tx, member, reader) = governance_member(&state, &headers).await?;
    let audit_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (target_revision, max_revision, scope) =
        resolve_detail_read(&mut tx, &member, reader, PIN_TARGET, audit_id, &query).await?;
    let mut audit = load_detail(
        &mut tx,
        &member.workspace_id,
        audit_id,
        target_revision,
        max_revision,
        scope,
    )
    .await?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut audit]);
    Ok(Json(InternalAuditResponse {
        access: member,
        audit,
    }))
}

#[utoipa::path(
    get, path = "/api/internal-audits/{id}/revisions", operation_id = "listInternalAuditRevisions",
    params(
        ("id" = String, Path, description = "Internal audit ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding revision page"),
        ("revision" = Option<i32>, Query, description = "Optional maximum revision number to include"),
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID to cap revisions at its pinned snapshot")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable revisions, newest first; reviewers see revisions up to their pinned revision", body = InternalAuditRevisionPage),
        (status = 400, description = "Invalid audit ID, revision cursor or scope parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or reviewer role required", body = ApiError),
        (status = 404, description = "Internal audit unavailable in this scope", body = ApiError),
        (status = 500, description = "Revisions unavailable", body = ApiError)
    )
)]
pub async fn list_revisions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> Result<Json<InternalAuditRevisionPage>, AppError> {
    let (mut tx, member, reader) = governance_member(&state, &headers).await?;
    let audit_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|v| i32::try_from(positive_id(v)?).map_err(|_| invalid()))
        .transpose()?;
    let read_query = query.read_scope();
    let (target_revision, max_rev, scope) =
        resolve_detail_read(&mut tx, &member, reader, PIN_TARGET, audit_id, &read_query).await?;
    if matches!(scope, ReadScope::Operator) {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM internal_audit_revisions
             WHERE workspace_id = $1 AND audit_id = $2
               AND ($3::integer IS NULL OR revision = $3)
             LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .bind(target_revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
    }

    let mut revisions = sqlx::query_as::<_, InternalAuditSummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM internal_audits a
         JOIN internal_audit_revisions r
           ON (r.workspace_id, r.audit_id) = (a.workspace_id, a.id)
         WHERE a.workspace_id = $1 AND a.id = $2
           AND ($3::integer IS NULL OR r.revision <= $3)
           AND ($4::integer IS NULL OR r.revision < $4)
         ORDER BY r.revision DESC
         LIMIT $5",
        fields = summary_select("AND f.audit_revision <= r.revision"),
    )))
    .bind(&member.workspace_id)
    .bind(audit_id)
    .bind(max_rev)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions.last().map(|r| r.revision.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut revisions);
    Ok(Json(InternalAuditRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/internal-audits/{id}/revisions", operation_id = "appendInternalAuditRevision",
    params(("id" = String, Path, description = "Internal audit ID")),
    request_body = ReviseInternalAudit,
    responses(
        (status = 200, description = "Original revision for an exact retry", body = InternalAuditResponse),
        (status = 201, description = "New internal audit revision recorded", body = InternalAuditResponse),
        (status = 400, description = "Invalid audit fields or missing completion fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Internal audit, auditor member, control or scope entry unavailable", body = ApiError),
        (status = 409, description = "Internal audit already completed, stale revision, independence conflict without acknowledgement reason, or request ID reused", body = IndependenceConflictError),
        (status = 500, description = "Internal audit revision could not be recorded", body = ApiError)
    )
)]
pub async fn append_revision(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseInternalAudit>, JsonRejection>,
) -> Result<(StatusCode, Json<InternalAuditResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let audit_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    let normalized = normalize_audit_fields(
        &input.title,
        &input.scope,
        &input.criteria,
        &input.framework_codes,
        &input.scope_entry_ids,
        input.planned_date,
        input.status,
        input.auditor_member_id.as_deref(),
        &input.auditor_name,
        input.auditor_affiliation.as_deref(),
        &input.audited_control_ids,
        &input.independence_note,
        input.independence_conflict_reason.as_deref(),
        input.testing_guardrails.as_deref(),
        input.audit_date,
        input.areas_covered.as_deref(),
        input.evidence_reviewed.as_deref(),
        input.summary.as_deref(),
    )?;
    let digest = request_digest(&(&input.expected_revision, &normalized));

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM internal_audits WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(audit_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let prior = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision, request_digest FROM internal_audit_revisions
         WHERE workspace_id = $1 AND audit_id = $2
           AND revised_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(audit_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let status = if let Some((saved_rev, stored_digest)) = prior {
        if stored_digest.as_slice() != digest.as_slice()
            || saved_rev.checked_sub(1) != Some(input.expected_revision)
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let (current_rev, current_status) = sqlx::query_as::<_, (i32, InternalAuditStatus)>(
            "SELECT revision, status FROM internal_audit_revisions
             WHERE workspace_id = $1 AND audit_id = $2
             ORDER BY revision DESC LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if current_status == InternalAuditStatus::Completed {
            return Err(conflict(ErrorCode::InternalAuditCompleted));
        }
        if current_rev != input.expected_revision {
            return Err(conflict(ErrorCode::StaleRevision));
        }
        let next_rev = current_rev
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        let conflicts =
            validate_references_and_conflicts(&mut tx, &member.workspace_id, &normalized).await?;
        insert_revision(
            &mut tx,
            &member.workspace_id,
            audit_id,
            next_rev,
            &member.member_id,
            &binding.request_id,
            &digest,
            &normalized,
            &conflicts,
        )
        .await?;
        if normalized.status == InternalAuditStatus::Completed
            && let Some(audit_date) = normalized.audit_date
        {
            require_done_by_today(&mut tx, audit_date, ErrorCode::ReviewDateInFuture).await?;
            cadence::advance_internal_audit_next_due(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                audit_date,
            )
            .await?;
        }
        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "internal_audit_revised",
            Some(audit_id),
        )
        .await?;
        StatusCode::CREATED
    };

    let audit = load_detail(
        &mut tx,
        &member.workspace_id,
        audit_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(InternalAuditResponse {
            access: member,
            audit,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/internal-audits/{id}/findings", operation_id = "recordInternalAuditFinding",
    params(("id" = String, Path, description = "Internal audit ID")),
    request_body = RecordAuditFinding,
    responses(
        (status = 200, description = "Original finding for an exact retry", body = InternalAuditResponse),
        (status = 201, description = "Finding recorded on the internal audit", body = InternalAuditResponse),
        (status = 400, description = "Invalid finding fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Internal audit or control unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused for another finding", body = ApiError),
        (status = 500, description = "Finding could not be recorded", body = ApiError)
    )
)]
pub async fn record_finding(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordAuditFinding>, JsonRejection>,
) -> Result<(StatusCode, Json<InternalAuditResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let audit_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    let title = text(&input.title, TITLE_MAX)?;
    let description = text(&input.description, TEXT_MAX)?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let clause_ref = optional_text(input.clause_ref.as_deref(), EXTERNAL_CODE_MAX)?;
    let digest = request_digest(&(
        input.grade,
        &title,
        &description,
        control_id,
        clause_ref.as_deref(),
    ));

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM internal_audits WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(audit_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let prior = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT request_digest FROM internal_audit_findings
         WHERE workspace_id = $1 AND audit_id = $2
           AND recorded_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(audit_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let status = if let Some(stored_digest) = prior {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        if let Some(cid) = control_id {
            let ctrl_exists = sqlx::query_scalar::<_, bool>(
                "SELECT true FROM program_controls WHERE workspace_id = $1 AND id = $2 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(cid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if ctrl_exists.is_none() {
                return Err(not_found());
            }
        }
        let current_rev = sqlx::query_scalar::<_, i32>(
            "SELECT max(revision) FROM internal_audit_revisions
             WHERE workspace_id = $1 AND audit_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let next_rev = current_rev
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        let rev_request_id = format!("finding:{}", binding.request_id);

        sqlx::query(
            "INSERT INTO internal_audit_revisions (
                 workspace_id, audit_id, revision, title, scope, criteria, framework_codes,
                 planned_date, status, auditor_member_id, auditor_name, auditor_affiliation,
                 independence_note, independence_conflict_control_ids, independence_conflict_reason,
                 independence_acknowledged_by_member_id, independence_acknowledged_at,
                 testing_guardrails, audit_date, areas_covered, evidence_reviewed, summary,
                 completed_by_member_id, completed_at, revised_by_member_id, request_id, request_digest
             )
             SELECT workspace_id, audit_id, $4, title, scope, criteria, framework_codes,
                    planned_date, status, auditor_member_id, auditor_name, auditor_affiliation,
                    independence_note, independence_conflict_control_ids, independence_conflict_reason,
                    independence_acknowledged_by_member_id, independence_acknowledged_at,
                    testing_guardrails, audit_date, areas_covered, evidence_reviewed, summary,
                    completed_by_member_id, completed_at, $5, $6, $7
             FROM internal_audit_revisions
             WHERE workspace_id = $1 AND audit_id = $2 AND revision = $3",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .bind(current_rev)
        .bind(next_rev)
        .bind(&member.member_id)
        .bind(&rev_request_id)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        sqlx::query(
            "INSERT INTO internal_audit_revision_controls (workspace_id, audit_id, revision, control_id)
             SELECT workspace_id, audit_id, $4, control_id
             FROM internal_audit_revision_controls
             WHERE workspace_id = $1 AND audit_id = $2 AND revision = $3",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .bind(current_rev)
        .bind(next_rev)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        sqlx::query(
            "INSERT INTO internal_audit_revision_scope_entries (workspace_id, audit_id, revision, scope_entry_id)
             SELECT workspace_id, audit_id, $4, scope_entry_id
             FROM internal_audit_revision_scope_entries
             WHERE workspace_id = $1 AND audit_id = $2 AND revision = $3",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .bind(current_rev)
        .bind(next_rev)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        sqlx::query(
            "INSERT INTO internal_audit_findings (
                 workspace_id, audit_id, audit_revision, grade, title, description,
                 control_id, clause_ref, recorded_by_member_id, request_id, request_digest
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&member.workspace_id)
        .bind(audit_id)
        .bind(next_rev)
        .bind(input.grade.as_str())
        .bind(&title)
        .bind(&description)
        .bind(control_id)
        .bind(clause_ref.as_deref())
        .bind(&member.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "internal_audit_finding_recorded",
            Some(audit_id),
        )
        .await?;
        StatusCode::CREATED
    };

    let audit = load_detail(
        &mut tx,
        &member.workspace_id,
        audit_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(InternalAuditResponse {
            access: member,
            audit,
        }),
    ))
}
