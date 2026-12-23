//! Management reviews (ISO/IEC 27001:2022 clause 9.3): meeting records, attendees, the 8 required
//! clause 9.3.2 checklist inputs, clause 9.3.3 decisions/outputs, and tracked follow-up actions.

use std::collections::BTreeMap;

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
    PinTarget, ReadRecordQuery, ReadScope, Reader, RevisionQuery, WriteBinding, bind_session,
    cadence,
    constants::{MANAGEMENT_REVIEW_AGENDA_ITEMS, is_valid_agenda_key},
    governance_member,
    internal_audits::InternalAuditStatus,
    nonconformities::NonconformityStatus,
    normalize_id_list, record_event, request_digest, require_done_by_today, resolve_detail_read,
    reviewed_by, valid_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    audit_engagement::MAX_SELECTIONS,
    control_register::{PAGE_SIZE, date_overdue},
    errors::{self, conflict, invalid, not_found},
    limits::{TEXT_MAX, TITLE_MAX},
    notices::{self, Change},
    people::{self, NamesPeople, PersonRef, person_json},
    remediation_tasks::Severity,
    route_guard::{Admits, Internal, MANAGE_PROGRAM},
    valid_id,
    validation::{optional_text, positive_id, text},
};

const PIN_TARGET: PinTarget = PinTarget {
    table: "audit_engagement_management_reviews",
    id_column: "review_id",
    rev_column: "review_revision",
    read_event_kind: "audit_management_review_read",
};

const INTERNAL_MEMBERS: Admits = Admits {
    internal: Internal::Anyone,
    external: &[],
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ManagementReviewStatus {
    Draft,
    Completed,
}

impl ManagementReviewStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Completed => "completed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewInputStatus {
    Pending,
    Addressed,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecisionCategory {
    ContinualImprovement,
    IsmsChanges,
    ResourceAllocation,
    General,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ReviewActionStatus {
    Open,
    Completed,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAttendee {
    #[serde(default)]
    #[schema(required = true)]
    pub member_id: Option<String>,
    pub name: String,
    pub role_title: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewInputItem {
    pub key: String,
    pub status: ReviewInputStatus,
    #[serde(default)]
    #[schema(required = true)]
    pub summary: Option<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub not_applicable_reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagementReviewDecision {
    pub category: ReviewDecisionCategory,
    pub summary: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewIncompleteError {
    pub error: ErrorCode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_input_keys: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewAction {
    pub id: String,
    pub review_id: String,
    pub title: String,
    #[schema(required = true)]
    pub description: Option<String>,
    pub owner_member_id: String,
    #[sqlx(json)]
    pub owner: PersonRef,
    pub due_on: NaiveDate,
    pub overdue: bool,
    pub status: ReviewActionStatus,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    pub created_by_member_id: String,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
}

impl NamesPeople for ManagementReviewAction {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.created_by];
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedAuditRef {
    pub id: String,
    pub title: String,
    pub status: InternalAuditStatus,
    pub planned_date: NaiveDate,
    #[schema(required = true)]
    pub audit_date: Option<NaiveDate>,
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedNonconformityRef {
    pub id: String,
    pub title: String,
    pub status: NonconformityStatus,
    pub severity: Severity,
    pub due_on: NaiveDate,
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewSummary {
    pub id: String,
    pub revision: i32,
    pub title: String,
    pub review_date: NaiveDate,
    pub status: ManagementReviewStatus,
    pub overdue: bool,
    #[sqlx(json)]
    pub attendees: Vec<ReviewAttendee>,
    #[sqlx(json)]
    pub inputs: Vec<ReviewInputItem>,
    pub addressed_count: i32,
    pub not_applicable_count: i32,
    pub pending_count: i32,
    #[sqlx(json)]
    pub decisions: Vec<ManagementReviewDecision>,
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
    pub actions_count: i64,
    pub open_actions_count: i64,
    #[sqlx(json)]
    pub internal_audit_ids: Vec<String>,
    #[sqlx(json)]
    pub nonconformity_ids: Vec<String>,
}

impl NamesPeople for ManagementReviewSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.revised_by];
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewDetail {
    pub id: String,
    pub revision: i32,
    pub revision_count: i64,
    pub title: String,
    pub review_date: NaiveDate,
    pub status: ManagementReviewStatus,
    pub overdue: bool,
    pub attendees: Vec<ReviewAttendee>,
    pub inputs: Vec<ReviewInputItem>,
    pub addressed_count: i32,
    pub not_applicable_count: i32,
    pub pending_count: i32,
    pub decisions: Vec<ManagementReviewDecision>,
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
    pub actions: Vec<ManagementReviewAction>,
    pub linked_audits: Vec<LinkedAuditRef>,
    pub linked_nonconformities: Vec<LinkedNonconformityRef>,
}

impl NamesPeople for ManagementReviewDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.revised_by];
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        for action in &mut self.actions {
            people.extend(action.people());
        }
        people
    }
}

/// Pinned management review snapshot returned inside an audit engagement or handoff package.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedManagementReview {
    pub id: String,
    pub revision: i32,
    pub title: String,
    pub review_date: NaiveDate,
    pub status: ManagementReviewStatus,
    pub attendees: Vec<ReviewAttendee>,
    pub inputs: Vec<ReviewInputItem>,
    pub decisions: Vec<ManagementReviewDecision>,
    #[schema(required = true)]
    pub summary: Option<String>,
    #[schema(required = true)]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub actions: Vec<ManagementReviewAction>,
    pub linked_audits: Vec<LinkedAuditRef>,
    pub linked_nonconformities: Vec<LinkedNonconformityRef>,
}

impl NamesPeople for SelectedManagementReview {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.revised_by];
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        for action in &mut self.actions {
            people.extend(action.people());
        }
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewPage {
    pub access: Member,
    pub reviews: Vec<ManagementReviewSummary>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewResponse {
    pub access: Member,
    pub review: ManagementReviewDetail,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewRevisionPage {
    pub access: Member,
    pub revisions: Vec<ManagementReviewSummary>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListManagementReviewsQuery {
    pub before: Option<String>,
    pub status: Option<ManagementReviewStatus>,
    pub engagement_id: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateManagementReview {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    pub review_date: NaiveDate,
    #[serde(default)]
    pub attendees: Vec<ReviewAttendee>,
    #[serde(default)]
    pub inputs: Vec<ReviewInputItem>,
    #[serde(default)]
    pub decisions: Vec<ManagementReviewDecision>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub internal_audit_ids: Vec<String>,
    #[serde(default)]
    pub nonconformity_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseManagementReview {
    pub expected_revision: i32,
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    pub review_date: NaiveDate,
    #[serde(default)]
    pub attendees: Vec<ReviewAttendee>,
    #[serde(default)]
    pub inputs: Vec<ReviewInputItem>,
    #[serde(default)]
    pub decisions: Vec<ManagementReviewDecision>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub internal_audit_ids: Vec<String>,
    #[serde(default)]
    pub nonconformity_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteManagementReview {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub expected_revision: i32,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateManagementReviewAction {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    pub owner_member_id: String,
    pub due_on: NaiveDate,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteManagementReviewAction {
    pub workspace_id: String,
    pub member_id: String,
}

#[derive(Serialize)]
struct NormalizedReviewInput {
    title: String,
    review_date: NaiveDate,
    attendees: Vec<ReviewAttendee>,
    inputs: Vec<ReviewInputItem>,
    decisions: Vec<ManagementReviewDecision>,
    summary: Option<String>,
    internal_audit_ids: Vec<i64>,
    nonconformity_ids: Vec<i64>,
}

pub(crate) fn normalize_inputs(
    items: &[ReviewInputItem],
) -> Result<Vec<ReviewInputItem>, AppError> {
    let mut by_key: BTreeMap<&'static str, ReviewInputItem> = BTreeMap::new();
    for item in items {
        let key = item.key.trim();
        let Some(def) = MANAGEMENT_REVIEW_AGENDA_ITEMS
            .iter()
            .find(|def| def.key == key)
        else {
            return Err(invalid());
        };
        if by_key.contains_key(def.key) {
            return Err(invalid());
        }
        let summary = optional_text(item.summary.as_deref(), TEXT_MAX)?;
        let reason = optional_text(item.not_applicable_reason.as_deref(), TEXT_MAX)?;
        let normalized = match item.status {
            ReviewInputStatus::Pending => ReviewInputItem {
                key: def.key.to_owned(),
                status: ReviewInputStatus::Pending,
                summary,
                not_applicable_reason: None,
            },
            ReviewInputStatus::Addressed => {
                if summary.is_none() {
                    return Err(invalid());
                }
                ReviewInputItem {
                    key: def.key.to_owned(),
                    status: ReviewInputStatus::Addressed,
                    summary,
                    not_applicable_reason: None,
                }
            }
            ReviewInputStatus::NotApplicable => {
                if reason.is_none() {
                    return Err(invalid());
                }
                ReviewInputItem {
                    key: def.key.to_owned(),
                    status: ReviewInputStatus::NotApplicable,
                    summary: None,
                    not_applicable_reason: reason,
                }
            }
        };
        by_key.insert(def.key, normalized);
    }

    Ok(MANAGEMENT_REVIEW_AGENDA_ITEMS
        .iter()
        .map(|def| {
            by_key.remove(def.key).unwrap_or_else(|| ReviewInputItem {
                key: def.key.to_owned(),
                status: ReviewInputStatus::Pending,
                summary: None,
                not_applicable_reason: None,
            })
        })
        .collect())
}

/// Returns every required clause 9.3.2 input key that is missing, still pending, addressed
/// without a summary, or marked not applicable without a reason (Acceptance 1).
pub(crate) fn incomplete_input_keys(inputs: &[ReviewInputItem]) -> Vec<String> {
    let by_key: BTreeMap<&str, &ReviewInputItem> = inputs
        .iter()
        .filter(|item| is_valid_agenda_key(&item.key))
        .map(|item| (item.key.as_str(), item))
        .collect();
    MANAGEMENT_REVIEW_AGENDA_ITEMS
        .iter()
        .filter(|def| match by_key.get(def.key) {
            None => true,
            Some(item) => match item.status {
                ReviewInputStatus::Pending => true,
                ReviewInputStatus::Addressed => item
                    .summary
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty()),
                ReviewInputStatus::NotApplicable => item
                    .not_applicable_reason
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty()),
            },
        })
        .map(|def| def.key.to_owned())
        .collect()
}

fn normalize_attendees(raw: &[ReviewAttendee]) -> Result<Vec<ReviewAttendee>, AppError> {
    if raw.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let member_id = match item.member_id.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(id) if valid_id(id) => Some(id.to_owned()),
            Some(_) => return Err(invalid()),
        };
        out.push(ReviewAttendee {
            member_id,
            name: text(&item.name, TITLE_MAX)?,
            role_title: text(&item.role_title, TITLE_MAX)?,
        });
    }
    Ok(out)
}

fn normalize_decisions(
    raw: &[ManagementReviewDecision],
) -> Result<Vec<ManagementReviewDecision>, AppError> {
    if raw.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        out.push(ManagementReviewDecision {
            category: item.category,
            summary: text(&item.summary, TEXT_MAX)?,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn normalize_review(
    title: &str,
    review_date: NaiveDate,
    attendees: &[ReviewAttendee],
    inputs: &[ReviewInputItem],
    decisions: &[ManagementReviewDecision],
    summary: Option<&str>,
    internal_audit_ids: &[String],
    nonconformity_ids: &[String],
) -> Result<NormalizedReviewInput, AppError> {
    if !valid_date(review_date) {
        return Err(invalid());
    }
    Ok(NormalizedReviewInput {
        title: text(title, TITLE_MAX)?,
        review_date,
        attendees: normalize_attendees(attendees)?,
        inputs: normalize_inputs(inputs)?,
        decisions: normalize_decisions(decisions)?,
        summary: optional_text(summary, TEXT_MAX)?,
        internal_audit_ids: normalize_id_list(internal_audit_ids, MAX_SELECTIONS)?,
        nonconformity_ids: normalize_id_list(nonconformity_ids, MAX_SELECTIONS)?,
    })
}

async fn validate_references(
    connection: &mut PgConnection,
    workspace_id: &str,
    input: &NormalizedReviewInput,
) -> Result<(), AppError> {
    let mut member_ids: Vec<&str> = input
        .attendees
        .iter()
        .filter_map(|a| a.member_id.as_deref())
        .collect();
    member_ids.sort_unstable();
    member_ids.dedup();
    if !member_ids.is_empty() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM workspace_members
             WHERE workspace_id = $1 AND member_id = ANY($2)",
        )
        .bind(workspace_id)
        .bind(&member_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != member_ids.len() as i64 {
            return Err(not_found());
        }
    }
    if !input.internal_audit_ids.is_empty() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM internal_audits
             WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(workspace_id)
        .bind(&input.internal_audit_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != input.internal_audit_ids.len() as i64 {
            return Err(not_found());
        }
    }
    if !input.nonconformity_ids.is_empty() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM nonconformities
             WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(workspace_id)
        .bind(&input.nonconformity_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != input.nonconformity_ids.len() as i64 {
            return Err(not_found());
        }
    }
    Ok(())
}

fn summary_select(audit_link_filter: &str, nonconformity_link_filter: &str) -> String {
    format!(
        "r.review_id::text AS id,
         r.revision,
         r.title,
         r.review_date,
         r.status,
         (r.status = 'draft' AND {overdue}) AS overdue,
         r.attendees,
         r.inputs,
         (SELECT count(*)::integer FROM jsonb_array_elements(r.inputs) elem
          WHERE elem->>'status' = 'addressed') AS addressed_count,
         (SELECT count(*)::integer FROM jsonb_array_elements(r.inputs) elem
          WHERE elem->>'status' = 'not_applicable') AS not_applicable_count,
         (SELECT count(*)::integer FROM jsonb_array_elements(r.inputs) elem
          WHERE elem->>'status' = 'pending') AS pending_count,
         r.decisions,
         r.summary,
         {completed_by} AS completed_by,
         r.completed_at,
         r.revised_by_member_id,
         {revised_by} AS revised_by,
         r.revised_at,
         m.created_by_member_id,
         m.created_at,
         (SELECT count(*) FROM management_review_actions act
          WHERE (act.workspace_id, act.review_id) = (r.workspace_id, r.review_id)
            AND act.created_in_revision <= r.revision) AS actions_count,
         (SELECT count(*) FROM management_review_actions act
          WHERE (act.workspace_id, act.review_id) = (r.workspace_id, r.review_id)
            AND act.created_in_revision <= r.revision
            AND (act.completed_in_revision IS NULL OR act.completed_in_revision > r.revision)) AS open_actions_count,
         COALESCE((
             SELECT jsonb_agg(link.audit_id::text ORDER BY link.audit_id)
             FROM management_review_revision_audits link
             WHERE (link.workspace_id, link.review_id, link.revision)
                 = (r.workspace_id, r.review_id, r.revision)
               {audit_link_filter}
         ), '[]'::jsonb) AS internal_audit_ids,
         COALESCE((
             SELECT jsonb_agg(link.nonconformity_id::text ORDER BY link.nonconformity_id)
             FROM management_review_revision_nonconformities link
             WHERE (link.workspace_id, link.review_id, link.revision)
                 = (r.workspace_id, r.review_id, r.revision)
               {nonconformity_link_filter}
         ), '[]'::jsonb) AS nonconformity_ids",
        overdue = date_overdue("r.review_date"),
        completed_by = person_json("r.workspace_id", "r.completed_by_member_id"),
        revised_by = person_json("r.workspace_id", "r.revised_by_member_id"),
    )
}

async fn load_actions(
    connection: &mut PgConnection,
    workspace_id: &str,
    review_id: i64,
    max_revision: Option<i32>,
) -> Result<Vec<ManagementReviewAction>, AppError> {
    let completed_then = "(a.completed_in_revision IS NOT NULL AND ($3::integer IS NULL OR a.completed_in_revision <= $3))";
    sqlx::query_as::<_, ManagementReviewAction>(sqlx::AssertSqlSafe(format!(
        "SELECT a.id::text AS id,
                a.review_id::text AS review_id,
                a.title,
                a.description,
                a.owner_member_id,
                {owner} AS owner,
                a.due_on,
                (NOT {completed_then} AND {overdue}) AS overdue,
                CASE WHEN {completed_then} THEN 'completed'::text ELSE 'open'::text END AS status,
                CASE WHEN {completed_then} THEN {completed_by} ELSE NULL::jsonb END AS completed_by,
                CASE WHEN {completed_then} THEN a.completed_at ELSE NULL END AS completed_at,
                a.created_by_member_id,
                {created_by} AS created_by,
                a.created_at
         FROM management_review_actions a
         WHERE a.workspace_id = $1 AND a.review_id = $2
           AND ($3::integer IS NULL OR a.created_in_revision <= $3)
         ORDER BY a.id",
        owner = person_json("a.workspace_id", "a.owner_member_id"),
        overdue = date_overdue("a.due_on"),
        completed_by = person_json("a.workspace_id", "a.completed_by_member_id"),
        created_by = person_json("a.workspace_id", "a.created_by_member_id"),
    )))
    .bind(workspace_id)
    .bind(review_id)
    .bind(max_revision)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn load_linked_audits(
    connection: &mut PgConnection,
    workspace_id: &str,
    review_id: i64,
    revision: i32,
    scope: ReadScope<'_>,
) -> Result<Vec<LinkedAuditRef>, AppError> {
    match scope {
        ReadScope::Operator => sqlx::query_as::<_, LinkedAuditRef>(
            "SELECT a.id::text AS id,
                    latest.title,
                    latest.status,
                    latest.planned_date,
                    latest.audit_date
             FROM management_review_revision_audits link
             JOIN internal_audits a
               ON (a.workspace_id, a.id) = (link.workspace_id, link.audit_id)
             JOIN LATERAL (
                 SELECT title, status, planned_date, audit_date
                 FROM internal_audit_revisions r
                 WHERE (r.workspace_id, r.audit_id) = (a.workspace_id, a.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON true
             WHERE link.workspace_id = $1 AND link.review_id = $2 AND link.revision = $3
             ORDER BY a.id",
        )
        .bind(workspace_id)
        .bind(review_id)
        .bind(revision)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable),
        ReadScope::Reviewer(member) => {
            sqlx::query_as::<_, LinkedAuditRef>(sqlx::AssertSqlSafe(format!(
                "SELECT a.id::text AS id,
                    r.title,
                    r.status,
                    r.planned_date,
                    r.audit_date
             FROM management_review_revision_audits link
             JOIN (
                 SELECT selected.workspace_id, selected.audit_id,
                        max(selected.audit_revision) AS pinned_revision
                 FROM audit_engagement_internal_audits selected
                 WHERE selected.workspace_id = $1 AND {reviewed}
                 GROUP BY selected.workspace_id, selected.audit_id
             ) vis ON (vis.workspace_id, vis.audit_id) = (link.workspace_id, link.audit_id)
             JOIN internal_audits a
               ON (a.workspace_id, a.id) = (link.workspace_id, link.audit_id)
             JOIN internal_audit_revisions r
               ON (r.workspace_id, r.audit_id, r.revision)
                = (vis.workspace_id, vis.audit_id, vis.pinned_revision)
             WHERE link.workspace_id = $1 AND link.review_id = $2 AND link.revision = $3
             ORDER BY a.id",
                reviewed = reviewed_by("selected", "$4"),
            )))
            .bind(workspace_id)
            .bind(review_id)
            .bind(revision)
            .bind(&member.member_id)
            .fetch_all(connection)
            .await
            .map_err(errors::database_unavailable)
        }
        ReadScope::Engagement(engagement_id) => sqlx::query_as::<_, LinkedAuditRef>(
            "SELECT a.id::text AS id,
                    r.title,
                    r.status,
                    r.planned_date,
                    r.audit_date
             FROM management_review_revision_audits link
             JOIN audit_engagement_internal_audits sel
               ON (sel.workspace_id, sel.engagement_id, sel.audit_id)
                = (link.workspace_id, $4, link.audit_id)
             JOIN internal_audits a
               ON (a.workspace_id, a.id) = (link.workspace_id, link.audit_id)
             JOIN internal_audit_revisions r
               ON (r.workspace_id, r.audit_id, r.revision)
                = (sel.workspace_id, sel.audit_id, sel.audit_revision)
             WHERE link.workspace_id = $1 AND link.review_id = $2 AND link.revision = $3
             ORDER BY a.id",
        )
        .bind(workspace_id)
        .bind(review_id)
        .bind(revision)
        .bind(engagement_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable),
    }
}

async fn load_linked_nonconformities(
    connection: &mut PgConnection,
    workspace_id: &str,
    review_id: i64,
    revision: i32,
    scope: ReadScope<'_>,
) -> Result<Vec<LinkedNonconformityRef>, AppError> {
    match scope {
        ReadScope::Operator => sqlx::query_as::<_, LinkedNonconformityRef>(
            "SELECT nc.id::text AS id,
                    latest.title,
                    latest.status,
                    latest.severity,
                    latest.due_on
             FROM management_review_revision_nonconformities link
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (link.workspace_id, link.nonconformity_id)
             JOIN LATERAL (
                 SELECT title, status, severity, due_on
                 FROM nonconformity_revisions r
                 WHERE (r.workspace_id, r.nonconformity_id) = (nc.workspace_id, nc.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON true
             WHERE link.workspace_id = $1 AND link.review_id = $2 AND link.revision = $3
             ORDER BY nc.id",
        )
        .bind(workspace_id)
        .bind(review_id)
        .bind(revision)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable),
        ReadScope::Reviewer(member) => {
            sqlx::query_as::<_, LinkedNonconformityRef>(sqlx::AssertSqlSafe(format!(
                "SELECT nc.id::text AS id,
                    r.title,
                    r.status,
                    r.severity,
                    r.due_on
             FROM management_review_revision_nonconformities link
             JOIN (
                 SELECT selected.workspace_id, selected.nonconformity_id,
                        max(selected.nonconformity_revision) AS pinned_revision
                 FROM audit_engagement_nonconformities selected
                 WHERE selected.workspace_id = $1 AND {reviewed}
                 GROUP BY selected.workspace_id, selected.nonconformity_id
             ) vis ON (vis.workspace_id, vis.nonconformity_id)
                    = (link.workspace_id, link.nonconformity_id)
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (link.workspace_id, link.nonconformity_id)
             JOIN nonconformity_revisions r
               ON (r.workspace_id, r.nonconformity_id, r.revision)
                = (vis.workspace_id, vis.nonconformity_id, vis.pinned_revision)
             WHERE link.workspace_id = $1 AND link.review_id = $2 AND link.revision = $3
             ORDER BY nc.id",
                reviewed = reviewed_by("selected", "$4"),
            )))
            .bind(workspace_id)
            .bind(review_id)
            .bind(revision)
            .bind(&member.member_id)
            .fetch_all(connection)
            .await
            .map_err(errors::database_unavailable)
        }
        ReadScope::Engagement(engagement_id) => sqlx::query_as::<_, LinkedNonconformityRef>(
            "SELECT nc.id::text AS id,
                    r.title,
                    r.status,
                    r.severity,
                    r.due_on
             FROM management_review_revision_nonconformities link
             JOIN audit_engagement_nonconformities sel
               ON (sel.workspace_id, sel.engagement_id, sel.nonconformity_id)
                = (link.workspace_id, $4, link.nonconformity_id)
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (link.workspace_id, link.nonconformity_id)
             JOIN nonconformity_revisions r
               ON (r.workspace_id, r.nonconformity_id, r.revision)
                = (sel.workspace_id, sel.nonconformity_id, sel.nonconformity_revision)
             WHERE link.workspace_id = $1 AND link.review_id = $2 AND link.revision = $3
             ORDER BY nc.id",
        )
        .bind(workspace_id)
        .bind(review_id)
        .bind(revision)
        .bind(engagement_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable),
    }
}

async fn load_detail(
    connection: &mut PgConnection,
    workspace_id: &str,
    review_id: i64,
    target_revision: Option<i32>,
    max_revision: Option<i32>,
    scope: ReadScope<'_>,
) -> Result<Option<ManagementReviewDetail>, AppError> {
    let summary = sqlx::query_as::<_, ManagementReviewSummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM management_reviews m
         JOIN management_review_revisions r
           ON (r.workspace_id, r.review_id) = (m.workspace_id, m.id)
         WHERE m.workspace_id = $1 AND m.id = $2
           AND ($3::integer IS NULL OR r.revision = $3)
         ORDER BY r.revision DESC
         LIMIT 1",
        fields = summary_select("", ""),
    )))
    .bind(workspace_id)
    .bind(review_id)
    .bind(target_revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(summary) = summary else {
        return Ok(None);
    };
    let revision_count = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM management_review_revisions
         WHERE workspace_id = $1 AND review_id = $2
           AND ($3::integer IS NULL OR revision <= $3)",
    )
    .bind(workspace_id)
    .bind(review_id)
    .bind(max_revision)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let actions = load_actions(connection, workspace_id, review_id, Some(summary.revision)).await?;
    let linked_audits =
        load_linked_audits(connection, workspace_id, review_id, summary.revision, scope).await?;
    let linked_nonconformities =
        load_linked_nonconformities(connection, workspace_id, review_id, summary.revision, scope)
            .await?;

    Ok(Some(ManagementReviewDetail {
        id: summary.id,
        revision: summary.revision,
        revision_count,
        title: summary.title,
        review_date: summary.review_date,
        status: summary.status,
        overdue: summary.overdue,
        attendees: summary.attendees,
        inputs: summary.inputs,
        addressed_count: summary.addressed_count,
        not_applicable_count: summary.not_applicable_count,
        pending_count: summary.pending_count,
        decisions: summary.decisions,
        summary: summary.summary,
        completed_by: summary.completed_by,
        completed_at: summary.completed_at,
        revised_by_member_id: summary.revised_by_member_id,
        revised_by: summary.revised_by,
        revised_at: summary.revised_at,
        created_by_member_id: summary.created_by_member_id,
        created_at: summary.created_at,
        actions,
        linked_audits,
        linked_nonconformities,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn insert_revision(
    connection: &mut PgConnection,
    workspace_id: &str,
    review_id: i64,
    revision: i32,
    status: ManagementReviewStatus,
    actor_member_id: &str,
    request_id: &str,
    digest: &[u8; 32],
    input: &NormalizedReviewInput,
) -> Result<(), AppError> {
    let completed = status == ManagementReviewStatus::Completed;
    let completed_by = completed.then_some(actor_member_id);
    let attendees = serde_json::to_value(&input.attendees).map_err(|_| invalid())?;
    let inputs = serde_json::to_value(&input.inputs).map_err(|_| invalid())?;
    let decisions = serde_json::to_value(&input.decisions).map_err(|_| invalid())?;

    sqlx::query(
        "INSERT INTO management_review_revisions (
             workspace_id, review_id, revision, title, review_date, status,
             attendees, inputs, decisions, summary,
             completed_by_member_id, completed_at, revised_by_member_id, request_id, request_digest
         )
         VALUES (
             $1, $2, $3, $4, $5, $6,
             $7, $8, $9, $10,
             $11, CASE WHEN $12 THEN statement_timestamp() ELSE NULL END,
             $13, $14, $15
         )",
    )
    .bind(workspace_id)
    .bind(review_id)
    .bind(revision)
    .bind(&input.title)
    .bind(input.review_date)
    .bind(status.as_str())
    .bind(attendees)
    .bind(inputs)
    .bind(decisions)
    .bind(input.summary.as_deref())
    .bind(completed_by)
    .bind(completed)
    .bind(actor_member_id)
    .bind(request_id)
    .bind(digest.as_slice())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if !input.internal_audit_ids.is_empty() {
        sqlx::query(
            "INSERT INTO management_review_revision_audits (workspace_id, review_id, revision, audit_id)
             SELECT $1, $2, $3, aid FROM unnest($4::bigint[]) AS aid",
        )
        .bind(workspace_id)
        .bind(review_id)
        .bind(revision)
        .bind(&input.internal_audit_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    if !input.nonconformity_ids.is_empty() {
        sqlx::query(
            "INSERT INTO management_review_revision_nonconformities (workspace_id, review_id, revision, nonconformity_id)
             SELECT $1, $2, $3, ncid FROM unnest($4::bigint[]) AS ncid",
        )
        .bind(workspace_id)
        .bind(review_id)
        .bind(revision)
        .bind(&input.nonconformity_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

async fn copy_latest_revision(
    connection: &mut PgConnection,
    workspace_id: &str,
    review_id: i64,
    actor_member_id: &str,
    request_id: &str,
    digest: &[u8; 32],
) -> Result<i32, AppError> {
    let current_rev = sqlx::query_scalar::<_, i32>(
        "SELECT max(revision) FROM management_review_revisions
         WHERE workspace_id = $1 AND review_id = $2",
    )
    .bind(workspace_id)
    .bind(review_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_rev = current_rev
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    sqlx::query(
        "INSERT INTO management_review_revisions (
             workspace_id, review_id, revision, title, review_date, status,
             attendees, inputs, decisions, summary,
             completed_by_member_id, completed_at,
             revised_by_member_id, request_id, request_digest
         )
         SELECT workspace_id, review_id, $4, title, review_date, status,
                attendees, inputs, decisions, summary,
                completed_by_member_id, completed_at,
                $5, $6, $7
         FROM management_review_revisions
         WHERE workspace_id = $1 AND review_id = $2 AND revision = $3",
    )
    .bind(workspace_id)
    .bind(review_id)
    .bind(current_rev)
    .bind(next_rev)
    .bind(actor_member_id)
    .bind(request_id)
    .bind(digest.as_slice())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    sqlx::query(
        "INSERT INTO management_review_revision_audits (workspace_id, review_id, revision, audit_id)
         SELECT workspace_id, review_id, $4, audit_id
         FROM management_review_revision_audits
         WHERE workspace_id = $1 AND review_id = $2 AND revision = $3",
    )
    .bind(workspace_id)
    .bind(review_id)
    .bind(current_rev)
    .bind(next_rev)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    sqlx::query(
        "INSERT INTO management_review_revision_nonconformities (workspace_id, review_id, revision, nonconformity_id)
         SELECT workspace_id, review_id, $4, nonconformity_id
         FROM management_review_revision_nonconformities
         WHERE workspace_id = $1 AND review_id = $2 AND revision = $3",
    )
    .bind(workspace_id)
    .bind(review_id)
    .bind(current_rev)
    .bind(next_rev)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    Ok(next_rev)
}

/// Loads all management reviews pinned to an audit engagement, at their pinned revisions.
pub async fn selected_for_engagement(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
) -> Result<Vec<SelectedManagementReview>, AppError> {
    let summaries = sqlx::query_as::<_, ManagementReviewSummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM audit_engagement_management_reviews selected
         JOIN management_reviews m
           ON (m.workspace_id, m.id) = (selected.workspace_id, selected.review_id)
         JOIN management_review_revisions r
           ON (r.workspace_id, r.review_id, r.revision)
            = (selected.workspace_id, selected.review_id, selected.review_revision)
         WHERE selected.workspace_id = $1 AND selected.engagement_id = $2
         ORDER BY m.id",
        fields = summary_select("", ""),
    )))
    .bind(workspace_id)
    .bind(engagement_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut out = Vec::with_capacity(summaries.len());
    for item in summaries {
        let review_id = positive_id(&item.id)?;
        let actions =
            load_actions(connection, workspace_id, review_id, Some(item.revision)).await?;
        let scope = ReadScope::Engagement(engagement_id);
        let linked_audits =
            load_linked_audits(connection, workspace_id, review_id, item.revision, scope).await?;
        let linked_nonconformities =
            load_linked_nonconformities(connection, workspace_id, review_id, item.revision, scope)
                .await?;
        out.push(SelectedManagementReview {
            id: item.id,
            revision: item.revision,
            title: item.title,
            review_date: item.review_date,
            status: item.status,
            attendees: item.attendees,
            inputs: item.inputs,
            decisions: item.decisions,
            summary: item.summary,
            completed_by: item.completed_by,
            completed_at: item.completed_at,
            revised_by: item.revised_by,
            revised_at: item.revised_at,
            actions,
            linked_audits,
            linked_nonconformities,
        });
    }
    Ok(out)
}

#[utoipa::path(
    get, path = "/api/management-reviews", operation_id = "listManagementReviews",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("status" = Option<ManagementReviewStatus>, Query, description = "Filter by review status"),
        ("engagementId" = Option<String>, Query, description = "Optional engagement ID filter for pinned records")
    ),
    responses(
        (status = 200, description = "Up to 30 management reviews, newest first; reviewers see only engagement-pinned reviews", body = ManagementReviewPage),
        (status = 400, description = "Invalid cursor or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or reviewer role required", body = ApiError),
        (status = 500, description = "Management reviews unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListManagementReviewsQuery>, QueryRejection>,
) -> Result<Json<ManagementReviewPage>, AppError> {
    let (mut tx, member, reader) = governance_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let engagement_id = match query.engagement_id.as_deref() {
        None => None,
        Some(id) if valid_id(id) => Some(id),
        Some(_) => return Err(invalid()),
    };
    let status_filter = query.status.map(ManagementReviewStatus::as_str);

    let (total, mut reviews) = if reader == Reader::Reviewer {
        let reviewed = reviewed_by("selected", "$2");
        let cte = format!(
            "WITH visible AS (
                 SELECT selected.workspace_id, selected.review_id,
                        max(selected.review_revision) AS pinned_revision
                 FROM audit_engagement_management_reviews selected
                 WHERE selected.workspace_id = $1
                   AND {reviewed}
                   AND ($3::text IS NULL OR selected.engagement_id = $3)
                 GROUP BY selected.workspace_id, selected.review_id
             )"
        );
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT count(*)
             FROM visible v
             JOIN management_review_revisions r
               ON (r.workspace_id, r.review_id, r.revision) = (v.workspace_id, v.review_id, v.pinned_revision)
             WHERE ($4::text IS NULL OR r.status = $4)"
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(engagement_id)
        .bind(status_filter)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let audit_link_filter = format!(
            "AND EXISTS (
                 SELECT 1 FROM audit_engagement_internal_audits sel
                 WHERE (sel.workspace_id, sel.audit_id) = (link.workspace_id, link.audit_id)
                   AND {reviewed}
                   AND ($3::text IS NULL OR sel.engagement_id = $3)
             )",
            reviewed = reviewed_by("sel", "$2"),
        );
        let nc_link_filter = format!(
            "AND EXISTS (
                 SELECT 1 FROM audit_engagement_nonconformities sel
                 WHERE (sel.workspace_id, sel.nonconformity_id)
                     = (link.workspace_id, link.nonconformity_id)
                   AND {reviewed}
                   AND ($3::text IS NULL OR sel.engagement_id = $3)
             )",
            reviewed = reviewed_by("sel", "$2"),
        );
        let rows = sqlx::query_as::<_, ManagementReviewSummary>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT {fields}
             FROM visible v
             JOIN management_reviews m
               ON (m.workspace_id, m.id) = (v.workspace_id, v.review_id)
             JOIN management_review_revisions r
               ON (r.workspace_id, r.review_id, r.revision) = (v.workspace_id, v.review_id, v.pinned_revision)
             WHERE ($4::text IS NULL OR r.status = $4)
               AND ($5::bigint IS NULL OR m.id < $5)
             ORDER BY m.id DESC
             LIMIT $6",
            fields = summary_select(&audit_link_filter, &nc_link_filter),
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
        let cte = "WITH current_reviews AS (
                 SELECT m.workspace_id, m.id AS review_id,
                        (SELECT max(rev.revision) FROM management_review_revisions rev
                         WHERE (rev.workspace_id, rev.review_id) = (m.workspace_id, m.id)) AS revision
                 FROM management_reviews m
                 WHERE m.workspace_id = $1
                   AND ($2::text IS NULL OR EXISTS (
                       SELECT 1 FROM audit_engagement_management_reviews sel
                       WHERE sel.workspace_id = m.workspace_id
                         AND sel.engagement_id = $2
                         AND sel.review_id = m.id
                   ))
             )";
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT count(*)
             FROM current_reviews c
             JOIN management_review_revisions r
               ON (r.workspace_id, r.review_id, r.revision) = (c.workspace_id, c.review_id, c.revision)
             WHERE ($3::text IS NULL OR r.status = $3)"
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(status_filter)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let rows = sqlx::query_as::<_, ManagementReviewSummary>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT {fields}
             FROM current_reviews c
             JOIN management_reviews m
               ON (m.workspace_id, m.id) = (c.workspace_id, c.review_id)
             JOIN management_review_revisions r
               ON (r.workspace_id, r.review_id, r.revision) = (c.workspace_id, c.review_id, c.revision)
             WHERE ($3::text IS NULL OR r.status = $3)
               AND ($4::bigint IS NULL OR m.id < $4)
             ORDER BY m.id DESC
             LIMIT $5",
            fields = summary_select("", ""),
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

    let next_before = if reviews.len() > PAGE_SIZE {
        reviews.truncate(PAGE_SIZE);
        reviews.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut reviews);
    Ok(Json(ManagementReviewPage {
        access: member,
        reviews,
        total,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/management-reviews", operation_id = "createManagementReview",
    request_body = CreateManagementReview,
    responses(
        (status = 200, description = "Original management review for an exact retry", body = ManagementReviewResponse),
        (status = 201, description = "Draft management review created at revision 1", body = ManagementReviewResponse),
        (status = 400, description = "Invalid fields or unknown/incomplete checklist input entry", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Workspace, attendee member, audit or nonconformity unavailable", body = ApiError),
        (status = 409, description = "Request ID reused for another review", body = ApiError),
        (status = 500, description = "Management review could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateManagementReview>, JsonRejection>,
) -> Result<(StatusCode, Json<ManagementReviewResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    let normalized = normalize_review(
        &input.title,
        input.review_date,
        &input.attendees,
        &input.inputs,
        &input.decisions,
        input.summary.as_deref(),
        &input.internal_audit_ids,
        &input.nonconformity_ids,
    )?;
    let digest = request_digest(&normalized);

    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('management-review-create'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let existing = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest FROM management_reviews
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (status, review_id) = if let Some((id, stored_digest)) = existing {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, id)
    } else {
        validate_references(&mut tx, &member.workspace_id, &normalized).await?;
        let review_id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO management_reviews (workspace_id, created_by_member_id, request_id, request_digest)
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
            review_id,
            1,
            ManagementReviewStatus::Draft,
            &member.member_id,
            &binding.request_id,
            &digest,
            &normalized,
        )
        .await?;

        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "management_review_created",
            Some(review_id),
        )
        .await?;
        (StatusCode::CREATED, review_id)
    };

    let review = load_detail(
        &mut tx,
        &member.workspace_id,
        review_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ManagementReviewResponse {
            access: member,
            review,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/management-reviews/{id}", operation_id = "readManagementReview",
    params(
        ("id" = String, Path, description = "Management review ID"),
        ("revision" = Option<i32>, Query, description = "Optional revision number to read"),
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID to read its pinned snapshot")
    ),
    responses(
        (status = 200, description = "Management review detail with 8 clause 9.3.2 checklist inputs, decisions, actions and linked records", body = ManagementReviewResponse),
        (status = 400, description = "Invalid management review ID or query parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or reviewer role required", body = ApiError),
        (status = 404, description = "Management review unavailable in this scope", body = ApiError),
        (status = 500, description = "Management review could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ReadRecordQuery>, QueryRejection>,
) -> Result<Json<ManagementReviewResponse>, AppError> {
    let (mut tx, member, reader) = governance_member(&state, &headers).await?;
    let review_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (target_revision, max_revision, scope) =
        resolve_detail_read(&mut tx, &member, reader, PIN_TARGET, review_id, &query).await?;
    let mut review = load_detail(
        &mut tx,
        &member.workspace_id,
        review_id,
        target_revision,
        max_revision,
        scope,
    )
    .await?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut review]);
    Ok(Json(ManagementReviewResponse {
        access: member,
        review,
    }))
}

#[utoipa::path(
    get, path = "/api/management-reviews/{id}/revisions", operation_id = "listManagementReviewRevisions",
    params(
        ("id" = String, Path, description = "Management review ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding revision page"),
        ("revision" = Option<i32>, Query, description = "Optional maximum revision number to include"),
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID to cap revisions at its pinned snapshot")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable revisions, newest first; reviewers see revisions up to their pinned revision", body = ManagementReviewRevisionPage),
        (status = 400, description = "Invalid review ID, revision cursor or scope parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or reviewer role required", body = ApiError),
        (status = 404, description = "Management review unavailable in this scope", body = ApiError),
        (status = 500, description = "Revisions unavailable", body = ApiError)
    )
)]
pub async fn list_revisions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> Result<Json<ManagementReviewRevisionPage>, AppError> {
    let (mut tx, member, reader) = governance_member(&state, &headers).await?;
    let review_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|v| i32::try_from(positive_id(v)?).map_err(|_| invalid()))
        .transpose()?;
    let read_query = query.read_scope();
    let (target_revision, max_rev, scope) =
        resolve_detail_read(&mut tx, &member, reader, PIN_TARGET, review_id, &read_query).await?;
    if matches!(scope, ReadScope::Operator) {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM management_review_revisions
             WHERE workspace_id = $1 AND review_id = $2
               AND ($3::integer IS NULL OR revision = $3)
             LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(review_id)
        .bind(target_revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
    }

    let (audit_link_filter, nc_link_filter, scope_param) = match scope {
        ReadScope::Operator => (String::new(), String::new(), None),
        ReadScope::Reviewer(member) => (
            format!(
                "AND EXISTS (
                    SELECT 1 FROM audit_engagement_internal_audits sel
                    WHERE (sel.workspace_id, sel.audit_id) = (link.workspace_id, link.audit_id)
                      AND {reviewed}
                )",
                reviewed = reviewed_by("sel", "$6"),
            ),
            format!(
                "AND EXISTS (
                    SELECT 1 FROM audit_engagement_nonconformities sel
                    WHERE (sel.workspace_id, sel.nonconformity_id)
                        = (link.workspace_id, link.nonconformity_id)
                      AND {reviewed}
                )",
                reviewed = reviewed_by("sel", "$6"),
            ),
            Some(member.member_id.as_str()),
        ),
        ReadScope::Engagement(engagement_id) => (
            "AND EXISTS (
                SELECT 1 FROM audit_engagement_internal_audits sel
                WHERE (sel.workspace_id, sel.engagement_id, sel.audit_id)
                    = (link.workspace_id, $6, link.audit_id)
            )"
            .to_owned(),
            "AND EXISTS (
                SELECT 1 FROM audit_engagement_nonconformities sel
                WHERE (sel.workspace_id, sel.engagement_id, sel.nonconformity_id)
                    = (link.workspace_id, $6, link.nonconformity_id)
            )"
            .to_owned(),
            Some(engagement_id),
        ),
    };
    let sql = format!(
        "SELECT {fields}
         FROM management_reviews m
         JOIN management_review_revisions r
           ON (r.workspace_id, r.review_id) = (m.workspace_id, m.id)
         WHERE m.workspace_id = $1 AND m.id = $2
           AND ($3::integer IS NULL OR r.revision <= $3)
           AND ($4::integer IS NULL OR r.revision < $4)
         ORDER BY r.revision DESC
         LIMIT $5",
        fields = summary_select(&audit_link_filter, &nc_link_filter),
    );
    let mut revisions_query =
        sqlx::query_as::<_, ManagementReviewSummary>(sqlx::AssertSqlSafe(&sql[..]))
            .bind(&member.workspace_id)
            .bind(review_id)
            .bind(max_rev)
            .bind(before)
            .bind((PAGE_SIZE + 1) as i64);
    if let Some(param) = scope_param {
        revisions_query = revisions_query.bind(param);
    }
    let mut revisions = revisions_query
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
    Ok(Json(ManagementReviewRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/management-reviews/{id}/revisions", operation_id = "appendManagementReviewRevision",
    params(("id" = String, Path, description = "Management review ID")),
    request_body = ReviseManagementReview,
    responses(
        (status = 200, description = "Original revision for an exact retry", body = ManagementReviewResponse),
        (status = 201, description = "New draft revision recorded", body = ManagementReviewResponse),
        (status = 400, description = "Invalid fields or checklist inputs", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Management review or linked record unavailable", body = ApiError),
        (status = 409, description = "Stale revision, review already completed, or request ID reused", body = ApiError),
        (status = 500, description = "Management review revision could not be recorded", body = ApiError)
    )
)]
pub async fn append_revision(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseManagementReview>, JsonRejection>,
) -> Result<(StatusCode, Json<ManagementReviewResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let review_id = positive_id(&id)?;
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
    let normalized = normalize_review(
        &input.title,
        input.review_date,
        &input.attendees,
        &input.inputs,
        &input.decisions,
        input.summary.as_deref(),
        &input.internal_audit_ids,
        &input.nonconformity_ids,
    )?;
    let digest = request_digest(&(&input.expected_revision, &normalized));

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM management_reviews WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let prior = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision, request_digest FROM management_review_revisions
         WHERE workspace_id = $1 AND review_id = $2
           AND revised_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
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
        let (current_rev, current_status) = sqlx::query_as::<_, (i32, ManagementReviewStatus)>(
            "SELECT revision, status FROM management_review_revisions
             WHERE workspace_id = $1 AND review_id = $2
             ORDER BY revision DESC LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(review_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if current_status == ManagementReviewStatus::Completed {
            return Err(conflict(ErrorCode::ManagementReviewCompleted));
        }
        if current_rev != input.expected_revision {
            return Err(conflict(ErrorCode::StaleRevision));
        }
        let next_rev = current_rev
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        validate_references(&mut tx, &member.workspace_id, &normalized).await?;
        insert_revision(
            &mut tx,
            &member.workspace_id,
            review_id,
            next_rev,
            ManagementReviewStatus::Draft,
            &member.member_id,
            &binding.request_id,
            &digest,
            &normalized,
        )
        .await?;
        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "management_review_revised",
            Some(review_id),
        )
        .await?;
        StatusCode::CREATED
    };

    let review = load_detail(
        &mut tx,
        &member.workspace_id,
        review_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ManagementReviewResponse {
            access: member,
            review,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/management-reviews/{id}/complete", operation_id = "completeManagementReview",
    params(("id" = String, Path, description = "Management review ID")),
    request_body = CompleteManagementReview,
    responses(
        (status = 200, description = "Completed management review for an exact retry", body = ManagementReviewResponse),
        (status = 201, description = "Management review marked complete after verifying all 8 clause 9.3.2 inputs", body = ManagementReviewResponse),
        (status = 400, description = "Invalid completion request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Management review unavailable", body = ApiError),
        (status = 409, description = "Required clause 9.3.2 inputs incomplete, attendees missing, stale revision, already completed, or request ID reused", body = ManagementReviewIncompleteError),
        (status = 500, description = "Management review could not be completed", body = ApiError)
    )
)]
pub async fn complete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CompleteManagementReview>, JsonRejection>,
) -> Result<(StatusCode, Json<ManagementReviewResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let review_id = positive_id(&id)?;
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
    let digest = request_digest(&("complete", input.expected_revision));

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM management_reviews WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let prior = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision, request_digest FROM management_review_revisions
         WHERE workspace_id = $1 AND review_id = $2
           AND revised_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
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
        let current = load_detail(
            &mut tx,
            &member.workspace_id,
            review_id,
            None,
            None,
            ReadScope::Operator,
        )
        .await?
        .ok_or_else(not_found)?;
        if current.status == ManagementReviewStatus::Completed {
            return Err(conflict(ErrorCode::ManagementReviewCompleted));
        }
        if current.revision != input.expected_revision {
            return Err(conflict(ErrorCode::StaleRevision));
        }
        // Acceptance 1: every required clause 9.3.2 input must be addressed or N/A with reason.
        let missing = incomplete_input_keys(&current.inputs);
        if !missing.is_empty() {
            let body = ManagementReviewIncompleteError {
                error: ErrorCode::ManagementReviewInputsIncomplete,
                missing_input_keys: missing,
            };
            return Err(AppError::with_payload(
                StatusCode::CONFLICT,
                body.error,
                body,
            ));
        }
        require_done_by_today(&mut tx, current.review_date, ErrorCode::ReviewDateInFuture).await?;
        if current.attendees.is_empty() {
            let body = ManagementReviewIncompleteError {
                error: ErrorCode::ManagementReviewAttendeesRequired,
                missing_input_keys: Vec::new(),
            };
            return Err(AppError::with_payload(
                StatusCode::CONFLICT,
                body.error,
                body,
            ));
        }
        let next_rev = current
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

        let audit_ids = sqlx::query_scalar::<_, i64>(
            "SELECT audit_id FROM management_review_revision_audits
             WHERE workspace_id = $1 AND review_id = $2 AND revision = $3
             ORDER BY audit_id",
        )
        .bind(&member.workspace_id)
        .bind(review_id)
        .bind(current.revision)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let nonconformity_ids = sqlx::query_scalar::<_, i64>(
            "SELECT nonconformity_id FROM management_review_revision_nonconformities
             WHERE workspace_id = $1 AND review_id = $2 AND revision = $3
             ORDER BY nonconformity_id",
        )
        .bind(&member.workspace_id)
        .bind(review_id)
        .bind(current.revision)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let final_snapshot = NormalizedReviewInput {
            title: current.title,
            review_date: current.review_date,
            attendees: current.attendees,
            inputs: current.inputs,
            decisions: current.decisions,
            summary: current.summary,
            internal_audit_ids: audit_ids,
            nonconformity_ids,
        };
        insert_revision(
            &mut tx,
            &member.workspace_id,
            review_id,
            next_rev,
            ManagementReviewStatus::Completed,
            &member.member_id,
            &binding.request_id,
            &digest,
            &final_snapshot,
        )
        .await?;

        cadence::advance_management_review_next_due(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            final_snapshot.review_date,
        )
        .await?;

        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "management_review_completed",
            Some(review_id),
        )
        .await?;
        StatusCode::CREATED
    };

    let review = load_detail(
        &mut tx,
        &member.workspace_id,
        review_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ManagementReviewResponse {
            access: member,
            review,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/management-reviews/{id}/actions", operation_id = "createManagementReviewAction",
    params(("id" = String, Path, description = "Management review ID")),
    request_body = CreateManagementReviewAction,
    responses(
        (status = 200, description = "Original action for an exact retry", body = ManagementReviewResponse),
        (status = 201, description = "Action recorded on the management review", body = ManagementReviewResponse),
        (status = 400, description = "Invalid action fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Management review or owner unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused for another action", body = ApiError),
        (status = 500, description = "Action could not be recorded", body = ApiError)
    )
)]
pub async fn create_action(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateManagementReviewAction>, JsonRejection>,
) -> Result<(StatusCode, Json<ManagementReviewResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let review_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    if !valid_id(&input.owner_member_id) || !valid_date(input.due_on) {
        return Err(invalid());
    }
    let title = text(&input.title, TITLE_MAX)?;
    let description = optional_text(input.description.as_deref(), TEXT_MAX)?;
    let digest = request_digest(&(
        &title,
        description.as_deref(),
        &input.owner_member_id,
        input.due_on,
    ));

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM management_reviews WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let prior = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT request_digest FROM management_review_actions
         WHERE workspace_id = $1 AND review_id = $2
           AND created_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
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
        access::require_admitted_member(
            &mut tx,
            &member.workspace_id,
            &input.owner_member_id,
            &INTERNAL_MEMBERS,
        )
        .await?;
        let rev_request_id = format!("action-create:{}", binding.request_id);
        let next_rev = copy_latest_revision(
            &mut tx,
            &member.workspace_id,
            review_id,
            &member.member_id,
            &rev_request_id,
            &digest,
        )
        .await?;
        let action_id: i64 = sqlx::query_scalar(
            "INSERT INTO management_review_actions (
                 workspace_id, review_id, created_in_revision, title, description,
                 owner_member_id, due_on, status, created_by_member_id, request_id, request_digest
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8, $9, $10)
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(review_id)
        .bind(next_rev)
        .bind(&title)
        .bind(description.as_deref())
        .bind(&input.owner_member_id)
        .bind(input.due_on)
        .bind(&member.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        notices::became_owner(
            &mut tx,
            Change {
                workspace: &member.workspace_id,
                actor: Some(&member.member_id),
                kind: "management_review_action",
                id: &action_id.to_string(),
                title: &title,
                link: &format!("/audits/internal?review={review_id}&tab=decisions"),
            },
            &input.owner_member_id,
            MANAGE_PROGRAM,
        )
        .await
        .map_err(errors::database_unavailable)?;
        StatusCode::CREATED
    };

    let review = load_detail(
        &mut tx,
        &member.workspace_id,
        review_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ManagementReviewResponse {
            access: member,
            review,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/management-reviews/{id}/actions/{actionId}/complete", operation_id = "completeManagementReviewAction",
    params(
        ("id" = String, Path, description = "Management review ID"),
        ("actionId" = String, Path, description = "Management review action ID")
    ),
    request_body = CompleteManagementReviewAction,
    responses(
        (status = 200, description = "Action marked complete (idempotent)", body = ManagementReviewResponse),
        (status = 400, description = "Invalid IDs or request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Management review or action unavailable in this workspace", body = ApiError),
        (status = 500, description = "Action could not be completed", body = ApiError)
    )
)]
pub async fn complete_action(
    State(state): State<AppState>,
    Path((id, action_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CompleteManagementReviewAction>, JsonRejection>,
) -> Result<Json<ManagementReviewResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let review_id = positive_id(&id)?;
    let action_id = positive_id(&action_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM management_reviews WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let current_status = sqlx::query_scalar::<_, ReviewActionStatus>(
        "SELECT status FROM management_review_actions
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(review_id)
    .bind(action_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_status != ReviewActionStatus::Completed {
        let rev_request_id = format!("action-complete:{action_id}");
        let digest = request_digest(&("action-complete", action_id));
        let next_rev = copy_latest_revision(
            &mut tx,
            &member.workspace_id,
            review_id,
            &member.member_id,
            &rev_request_id,
            &digest,
        )
        .await?;
        sqlx::query(
            "UPDATE management_review_actions
             SET status = 'completed',
                 completed_by_member_id = $4,
                 completed_at = statement_timestamp(),
                 completed_in_revision = $5
             WHERE workspace_id = $1 AND review_id = $2 AND id = $3",
        )
        .bind(&member.workspace_id)
        .bind(review_id)
        .bind(action_id)
        .bind(&member.member_id)
        .bind(next_rev)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    let review = load_detail(
        &mut tx,
        &member.workspace_id,
        review_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ManagementReviewResponse {
        access: member,
        review,
    }))
}
