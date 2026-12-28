//! Nonconformities and corrective actions (ISO/IEC 27001:2022 clause 10.2), reusing the IAN-101
//! remediation task model and its 30/30/90/180-day severity defaults. Closure strictly requires
//! an effectiveness review recorded by someone other than the corrective action's owner.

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
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    PinTarget, ReadRecordQuery, ReadScope, Reader, RevisionQuery, WriteBinding, record_event,
    request_digest, require_done_by_today, resolve_detail_read, reviewed_by, today_utc, valid_date,
    valid_opt_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    audit_engagement::team_open,
    capabilities::Capability,
    control_register::{
        LATEST_CONTROL_REVISION, PAGE_SIZE, date_overdue,
        handover::{self, HandedOver, HandoverNote},
    },
    errors::{self, conflict, invalid, invalid_code, not_found},
    evidence_documents::{NamesDocuments, names_as_seen_by, require_nameable},
    limits::{TEXT_MAX, TITLE_MAX},
    notices::{self, Change},
    people::{self, NamesPeople, PersonRef, person_json},
    remediation_tasks::{
        REMEDIATION_OWNERS, Severity,
        constants::{
            REMEDIATION_DUE_DAYS_CRITICAL, REMEDIATION_DUE_DAYS_HIGH, REMEDIATION_DUE_DAYS_LOW,
            REMEDIATION_DUE_DAYS_MEDIUM,
        },
        store::{
            NonconformityTaskInput, close_nonconformity_task, open_nonconformity,
            update_nonconformity_task,
        },
        valid_check,
    },
    route_guard::wrong_role_error,
    valid_id,
    validation::{optional_text, positive_id, text},
    workspace_periods::{self, WorkspacePeriods},
};

const ONE_NC_PER_ENGAGEMENT_FEEDBACK: &str = "nonconformities_one_per_engagement_feedback";

const PIN_TARGET: PinTarget = PinTarget {
    table: "audit_engagement_nonconformities",
    id_column: "nonconformity_id",
    rev_column: "nonconformity_revision",
    read_event_kind: "audit_nonconformity_read",
};

#[derive(Clone, Copy, PartialEq)]
enum NonconformityActor {
    ProgramManager,
    AssignedOwner,
    Reviewer,
}

fn nonconformity_actor(member: &Member) -> Result<NonconformityActor, AppError> {
    if member.reach(Capability::ProgramManagement).is_some() {
        Ok(NonconformityActor::ProgramManager)
    } else if member.reach(Capability::Contribution).is_some() {
        Ok(NonconformityActor::AssignedOwner)
    } else if member.is_reviewer() {
        Ok(NonconformityActor::Reviewer)
    } else {
        Err(wrong_role_error())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum NonconformitySourceKind {
    InternalAudit,
    ExternalAudit,
    Incident,
    FailedCheck,
    Review,
}

impl NonconformitySourceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::InternalAudit => "internal_audit",
            Self::ExternalAudit => "external_audit",
            Self::Incident => "incident",
            Self::FailedCheck => "failed_check",
            Self::Review => "review",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum NonconformityStatus {
    Open,
    ActionCompleted,
    Closed,
}

impl NonconformityStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ActionCompleted => "action_completed",
            Self::Closed => "closed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum EffectivenessOutcome {
    Effective,
    NotEffective,
}

impl EffectivenessOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Effective => "effective",
            Self::NotEffective => "not_effective",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectivenessEvidenceDocument {
    pub document_id: String,
    pub version: i32,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub title: Option<String>,
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectivenessReview {
    pub id: String,
    pub nonconformity_id: String,
    pub nonconformity_revision: i32,
    pub reviewed_owner_member_id: String,
    #[sqlx(json)]
    pub reviewed_owner: PersonRef,
    pub reviewer_member_id: String,
    #[sqlx(json)]
    pub reviewer: PersonRef,
    pub reviewed_on: NaiveDate,
    pub outcome: EffectivenessOutcome,
    pub notes: String,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub evidence_document: Option<EffectivenessEvidenceDocument>,
    pub recorded_at: DateTime<Utc>,
}

impl NamesPeople for EffectivenessReview {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.reviewed_owner, &mut self.reviewer]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InternalAuditSource {
    pub audit_id: String,
    pub audit_title: String,
    #[schema(required = true)]
    pub finding_id: Option<String>,
    #[schema(required = true)]
    pub finding_title: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EngagementItemSelection {
    #[serde(rename_all = "camelCase")]
    Check {
        check_id: String,
        evidence_revision_digest: String,
    },
    #[serde(rename_all = "camelCase")]
    Report {
        finding_id: String,
        report_id: String,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementExceptionSource {
    pub engagement_id: String,
    pub engagement_title: String,
    pub feedback_id: String,
    #[schema(required = true)]
    pub selection: Option<EngagementItemSelection>,
    pub auditor: PersonRef,
    pub recorded_at: DateTime<Utc>,
    #[schema(required = true)]
    pub rationale: Option<String>,
}

impl NamesPeople for EngagementExceptionSource {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.auditor]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformityCheckSource {
    pub check_id: String,
    pub title: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagementReviewSource {
    pub review_id: String,
    pub title: String,
    pub review_date: NaiveDate,
}

#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformitySummary {
    pub id: String,
    pub revision: i32,
    #[schema(required = true)]
    pub remediation_task_id: Option<String>,
    pub source_kind: NonconformitySourceKind,
    pub discovered_on: NaiveDate,
    pub title: String,
    pub description: String,
    #[schema(required = true)]
    pub correction: Option<String>,
    #[schema(required = true)]
    pub root_cause: Option<String>,
    #[schema(required = true)]
    pub corrective_action: Option<String>,
    pub severity: Severity,
    pub owner_member_id: String,
    #[sqlx(json)]
    pub owner: PersonRef,
    pub default_due_on: NaiveDate,
    pub due_on: NaiveDate,
    #[schema(required = true)]
    pub due_reason: Option<String>,
    pub overdue: bool,
    pub status: NonconformityStatus,
    #[schema(required = true)]
    pub control_id: Option<String>,
    #[schema(required = true)]
    pub control_title: Option<String>,
    #[schema(required = true)]
    pub internal_audit_id: Option<String>,
    #[schema(required = true)]
    pub internal_audit_finding_id: Option<String>,
    #[schema(required = true)]
    pub audit_engagement_id: Option<String>,
    #[schema(required = true)]
    pub audit_feedback_id: Option<String>,
    #[schema(required = true)]
    pub check_id: Option<String>,
    #[schema(required = true)]
    pub management_review_id: Option<String>,
    pub revised_by_member_id: String,
    #[sqlx(json)]
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub created_by_member_id: String,
    pub created_at: DateTime<Utc>,
    pub effectiveness_reviews_count: i64,
}

impl NamesPeople for NonconformitySummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner, &mut self.revised_by]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformityDetail {
    pub id: String,
    pub revision: i32,
    pub revision_count: i64,
    #[schema(required = true)]
    pub remediation_task_id: Option<String>,
    pub source_kind: NonconformitySourceKind,
    pub discovered_on: NaiveDate,
    pub title: String,
    pub description: String,
    #[schema(required = true)]
    pub correction: Option<String>,
    #[schema(required = true)]
    pub root_cause: Option<String>,
    #[schema(required = true)]
    pub corrective_action: Option<String>,
    pub severity: Severity,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub default_due_on: NaiveDate,
    pub due_on: NaiveDate,
    #[schema(required = true)]
    pub due_reason: Option<String>,
    pub overdue: bool,
    pub status: NonconformityStatus,
    #[schema(required = true)]
    pub control_id: Option<String>,
    #[schema(required = true)]
    pub control_title: Option<String>,
    #[schema(required = true)]
    pub internal_audit_source: Option<InternalAuditSource>,
    #[schema(required = true)]
    pub engagement_source: Option<EngagementExceptionSource>,
    #[schema(required = true)]
    pub check_source: Option<NonconformityCheckSource>,
    #[schema(required = true)]
    pub management_review_source: Option<ManagementReviewSource>,
    pub revised_by_member_id: String,
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub created_by_member_id: String,
    pub created_at: DateTime<Utc>,
    pub effectiveness_reviews: Vec<EffectivenessReview>,
}

impl NamesDocuments for NonconformityDetail {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.effectiveness_reviews
            .iter_mut()
            .filter_map(|review| review.evidence_document.as_mut())
            .map(|document| &mut document.title)
            .collect()
    }
}

impl NamesPeople for NonconformityDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.revised_by];
        if let Some(src) = &mut self.engagement_source {
            people.extend(src.people());
        }
        for review in &mut self.effectiveness_reviews {
            people.extend(review.people());
        }
        people
    }
}

/// Pinned nonconformity snapshot returned inside an audit engagement or handoff package.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedNonconformity {
    pub id: String,
    pub revision: i32,
    pub source_kind: NonconformitySourceKind,
    pub discovered_on: NaiveDate,
    pub title: String,
    pub description: String,
    #[schema(required = true)]
    pub correction: Option<String>,
    #[schema(required = true)]
    pub root_cause: Option<String>,
    #[schema(required = true)]
    pub corrective_action: Option<String>,
    pub severity: Severity,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub due_on: NaiveDate,
    #[schema(required = true)]
    pub due_reason: Option<String>,
    pub status: NonconformityStatus,
    #[schema(required = true)]
    pub control_id: Option<String>,
    #[schema(required = true)]
    pub control_title: Option<String>,
    #[schema(required = true)]
    pub internal_audit_source: Option<InternalAuditSource>,
    #[schema(required = true)]
    pub engagement_source: Option<EngagementExceptionSource>,
    #[schema(required = true)]
    pub check_source: Option<NonconformityCheckSource>,
    #[schema(required = true)]
    pub management_review_source: Option<ManagementReviewSource>,
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
    pub effectiveness_reviews: Vec<EffectivenessReview>,
}

impl NamesPeople for SelectedNonconformity {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.revised_by];
        if let Some(src) = &mut self.engagement_source {
            people.extend(src.people());
        }
        for review in &mut self.effectiveness_reviews {
            people.extend(review.people());
        }
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformityPage {
    pub access: Member,
    pub nonconformities: Vec<NonconformitySummary>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformityResponse {
    pub access: Member,
    pub nonconformity: NonconformityDetail,
    /// Null while nobody has reported the action done, and in a shared or an earlier revision.
    #[schema(required = true)]
    pub reported_done: Option<ReportedDone>,
}

/// Who stood behind a corrective action when it was last reported done. Neither of them can review
/// its effectiveness, also after a handover.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct ReportedDone {
    /// Whoever saved it as done.
    pub by: PersonRef,
    /// Its owner until then, also where the same save gave it to somebody else.
    pub owner: PersonRef,
}

impl ReportedDone {
    fn names(&self, member_id: &str) -> bool {
        self.by.id == member_id || self.owner.id == member_id
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformityRevisionPage {
    pub access: Member,
    pub revisions: Vec<NonconformityRevision>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// A nonconformity as one of its revisions recorded it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NonconformityRevision {
    #[serde(flatten)]
    pub summary: NonconformitySummary,
    /// Why the corrective action was handed to its new owner, on the revision a member handover
    /// wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub handover: Option<HandoverNote>,
}

impl NamesPeople for NonconformityRevision {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.summary.people()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListNonconformitiesQuery {
    pub before: Option<String>,
    pub status: Option<NonconformityStatus>,
    pub source_kind: Option<NonconformitySourceKind>,
    pub engagement_id: Option<String>,
    pub audit_engagement_id: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateNonconformity {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub source_kind: NonconformitySourceKind,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub correction: Option<String>,
    #[serde(default)]
    pub root_cause: Option<String>,
    #[serde(default)]
    pub corrective_action: Option<String>,
    pub severity: Severity,
    pub owner_member_id: String,
    #[serde(default)]
    pub discovered_on: Option<NaiveDate>,
    #[serde(default)]
    pub due_on: Option<NaiveDate>,
    #[serde(default)]
    pub due_reason: Option<String>,
    #[serde(default)]
    pub control_id: Option<String>,
    #[serde(default)]
    pub internal_audit_id: Option<String>,
    #[serde(default)]
    pub internal_audit_finding_id: Option<String>,
    #[serde(default)]
    pub audit_engagement_id: Option<String>,
    #[serde(default)]
    pub audit_feedback_id: Option<String>,
    #[serde(default)]
    pub check_id: Option<String>,
    #[serde(default)]
    pub management_review_id: Option<String>,
}

/// Request body for turning an auditor's "exception noted" engagement disposition into a
/// nonconformity (Acceptance 4).
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateFromEngagementFeedback {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub correction: Option<String>,
    #[serde(default)]
    pub root_cause: Option<String>,
    #[serde(default)]
    pub corrective_action: Option<String>,
    pub severity: Severity,
    pub owner_member_id: String,
    #[serde(default)]
    pub due_on: Option<NaiveDate>,
    #[serde(default)]
    pub due_reason: Option<String>,
    #[serde(default)]
    pub control_id: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseNonconformity {
    pub expected_revision: i32,
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub correction: Option<String>,
    #[serde(default)]
    pub root_cause: Option<String>,
    #[serde(default)]
    pub corrective_action: Option<String>,
    pub owner_member_id: String,
    pub due_on: NaiveDate,
    #[serde(default)]
    pub due_reason: Option<String>,
    #[serde(default)]
    pub control_id: Option<String>,
    pub status: NonconformityStatus,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordEffectivenessReview {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// The revision the reviewer read; a review of a corrective action that was revised since is refused.
    #[schema(required = true, value_type = i32, minimum = 1)]
    #[serde(default)]
    pub expected_revision: Option<i32>,
    pub reviewed_on: NaiveDate,
    pub outcome: EffectivenessOutcome,
    pub notes: String,
    #[serde(default)]
    pub evidence_document_id: Option<String>,
    #[serde(default)]
    pub evidence_document_version: Option<i32>,
}

#[derive(Serialize)]
struct NormalizedCreate {
    source_kind: NonconformitySourceKind,
    title: String,
    description: String,
    correction: Option<String>,
    root_cause: Option<String>,
    corrective_action: Option<String>,
    severity: Severity,
    owner_member_id: String,
    discovered_on: NaiveDate,
    default_due_on: NaiveDate,
    due_on: NaiveDate,
    due_reason: Option<String>,
    control_id: Option<i64>,
    internal_audit_id: Option<i64>,
    internal_audit_finding_id: Option<i64>,
    audit_engagement_id: Option<String>,
    audit_feedback_id: Option<i64>,
    check_id: Option<String>,
    management_review_id: Option<i64>,
}

fn compute_due_terms(
    severity: Severity,
    discovered_on: NaiveDate,
    due_on: Option<NaiveDate>,
    due_reason: Option<String>,
    periods: &WorkspacePeriods,
) -> Result<(NaiveDate, NaiveDate, Option<String>), AppError> {
    if !valid_date(discovered_on) {
        return Err(invalid());
    }
    let default_due_on = severity
        .default_due_on_date(discovered_on, periods)
        .filter(|date| valid_date(*date))
        .ok_or_else(invalid)?;
    let chosen_due = chosen_due_on(default_due_on, due_on, due_reason.as_deref())?;
    Ok((default_due_on, chosen_due, due_reason))
}

/// The chosen due date, or the default. A date other than the default needs a reason.
fn chosen_due_on(
    default_due_on: NaiveDate,
    due_on: Option<NaiveDate>,
    due_reason: Option<&str>,
) -> Result<NaiveDate, AppError> {
    if !valid_opt_date(due_on) {
        return Err(invalid());
    }
    let chosen_due = due_on.unwrap_or(default_due_on);
    if chosen_due != default_due_on && due_reason.is_none() {
        return Err(errors::invalid_code(ErrorCode::DueReasonRequired));
    }
    Ok(chosen_due)
}

/// `default_day` is the day of discovery of an input that names none.
fn normalize_create_input(
    input: &CreateNonconformity,
    default_day: NaiveDate,
    periods: &WorkspacePeriods,
) -> Result<NormalizedCreate, AppError> {
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let title = text(&input.title, TITLE_MAX)?;
    let description = text(&input.description, TEXT_MAX)?;
    let correction = optional_text(input.correction.as_deref(), TEXT_MAX)?;
    let root_cause = optional_text(input.root_cause.as_deref(), TEXT_MAX)?;
    let corrective_action = optional_text(input.corrective_action.as_deref(), TEXT_MAX)?;
    let due_reason = optional_text(input.due_reason.as_deref(), TEXT_MAX)?;
    let discovered_on = input.discovered_on.unwrap_or(default_day);
    let (default_due_on, due_on, due_reason) = compute_due_terms(
        input.severity,
        discovered_on,
        input.due_on,
        due_reason,
        periods,
    )?;

    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let internal_audit_id = input
        .internal_audit_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let internal_audit_finding_id = input
        .internal_audit_finding_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let audit_engagement_id = match input.audit_engagement_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) if valid_id(id) => Some(id.to_owned()),
        Some(_) => return Err(invalid()),
    };
    let audit_feedback_id = input
        .audit_feedback_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let check_id = match input.check_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) if valid_check(id) => Some(id.to_owned()),
        Some(_) => return Err(invalid()),
    };
    let management_review_id = input
        .management_review_id
        .as_deref()
        .map(positive_id)
        .transpose()?;

    if internal_audit_finding_id.is_some() && internal_audit_id.is_none() {
        return Err(invalid());
    }
    if internal_audit_id.is_some() && input.source_kind != NonconformitySourceKind::InternalAudit {
        return Err(invalid());
    }
    if audit_engagement_id.is_some() != audit_feedback_id.is_some() {
        return Err(invalid());
    }
    if audit_engagement_id.is_some() && input.source_kind != NonconformitySourceKind::ExternalAudit
    {
        return Err(invalid());
    }
    if check_id.is_some() && input.source_kind != NonconformitySourceKind::FailedCheck {
        return Err(invalid());
    }
    if management_review_id.is_some() && input.source_kind != NonconformitySourceKind::Review {
        return Err(invalid());
    }

    Ok(NormalizedCreate {
        source_kind: input.source_kind,
        title,
        description,
        correction,
        root_cause,
        corrective_action,
        severity: input.severity,
        owner_member_id: input.owner_member_id.clone(),
        discovered_on,
        default_due_on,
        due_on,
        due_reason,
        control_id,
        internal_audit_id,
        internal_audit_finding_id,
        audit_engagement_id,
        audit_feedback_id,
        check_id,
        management_review_id,
    })
}

async fn validate_create_references(
    connection: &mut PgConnection,
    workspace_id: &str,
    input: &NormalizedCreate,
) -> Result<(), AppError> {
    access::require_admitted_member(
        connection,
        workspace_id,
        &input.owner_member_id,
        &REMEDIATION_OWNERS,
    )
    .await?;

    if let Some(cid) = input.control_id {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM program_controls WHERE workspace_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(workspace_id)
        .bind(cid)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
    }
    if let Some(audit_id) = input.internal_audit_id {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM internal_audits WHERE workspace_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(workspace_id)
        .bind(audit_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
        if let Some(finding_id) = input.internal_audit_finding_id {
            let finding_exists = sqlx::query_scalar::<_, bool>(
                "SELECT true FROM internal_audit_findings
                 WHERE workspace_id = $1 AND audit_id = $2 AND id = $3 FOR SHARE",
            )
            .bind(workspace_id)
            .bind(audit_id)
            .bind(finding_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            if finding_exists.is_none() {
                return Err(not_found());
            }
        }
    }
    if let (Some(engagement_id), Some(feedback_id)) = (
        input.audit_engagement_id.as_deref(),
        input.audit_feedback_id,
    ) {
        let row = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT kind::text, disposition::text FROM audit_engagement_feedback
             WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3 FOR SHARE",
        )
        .bind(workspace_id)
        .bind(engagement_id)
        .bind(feedback_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
        if row.0 != "disposition" || row.1.as_deref() != Some("exception_noted") {
            return Err(conflict(ErrorCode::DispositionNotExceptionNoted));
        }
        let already = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM nonconformities
             WHERE workspace_id = $1 AND audit_engagement_id = $2 AND audit_feedback_id = $3",
        )
        .bind(workspace_id)
        .bind(engagement_id)
        .bind(feedback_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if already.is_some() {
            return Err(conflict(ErrorCode::NonconformityAlreadyExists));
        }
    }
    if let Some(check_id) = input.check_id.as_deref() {
        let tombstoned = sqlx::query_scalar::<_, bool>(
            "SELECT tombstoned_at IS NOT NULL FROM checks
             WHERE workspace_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(workspace_id)
        .bind(check_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        match tombstoned {
            None => return Err(not_found()),
            Some(true) => return Err(conflict(ErrorCode::EvidenceTombstoned)),
            Some(false) => {}
        }
    }
    if let Some(review_id) = input.management_review_id {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM management_reviews WHERE workspace_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(workspace_id)
        .bind(review_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
    }
    Ok(())
}

async fn create_atomic(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    request_id: &str,
    normalized: &NormalizedCreate,
) -> Result<(StatusCode, NonconformityDetail), AppError> {
    let digest = request_digest(normalized);

    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('nonconformity-create'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    let existing = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest FROM nonconformities
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (status, nc_id) = if let Some((id, stored_digest)) = existing {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, id)
    } else {
        validate_create_references(tx, &member.workspace_id, normalized).await?;
        let nc_id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO nonconformities (
                 workspace_id, source_kind, internal_audit_id, internal_audit_finding_id,
                 audit_engagement_id, audit_feedback_id, check_id, management_review_id,
                 discovered_on, created_by_member_id, request_id, request_digest
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(normalized.source_kind.as_str())
        .bind(normalized.internal_audit_id)
        .bind(normalized.internal_audit_finding_id)
        .bind(normalized.audit_engagement_id.as_deref())
        .bind(normalized.audit_feedback_id)
        .bind(normalized.check_id.as_deref())
        .bind(normalized.management_review_id)
        .bind(normalized.discovered_on)
        .bind(&member.member_id)
        .bind(request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(db)
                if db.constraint() == Some(ONE_NC_PER_ENGAGEMENT_FEEDBACK) =>
            {
                conflict(ErrorCode::NonconformityAlreadyExists)
            }
            _ => errors::database_input(error),
        })?;

        sqlx::query(
            "INSERT INTO nonconformity_revisions (
                 workspace_id, nonconformity_id, revision, title, description,
                 correction, root_cause, corrective_action, severity, owner_member_id,
                 due_on, due_reason, status, control_id,
                 revised_by_member_id, request_id, request_digest
             )
             VALUES (
                 $1, $2, 1, $3, $4,
                 $5, $6, $7, $8, $9,
                 $10, $11, 'open', $12,
                 $13, $14, $15
             )",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .bind(&normalized.title)
        .bind(&normalized.description)
        .bind(normalized.correction.as_deref())
        .bind(normalized.root_cause.as_deref())
        .bind(normalized.corrective_action.as_deref())
        .bind(normalized.severity)
        .bind(&normalized.owner_member_id)
        .bind(normalized.due_on)
        .bind(normalized.due_reason.as_deref())
        .bind(normalized.control_id)
        .bind(&member.member_id)
        .bind(request_id)
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await
        .map_err(errors::database_input)?;

        let task_id = open_nonconformity(
            tx,
            member,
            NonconformityTaskInput {
                nonconformity_id: nc_id,
                owner_member_id: &normalized.owner_member_id,
                severity: normalized.severity,
                default_due_on: normalized.default_due_on,
                due_on: normalized.due_on,
                due_reason: normalized.due_reason.as_deref(),
            },
        )
        .await
        .map_err(errors::database_input)?;

        sqlx::query(
            "UPDATE nonconformities SET remediation_task_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .bind(task_id)
        .execute(&mut **tx)
        .await
        .map_err(errors::database_input)?;

        record_event(
            tx,
            &member.workspace_id,
            &member.member_id,
            "nonconformity_created",
            Some(nc_id),
        )
        .await?;
        tell_owner(
            tx,
            member,
            nc_id,
            &normalized.title,
            &normalized.owner_member_id,
        )
        .await?;
        (StatusCode::CREATED, nc_id)
    };

    let mut detail = load_detail(
        tx,
        &member.workspace_id,
        nc_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    names_as_seen_by(member, [&mut detail]);
    Ok((status, detail))
}

/// Tells the member who has to correct the nonconformity.
async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    title: &str,
    owner: &str,
) -> Result<(), AppError> {
    notices::assigned(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "nonconformity",
            id: &id.to_string(),
            title,
            link: &format!("/corrective-actions?nonconformity={id}"),
        },
        owner,
    )
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct FeedbackConversionRow {
    kind: String,
    disposition: Option<String>,
    message: Option<String>,
    recorded_at: DateTime<Utc>,
    default_title: Option<String>,
}

/// Turns an auditor's "exception noted" disposition on an engagement item into a nonconformity
/// linked back to `(engagement_id, feedback_id)` (Acceptance 4).
pub async fn create_from_engagement_feedback(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement_id: &str,
    feedback_id: i64,
    input: CreateFromEngagementFeedback,
) -> Result<(StatusCode, NonconformityDetail), AppError> {
    if !valid_id(engagement_id) || !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(member)?;

    let row = sqlx::query_as::<_, FeedbackConversionRow>(
        "SELECT f.kind::text AS kind,
                f.disposition::text AS disposition,
                f.message,
                f.recorded_at,
                COALESCE(c.title, ef.title, soa.title, snap.title, f.check_id, f.finding_id)
                    AS default_title
         FROM audit_engagement_feedback f
         LEFT JOIN checks c
           ON (c.workspace_id, c.id) = (f.workspace_id, f.check_id)
         LEFT JOIN external_findings ef
           ON (ef.workspace_id, ef.id) = (f.workspace_id, f.finding_id)
         LEFT JOIN iso27001_soa_versions soa
           ON (soa.workspace_id, soa.id) = (f.workspace_id, f.iso27001_soa_version_id)
         LEFT JOIN program_risk_assessment_snapshots snap
           ON (snap.workspace_id, snap.id) = (f.workspace_id, f.risk_snapshot_id)
         WHERE f.workspace_id = $1 AND f.engagement_id = $2 AND f.id = $3
         FOR SHARE OF f",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(feedback_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if row.kind != "disposition" || row.disposition.as_deref() != Some("exception_noted") {
        return Err(conflict(ErrorCode::DispositionNotExceptionNoted));
    }

    let title_raw = match optional_text(input.title.as_deref(), TITLE_MAX)? {
        Some(custom) => custom,
        None => {
            let base = row
                .default_title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Auditor exception noted");
            let candidate = format!("Exception noted: {base}");
            candidate.chars().take(TITLE_MAX).collect()
        }
    };
    let description_raw = match optional_text(input.description.as_deref(), TEXT_MAX)? {
        Some(custom) => custom,
        None => row
            .message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Raised from auditor exception noted disposition.")
            .chars()
            .take(TEXT_MAX)
            .collect(),
    };
    let correction = optional_text(input.correction.as_deref(), TEXT_MAX)?;
    let root_cause = optional_text(input.root_cause.as_deref(), TEXT_MAX)?;
    let corrective_action = optional_text(input.corrective_action.as_deref(), TEXT_MAX)?;
    let due_reason = optional_text(input.due_reason.as_deref(), TEXT_MAX)?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let discovered_on = row.recorded_at.date_naive();
    let periods = workspace_periods::read(tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let (default_due_on, due_on, due_reason) = compute_due_terms(
        input.severity,
        discovered_on,
        input.due_on,
        due_reason,
        &periods,
    )?;

    let normalized = NormalizedCreate {
        source_kind: NonconformitySourceKind::ExternalAudit,
        title: text(&title_raw, TITLE_MAX)?,
        description: text(&description_raw, TEXT_MAX)?,
        correction,
        root_cause,
        corrective_action,
        severity: input.severity,
        owner_member_id: input.owner_member_id,
        discovered_on,
        default_due_on,
        due_on,
        due_reason,
        control_id,
        internal_audit_id: None,
        internal_audit_finding_id: None,
        audit_engagement_id: Some(engagement_id.to_owned()),
        audit_feedback_id: Some(feedback_id),
        check_id: None,
        management_review_id: None,
    };
    create_atomic(tx, member, &binding.request_id, &normalized).await
}

fn summary_select(reviews_filter: &str) -> String {
    format!(
        "r.nonconformity_id::text AS id,
         r.revision,
         nc.remediation_task_id::text AS remediation_task_id,
         nc.source_kind,
         nc.discovered_on,
         r.title,
         r.description,
         r.correction,
         r.root_cause,
         r.corrective_action,
         r.severity,
         r.owner_member_id,
         {owner} AS owner,
         COALESCE(rt.default_due_on, (nc.discovered_on + CASE r.severity
             WHEN 'critical' THEN {REMEDIATION_DUE_DAYS_CRITICAL}
             WHEN 'high' THEN {REMEDIATION_DUE_DAYS_HIGH}
             WHEN 'medium' THEN {REMEDIATION_DUE_DAYS_MEDIUM}
             ELSE {REMEDIATION_DUE_DAYS_LOW} END)) AS default_due_on,
         r.due_on,
         r.due_reason,
         (r.status <> 'closed' AND {overdue}) AS overdue,
         r.status,
         r.control_id::text AS control_id,
         CASE WHEN r.control_id IS NOT NULL THEN (
             SELECT COALESCE(latest.definition->>'title', c.title)
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE (c.workspace_id, c.id) = (r.workspace_id, r.control_id)
         ) END AS control_title,
         nc.internal_audit_id::text AS internal_audit_id,
         nc.internal_audit_finding_id::text AS internal_audit_finding_id,
         nc.audit_engagement_id,
         nc.audit_feedback_id::text AS audit_feedback_id,
         nc.check_id,
         nc.management_review_id::text AS management_review_id,
         r.revised_by_member_id,
         {revised_by} AS revised_by,
         r.revised_at,
         nc.created_by_member_id,
         nc.created_at,
         (SELECT count(*) FROM nonconformity_effectiveness_reviews er
          WHERE (er.workspace_id, er.nonconformity_id) = (r.workspace_id, r.nonconformity_id)
            {reviews_filter}) AS effectiveness_reviews_count",
        owner = person_json("r.workspace_id", "r.owner_member_id"),
        overdue = date_overdue("r.due_on"),
        revised_by = person_json("r.workspace_id", "r.revised_by_member_id"),
    )
}

async fn load_effectiveness_reviews(
    connection: &mut PgConnection,
    workspace_id: &str,
    nonconformity_id: i64,
    max_revision: Option<i32>,
    scope: ReadScope<'_>,
) -> Result<Vec<EffectivenessReview>, AppError> {
    let (doc_filter, scope_param) = match scope {
        ReadScope::Operator => (String::new(), None),
        ReadScope::Reviewer(member) => (
            format!(
                "AND EXISTS (
                    SELECT 1 FROM audit_engagement_document_versions pinned
                    JOIN audit_engagements engagement
                      ON (engagement.workspace_id, engagement.id)
                       = (pinned.workspace_id, pinned.engagement_id)
                    JOIN audit_engagement_reviewers reviewer
                      ON (reviewer.workspace_id, reviewer.engagement_id)
                       = (engagement.workspace_id, engagement.id)
                    WHERE (pinned.workspace_id, pinned.document_id, pinned.document_version)
                        = (er.workspace_id, er.evidence_document_id, er.evidence_document_version)
                      AND pinned.withdrawn_at IS NULL
                      AND {open}
                      AND reviewer.member_id = $4
                      AND reviewer.removed_at IS NULL
                      AND (
                          NOT ('document_versions' = ANY(engagement.restricted_export_classes)
                               OR pinned.redaction_id IS NOT NULL)
                          OR EXISTS (
                              SELECT 1 FROM evidence_redactions red
                              WHERE red.workspace_id = pinned.workspace_id
                                AND red.target_kind = 'document_version'
                                AND red.document_id = pinned.document_id
                                AND red.document_version = pinned.document_version
                                AND red.tombstoned_at IS NULL
                                AND (pinned.redaction_id IS NULL OR red.id = pinned.redaction_id)
                          )
                      )
                )",
                open = team_open!(engagement),
            ),
            Some(member.member_id.as_str()),
        ),
        ReadScope::Engagement(engagement_id) => (
            "AND EXISTS (
                SELECT 1 FROM audit_engagement_document_versions pinned
                JOIN audit_engagements engagement
                  ON (engagement.workspace_id, engagement.id)
                   = (pinned.workspace_id, pinned.engagement_id)
                WHERE (pinned.workspace_id, pinned.document_id, pinned.document_version)
                    = (er.workspace_id, er.evidence_document_id, er.evidence_document_version)
                  AND pinned.engagement_id = $4
                  AND pinned.withdrawn_at IS NULL
                  AND (
                      NOT ('document_versions' = ANY(engagement.restricted_export_classes)
                           OR pinned.redaction_id IS NOT NULL)
                      OR EXISTS (
                          SELECT 1 FROM evidence_redactions red
                          WHERE red.workspace_id = pinned.workspace_id
                            AND red.target_kind = 'document_version'
                            AND red.document_id = pinned.document_id
                            AND red.document_version = pinned.document_version
                            AND red.tombstoned_at IS NULL
                            AND (pinned.redaction_id IS NULL OR red.id = pinned.redaction_id)
                      )
                  )
            )"
            .to_owned(),
            Some(engagement_id),
        ),
    };
    let sql = format!(
        "SELECT er.id::text AS id,
                er.nonconformity_id::text AS nonconformity_id,
                er.nonconformity_revision,
                er.reviewed_owner_member_id,
                {reviewed_owner} AS reviewed_owner,
                er.reviewer_member_id,
                {reviewer} AS reviewer,
                er.reviewed_on,
                er.outcome,
                er.notes,
                CASE WHEN er.evidence_document_id IS NOT NULL THEN (
                    SELECT jsonb_build_object(
                        'documentId', doc.id::text,
                        'version', er.evidence_document_version,
                        'title', doc.title
                    )
                    FROM evidence_documents doc
                    WHERE (doc.workspace_id, doc.id) = (er.workspace_id, er.evidence_document_id)
                      {doc_filter}
                ) END AS evidence_document,
                er.recorded_at
         FROM nonconformity_effectiveness_reviews er
         WHERE er.workspace_id = $1 AND er.nonconformity_id = $2
           AND ($3::integer IS NULL OR er.nonconformity_revision <= $3)
         ORDER BY er.id",
        reviewed_owner = person_json("er.workspace_id", "er.reviewed_owner_member_id"),
        reviewer = person_json("er.workspace_id", "er.reviewer_member_id"),
    );
    let mut query = sqlx::query_as::<_, EffectivenessReview>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace_id)
        .bind(nonconformity_id)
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
struct EngagementSourceRow {
    engagement_id: String,
    engagement_title: String,
    feedback_id: String,
    #[sqlx(json(nullable))]
    selection: Option<EngagementItemSelection>,
    #[sqlx(json)]
    auditor: PersonRef,
    recorded_at: DateTime<Utc>,
    rationale: Option<String>,
}

async fn load_sources(
    connection: &mut PgConnection,
    workspace_id: &str,
    summary: &NonconformitySummary,
    scope: ReadScope<'_>,
) -> Result<
    (
        Option<InternalAuditSource>,
        Option<EngagementExceptionSource>,
        Option<NonconformityCheckSource>,
        Option<ManagementReviewSource>,
    ),
    AppError,
> {
    let internal_audit_source = if let Some(audit_id_str) = &summary.internal_audit_id {
        let audit_id = positive_id(audit_id_str)?;
        let audit_row: Option<(String, Option<i32>)> = match scope {
            ReadScope::Operator => sqlx::query_scalar::<_, String>(
                "SELECT title FROM internal_audit_revisions
                 WHERE workspace_id = $1 AND audit_id = $2
                 ORDER BY revision DESC LIMIT 1",
            )
            .bind(workspace_id)
            .bind(audit_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .map(|title| (title, None)),
            ReadScope::Reviewer(member) => {
                sqlx::query_as::<_, (String, i32)>(sqlx::AssertSqlSafe(format!(
                    "SELECT r.title, vis.pinned_revision
                 FROM (
                     SELECT selected.workspace_id, selected.audit_id,
                            max(selected.audit_revision) AS pinned_revision
                     FROM audit_engagement_internal_audits selected
                     WHERE selected.workspace_id = $1 AND selected.audit_id = $2
                       AND {reviewed}
                     GROUP BY selected.workspace_id, selected.audit_id
                 ) vis
                 JOIN internal_audit_revisions r
                   ON (r.workspace_id, r.audit_id, r.revision)
                    = (vis.workspace_id, vis.audit_id, vis.pinned_revision)",
                    reviewed = reviewed_by("selected", "$3"),
                )))
                .bind(workspace_id)
                .bind(audit_id)
                .bind(&member.member_id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?
                .map(|(title, rev)| (title, Some(rev)))
            }
            ReadScope::Engagement(engagement_id) => sqlx::query_as::<_, (String, i32)>(
                "SELECT r.title, sel.audit_revision
                 FROM audit_engagement_internal_audits sel
                 JOIN internal_audit_revisions r
                   ON (r.workspace_id, r.audit_id, r.revision)
                    = (sel.workspace_id, sel.audit_id, sel.audit_revision)
                 WHERE sel.workspace_id = $1
                   AND sel.engagement_id = $2
                   AND sel.audit_id = $3",
            )
            .bind(workspace_id)
            .bind(engagement_id)
            .bind(audit_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .map(|(title, rev)| (title, Some(rev))),
        };
        if let Some((audit_title, max_finding_rev)) = audit_row {
            let (finding_id, finding_title) =
                if let Some(finding_id_str) = &summary.internal_audit_finding_id {
                    let fid = positive_id(finding_id_str)?;
                    let title = sqlx::query_scalar::<_, String>(
                        "SELECT title FROM internal_audit_findings
                         WHERE workspace_id = $1 AND audit_id = $2 AND id = $3
                           AND ($4::integer IS NULL OR audit_revision <= $4)",
                    )
                    .bind(workspace_id)
                    .bind(audit_id)
                    .bind(fid)
                    .bind(max_finding_rev)
                    .fetch_optional(&mut *connection)
                    .await
                    .map_err(errors::database_unavailable)?;
                    if title.is_some() {
                        (Some(finding_id_str.clone()), title)
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
            Some(InternalAuditSource {
                audit_id: audit_id_str.clone(),
                audit_title,
                finding_id,
                finding_title,
            })
        } else {
            None
        }
    } else {
        None
    };

    let engagement_source = if let (Some(engagement_id), Some(feedback_id_str)) = (
        summary.audit_engagement_id.as_deref(),
        summary.audit_feedback_id.as_deref(),
    ) {
        let allowed = match scope {
            ReadScope::Operator => true,
            ReadScope::Engagement(scoped_id) => scoped_id == engagement_id,
            ReadScope::Reviewer(member) => {
                sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
                    "SELECT EXISTS (
                     SELECT 1 FROM audit_engagements engagement
                     JOIN audit_engagement_reviewers reviewer
                       ON (reviewer.workspace_id, reviewer.engagement_id)
                        = (engagement.workspace_id, engagement.id)
                     WHERE engagement.workspace_id = $1
                       AND engagement.id = $2
                       AND {open}
                       AND reviewer.member_id = $3
                       AND reviewer.removed_at IS NULL
                 )",
                    open = team_open!(engagement),
                )))
                .bind(workspace_id)
                .bind(engagement_id)
                .bind(&member.member_id)
                .fetch_one(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?
            }
        };
        if allowed {
            let feedback_id = positive_id(feedback_id_str)?;
            let row = sqlx::query_as::<_, EngagementSourceRow>(sqlx::AssertSqlSafe(format!(
                "SELECT f.engagement_id,
                        e.title AS engagement_title,
                        f.id::text AS feedback_id,
                        CASE WHEN f.check_id IS NOT NULL THEN jsonb_build_object(
                            'kind', 'check',
                            'checkId', f.check_id,
                            'evidenceRevisionDigest', f.evidence_revision_digest
                        )
                        WHEN f.finding_id IS NOT NULL THEN jsonb_build_object(
                            'kind', 'report',
                            'findingId', f.finding_id,
                            'reportId', f.report_id
                        ) END AS selection,
                        {auditor} AS auditor,
                        f.recorded_at,
                        f.message AS rationale
                 FROM audit_engagement_feedback f
                 JOIN audit_engagements e
                   ON (e.workspace_id, e.id) = (f.workspace_id, f.engagement_id)
                 WHERE f.workspace_id = $1 AND f.engagement_id = $2 AND f.id = $3",
                auditor = person_json("f.workspace_id", "f.author_member_id"),
            )))
            .bind(workspace_id)
            .bind(engagement_id)
            .bind(feedback_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            row.map(|r| EngagementExceptionSource {
                engagement_id: r.engagement_id,
                engagement_title: r.engagement_title,
                feedback_id: r.feedback_id,
                selection: r.selection,
                auditor: r.auditor,
                recorded_at: r.recorded_at,
                rationale: r.rationale,
            })
        } else {
            None
        }
    } else {
        None
    };

    let check_source = if let Some(check_id) = summary.check_id.as_deref() {
        let title = match scope {
            ReadScope::Operator => sqlx::query_scalar::<_, String>(
                "SELECT title FROM checks WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(check_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?,
            ReadScope::Reviewer(member) => {
                sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
                    "SELECT CASE
                     WHEN NOT ('check_receipts' = ANY(engagement.restricted_export_classes)
                               OR sel.redaction_id IS NOT NULL)
                     THEN c.title
                     ELSE COALESCE(red.redacted_payload->>'title', c.title)
                 END AS title
                 FROM checks c
                 JOIN audit_engagement_checks sel
                   ON (sel.workspace_id, sel.check_id) = (c.workspace_id, c.id)
                 JOIN audit_engagements engagement
                   ON (engagement.workspace_id, engagement.id)
                    = (sel.workspace_id, sel.engagement_id)
                 JOIN audit_engagement_reviewers reviewer
                   ON (reviewer.workspace_id, reviewer.engagement_id)
                    = (engagement.workspace_id, engagement.id)
                 LEFT JOIN LATERAL (
                     SELECT r.redacted_payload
                     FROM evidence_redactions r
                     WHERE r.workspace_id = sel.workspace_id
                       AND r.target_kind = 'check_receipt'
                       AND r.check_id = sel.check_id
                       AND r.evidence_revision_digest = sel.evidence_revision_digest
                       AND r.tombstoned_at IS NULL
                       AND (sel.redaction_id IS NULL OR r.id = sel.redaction_id)
                     ORDER BY r.id DESC
                     LIMIT 1
                 ) red ON TRUE
                 WHERE c.workspace_id = $1
                   AND c.id = $2
                   AND c.tombstoned_at IS NULL
                   AND sel.withdrawn_at IS NULL
                   AND {open}
                   AND reviewer.member_id = $3
                   AND reviewer.removed_at IS NULL
                   AND (
                       NOT ('check_receipts' = ANY(engagement.restricted_export_classes)
                            OR sel.redaction_id IS NOT NULL)
                       OR red.redacted_payload IS NOT NULL
                   )
                 ORDER BY ('check_receipts' = ANY(engagement.restricted_export_classes)
                           OR sel.redaction_id IS NOT NULL) DESC,
                          engagement.id ASC
                 LIMIT 1",
                    open = team_open!(engagement),
                )))
                .bind(workspace_id)
                .bind(check_id)
                .bind(&member.member_id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?
            }
            ReadScope::Engagement(engagement_id) => sqlx::query_scalar::<_, String>(
                "SELECT CASE
                     WHEN NOT ('check_receipts' = ANY(engagement.restricted_export_classes)
                               OR sel.redaction_id IS NOT NULL)
                     THEN c.title
                     ELSE COALESCE(red.redacted_payload->>'title', c.title)
                 END AS title
                 FROM checks c
                 JOIN audit_engagement_checks sel
                   ON (sel.workspace_id, sel.check_id) = (c.workspace_id, c.id)
                 JOIN audit_engagements engagement
                   ON (engagement.workspace_id, engagement.id)
                    = (sel.workspace_id, sel.engagement_id)
                 LEFT JOIN LATERAL (
                     SELECT r.redacted_payload
                     FROM evidence_redactions r
                     WHERE r.workspace_id = sel.workspace_id
                       AND r.target_kind = 'check_receipt'
                       AND r.check_id = sel.check_id
                       AND r.evidence_revision_digest = sel.evidence_revision_digest
                       AND r.tombstoned_at IS NULL
                       AND (sel.redaction_id IS NULL OR r.id = sel.redaction_id)
                     ORDER BY r.id DESC
                     LIMIT 1
                 ) red ON TRUE
                 WHERE c.workspace_id = $1
                   AND c.id = $2
                   AND c.tombstoned_at IS NULL
                   AND sel.engagement_id = $3
                   AND sel.withdrawn_at IS NULL
                   AND (
                       NOT ('check_receipts' = ANY(engagement.restricted_export_classes)
                            OR sel.redaction_id IS NOT NULL)
                       OR red.redacted_payload IS NOT NULL
                   )
                 ORDER BY sel.evidence_revision_digest ASC
                 LIMIT 1",
            )
            .bind(workspace_id)
            .bind(check_id)
            .bind(engagement_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?,
        };
        title.map(|title| NonconformityCheckSource {
            check_id: check_id.to_owned(),
            title,
        })
    } else {
        None
    };

    let management_review_source = if let Some(review_id_str) = &summary.management_review_id {
        let review_id = positive_id(review_id_str)?;
        let row = match scope {
            ReadScope::Operator => sqlx::query_as::<_, (String, NaiveDate)>(
                "SELECT title, review_date FROM management_review_revisions
                 WHERE workspace_id = $1 AND review_id = $2
                 ORDER BY revision DESC LIMIT 1",
            )
            .bind(workspace_id)
            .bind(review_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?,
            ReadScope::Reviewer(member) => {
                sqlx::query_as::<_, (String, NaiveDate)>(sqlx::AssertSqlSafe(format!(
                    "SELECT r.title, r.review_date
                 FROM (
                     SELECT selected.workspace_id, selected.review_id,
                            max(selected.review_revision) AS pinned_revision
                     FROM audit_engagement_management_reviews selected
                     WHERE selected.workspace_id = $1 AND selected.review_id = $2
                       AND {reviewed}
                     GROUP BY selected.workspace_id, selected.review_id
                 ) vis
                 JOIN management_review_revisions r
                   ON (r.workspace_id, r.review_id, r.revision)
                    = (vis.workspace_id, vis.review_id, vis.pinned_revision)",
                    reviewed = reviewed_by("selected", "$3"),
                )))
                .bind(workspace_id)
                .bind(review_id)
                .bind(&member.member_id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?
            }
            ReadScope::Engagement(engagement_id) => sqlx::query_as::<_, (String, NaiveDate)>(
                "SELECT r.title, r.review_date
                 FROM audit_engagement_management_reviews sel
                 JOIN management_review_revisions r
                   ON (r.workspace_id, r.review_id, r.revision)
                    = (sel.workspace_id, sel.review_id, sel.review_revision)
                 WHERE sel.workspace_id = $1
                   AND sel.engagement_id = $2
                   AND sel.review_id = $3",
            )
            .bind(workspace_id)
            .bind(engagement_id)
            .bind(review_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?,
        };
        row.map(|(title, review_date)| ManagementReviewSource {
            review_id: review_id_str.clone(),
            title,
            review_date,
        })
    } else {
        None
    };

    Ok((
        internal_audit_source,
        engagement_source,
        check_source,
        management_review_source,
    ))
}

/// Masks source foreign IDs on list/revision summary rows that are outside `scope`.
async fn redact_unselected_summary_sources(
    connection: &mut PgConnection,
    workspace_id: &str,
    scope: ReadScope<'_>,
    summaries: &mut [NonconformitySummary],
) -> Result<(), AppError> {
    for summary in summaries {
        let (ia, eng, chk, mr) = load_sources(connection, workspace_id, summary, scope).await?;
        if let Some(ia) = ia {
            summary.internal_audit_finding_id = ia.finding_id;
        } else {
            summary.internal_audit_id = None;
            summary.internal_audit_finding_id = None;
        }
        if eng.is_none() {
            summary.audit_engagement_id = None;
            summary.audit_feedback_id = None;
        }
        if chk.is_none() {
            summary.check_id = None;
        }
        if mr.is_none() {
            summary.management_review_id = None;
        }
    }
    Ok(())
}

async fn load_detail(
    connection: &mut PgConnection,
    workspace_id: &str,
    nonconformity_id: i64,
    target_revision: Option<i32>,
    max_revision: Option<i32>,
    scope: ReadScope<'_>,
) -> Result<Option<NonconformityDetail>, AppError> {
    let summary = sqlx::query_as::<_, NonconformitySummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM nonconformities nc
         JOIN nonconformity_revisions r
           ON (r.workspace_id, r.nonconformity_id) = (nc.workspace_id, nc.id)
         LEFT JOIN remediation_tasks rt
           ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
         WHERE nc.workspace_id = $1 AND nc.id = $2
           AND ($3::integer IS NULL OR r.revision = $3)
         ORDER BY r.revision DESC
         LIMIT 1",
        fields = summary_select("AND er.nonconformity_revision <= r.revision"),
    )))
    .bind(workspace_id)
    .bind(nonconformity_id)
    .bind(target_revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(summary) = summary else {
        return Ok(None);
    };
    let revision_count = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM nonconformity_revisions
         WHERE workspace_id = $1 AND nonconformity_id = $2
           AND ($3::integer IS NULL OR revision <= $3)",
    )
    .bind(workspace_id)
    .bind(nonconformity_id)
    .bind(max_revision)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let (internal_audit_source, engagement_source, check_source, management_review_source) =
        load_sources(connection, workspace_id, &summary, scope).await?;
    let effectiveness_reviews = load_effectiveness_reviews(
        connection,
        workspace_id,
        nonconformity_id,
        Some(summary.revision),
        scope,
    )
    .await?;

    Ok(Some(NonconformityDetail {
        id: summary.id,
        revision: summary.revision,
        revision_count,
        remediation_task_id: summary.remediation_task_id,
        source_kind: summary.source_kind,
        discovered_on: summary.discovered_on,
        title: summary.title,
        description: summary.description,
        correction: summary.correction,
        root_cause: summary.root_cause,
        corrective_action: summary.corrective_action,
        severity: summary.severity,
        owner_member_id: summary.owner_member_id,
        owner: summary.owner,
        default_due_on: summary.default_due_on,
        due_on: summary.due_on,
        due_reason: summary.due_reason,
        overdue: summary.overdue,
        status: summary.status,
        control_id: summary.control_id,
        control_title: summary.control_title,
        internal_audit_source,
        engagement_source,
        check_source,
        management_review_source,
        revised_by_member_id: summary.revised_by_member_id,
        revised_by: summary.revised_by,
        revised_at: summary.revised_at,
        created_by_member_id: summary.created_by_member_id,
        created_at: summary.created_at,
        effectiveness_reviews,
    }))
}

/// Loads all nonconformities pinned to an audit engagement, at their pinned revisions, with
/// effectiveness reviews restricted to `nonconformity_revision <= pinned.nonconformity_revision`.
pub async fn selected_for_engagement(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
) -> Result<Vec<SelectedNonconformity>, AppError> {
    let summaries = sqlx::query_as::<_, NonconformitySummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM audit_engagement_nonconformities selected
         JOIN nonconformities nc
           ON (nc.workspace_id, nc.id) = (selected.workspace_id, selected.nonconformity_id)
         JOIN nonconformity_revisions r
           ON (r.workspace_id, r.nonconformity_id, r.revision)
            = (selected.workspace_id, selected.nonconformity_id, selected.nonconformity_revision)
         LEFT JOIN remediation_tasks rt
           ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
         WHERE selected.workspace_id = $1 AND selected.engagement_id = $2
         ORDER BY nc.id",
        fields = summary_select("AND er.nonconformity_revision <= selected.nonconformity_revision"),
    )))
    .bind(workspace_id)
    .bind(engagement_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut out = Vec::with_capacity(summaries.len());
    for item in summaries {
        let nc_id = positive_id(&item.id)?;
        let scope = ReadScope::Engagement(engagement_id);
        let (internal_audit_source, engagement_source, check_source, management_review_source) =
            load_sources(connection, workspace_id, &item, scope).await?;
        let effectiveness_reviews =
            load_effectiveness_reviews(connection, workspace_id, nc_id, Some(item.revision), scope)
                .await?;
        out.push(SelectedNonconformity {
            id: item.id,
            revision: item.revision,
            source_kind: item.source_kind,
            discovered_on: item.discovered_on,
            title: item.title,
            description: item.description,
            correction: item.correction,
            root_cause: item.root_cause,
            corrective_action: item.corrective_action,
            severity: item.severity,
            owner_member_id: item.owner_member_id,
            owner: item.owner,
            due_on: item.due_on,
            due_reason: item.due_reason,
            status: item.status,
            control_id: item.control_id,
            control_title: item.control_title,
            internal_audit_source,
            engagement_source,
            check_source,
            management_review_source,
            revised_by: item.revised_by,
            revised_at: item.revised_at,
            effectiveness_reviews,
        });
    }
    Ok(out)
}

#[utoipa::path(
    get, path = "/api/nonconformities", operation_id = "listNonconformities",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("status" = Option<NonconformityStatus>, Query, description = "Filter by status"),
        ("sourceKind" = Option<NonconformitySourceKind>, Query, description = "Filter by nonconformity source"),
        ("engagementId" = Option<String>, Query, description = "Optional engagement ID filter for pinned records"),
        ("auditEngagementId" = Option<String>, Query, description = "Optional source engagement ID filter for exception-derived nonconformities")
    ),
    responses(
        (status = 200, description = "Up to 30 nonconformities, newest first; assigned owners see their own records and reviewers see only engagement-pinned records", body = NonconformityPage),
        (status = 400, description = "Invalid cursor or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Assigned work capability or reviewer role required", body = ApiError),
        (status = 500, description = "Nonconformities unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListNonconformitiesQuery>, QueryRejection>,
) -> Result<Json<NonconformityPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let actor = nonconformity_actor(&member)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let engagement_id = match query.engagement_id.as_deref() {
        None => None,
        Some(id) if valid_id(id) => Some(id),
        Some(_) => return Err(invalid()),
    };
    let audit_engagement_id = match query.audit_engagement_id.as_deref() {
        None => None,
        Some(id) if valid_id(id) => Some(id),
        Some(_) => return Err(invalid()),
    };
    let status_filter = query.status.map(NonconformityStatus::as_str);
    let source_filter = query.source_kind.map(NonconformitySourceKind::as_str);

    let (total, mut nonconformities) = if actor == NonconformityActor::Reviewer {
        let reviewed = reviewed_by("selected", "$2");
        let cte = format!(
            "WITH visible AS (
                 SELECT selected.workspace_id, selected.nonconformity_id,
                        max(selected.nonconformity_revision) AS pinned_revision
                 FROM audit_engagement_nonconformities selected
                 WHERE selected.workspace_id = $1
                   AND {reviewed}
                   AND ($3::text IS NULL OR selected.engagement_id = $3)
                 GROUP BY selected.workspace_id, selected.nonconformity_id
             )"
        );
        let source_eng_allowed = format!(
            "EXISTS (
                SELECT 1 FROM audit_engagements engagement
                JOIN audit_engagement_reviewers reviewer
                  ON (reviewer.workspace_id, reviewer.engagement_id)
                   = (engagement.workspace_id, engagement.id)
                WHERE engagement.workspace_id = nc.workspace_id
                  AND engagement.id = nc.audit_engagement_id
                  AND {open}
                  AND reviewer.member_id = $2
                  AND reviewer.removed_at IS NULL
            )",
            open = team_open!(engagement),
        );
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT count(*)
             FROM visible v
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (v.workspace_id, v.nonconformity_id)
             JOIN nonconformity_revisions r
               ON (r.workspace_id, r.nonconformity_id, r.revision)
                = (v.workspace_id, v.nonconformity_id, v.pinned_revision)
             WHERE ($4::text IS NULL OR r.status = $4)
               AND ($5::text IS NULL OR nc.source_kind = $5)
               AND ($6::text IS NULL OR (nc.audit_engagement_id = $6 AND {source_eng_allowed}))"
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(engagement_id)
        .bind(status_filter)
        .bind(source_filter)
        .bind(audit_engagement_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let mut rows = sqlx::query_as::<_, NonconformitySummary>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT {fields}
             FROM visible v
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (v.workspace_id, v.nonconformity_id)
             JOIN nonconformity_revisions r
               ON (r.workspace_id, r.nonconformity_id, r.revision)
                = (v.workspace_id, v.nonconformity_id, v.pinned_revision)
             LEFT JOIN remediation_tasks rt
               ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
             WHERE ($4::text IS NULL OR r.status = $4)
               AND ($5::text IS NULL OR nc.source_kind = $5)
               AND ($6::text IS NULL OR (nc.audit_engagement_id = $6 AND {source_eng_allowed}))
               AND ($7::bigint IS NULL OR nc.id < $7)
             ORDER BY nc.id DESC
             LIMIT $8",
            fields = summary_select("AND er.nonconformity_revision <= v.pinned_revision"),
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(engagement_id)
        .bind(status_filter)
        .bind(source_filter)
        .bind(audit_engagement_id)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        redact_unselected_summary_sources(
            &mut tx,
            &member.workspace_id,
            engagement_id
                .map(ReadScope::Engagement)
                .unwrap_or(ReadScope::Reviewer(&member)),
            &mut rows,
        )
        .await?;
        (total, rows)
    } else {
        if actor == NonconformityActor::AssignedOwner
            && (engagement_id.is_some() || audit_engagement_id.is_some())
        {
            return Err(not_found());
        }
        let owner_filter =
            (actor == NonconformityActor::AssignedOwner).then_some(member.member_id.as_str());
        let cte = "WITH current_nc AS (
                 SELECT nc.workspace_id, nc.id AS nonconformity_id,
                        (SELECT max(rev.revision) FROM nonconformity_revisions rev
                         WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)) AS revision
                 FROM nonconformities nc
                 WHERE nc.workspace_id = $1
                   AND ($2::text IS NULL OR EXISTS (
                       SELECT 1 FROM audit_engagement_nonconformities sel
                       WHERE sel.workspace_id = nc.workspace_id
                         AND sel.engagement_id = $2
                         AND sel.nonconformity_id = nc.id
                   ))
             )";
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT count(*)
             FROM current_nc c
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (c.workspace_id, c.nonconformity_id)
             JOIN nonconformity_revisions r
               ON (r.workspace_id, r.nonconformity_id, r.revision)
                = (c.workspace_id, c.nonconformity_id, c.revision)
             WHERE ($3::text IS NULL OR r.status = $3)
               AND ($4::text IS NULL OR nc.source_kind = $4)
               AND ($5::text IS NULL OR nc.audit_engagement_id = $5)
               AND ($6::text IS NULL OR r.owner_member_id = $6)"
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(status_filter)
        .bind(source_filter)
        .bind(audit_engagement_id)
        .bind(owner_filter)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let rows = sqlx::query_as::<_, NonconformitySummary>(sqlx::AssertSqlSafe(format!(
            "{cte}
             SELECT {fields}
             FROM current_nc c
             JOIN nonconformities nc
               ON (nc.workspace_id, nc.id) = (c.workspace_id, c.nonconformity_id)
             JOIN nonconformity_revisions r
               ON (r.workspace_id, r.nonconformity_id, r.revision)
                = (c.workspace_id, c.nonconformity_id, c.revision)
             LEFT JOIN remediation_tasks rt
               ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
             WHERE ($3::text IS NULL OR r.status = $3)
               AND ($4::text IS NULL OR nc.source_kind = $4)
               AND ($5::text IS NULL OR nc.audit_engagement_id = $5)
               AND ($6::text IS NULL OR r.owner_member_id = $6)
               AND ($7::bigint IS NULL OR nc.id < $7)
             ORDER BY nc.id DESC
             LIMIT $8",
            fields = summary_select(""),
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(status_filter)
        .bind(source_filter)
        .bind(audit_engagement_id)
        .bind(owner_filter)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        (total, rows)
    };

    let next_before = if nonconformities.len() > PAGE_SIZE {
        nonconformities.truncate(PAGE_SIZE);
        nonconformities.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut nonconformities);
    Ok(Json(NonconformityPage {
        access: member,
        nonconformities,
        total,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/nonconformities", operation_id = "createNonconformity",
    request_body = CreateNonconformity,
    responses(
        (status = 200, description = "Original nonconformity for an exact retry", body = NonconformityResponse),
        (status = 201, description = "Nonconformity and backing remediation task created", body = NonconformityResponse),
        (status = 400, description = "Invalid fields or custom due date without reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Workspace, owner, control or linked source unavailable", body = ApiError),
        (status = 409, description = "Engagement disposition is not exception_noted, nonconformity already exists, or request ID reused", body = ApiError),
        (status = 500, description = "Nonconformity could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateNonconformity>, JsonRejection>,
) -> Result<(StatusCode, Json<NonconformityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    // A retry that names no day of discovery keeps the one its first request was given, which is
    // yesterday when midnight passed in between.
    let first_day: Option<NaiveDate> = sqlx::query_scalar(
        "SELECT discovered_on FROM nonconformities
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let default_day = match first_day {
        Some(day) => day,
        None => today_utc(&mut tx).await?,
    };
    let periods = workspace_periods::read(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let normalized = normalize_create_input(&input, default_day, &periods)?;
    let (status, nonconformity) =
        create_atomic(&mut tx, &member, &binding.request_id, &normalized).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(NonconformityResponse {
            access: member,
            nonconformity,
            reported_done: None,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/nonconformities/{id}", operation_id = "readNonconformity",
    params(
        ("id" = String, Path, description = "Nonconformity ID"),
        ("revision" = Option<i32>, Query, description = "Optional revision number to read"),
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID to read its pinned snapshot")
    ),
    responses(
        (status = 200, description = "Nonconformity detail with source links and effectiveness reviews", body = NonconformityResponse),
        (status = 400, description = "Invalid nonconformity ID or query parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Assigned work capability or reviewer role required", body = ApiError),
        (status = 404, description = "Nonconformity unavailable in this scope", body = ApiError),
        (status = 500, description = "Nonconformity could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ReadRecordQuery>, QueryRejection>,
) -> Result<Json<NonconformityResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let actor = nonconformity_actor(&member)?;
    let is_reviewer = matches!(actor, NonconformityActor::Reviewer);
    let nc_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (target_revision, max_revision, scope) = match actor {
        NonconformityActor::ProgramManager => {
            resolve_detail_read(
                &mut tx,
                &member,
                Reader::Operator,
                PIN_TARGET,
                nc_id,
                &query,
            )
            .await?
        }
        NonconformityActor::Reviewer => {
            resolve_detail_read(
                &mut tx,
                &member,
                Reader::Reviewer,
                PIN_TARGET,
                nc_id,
                &query,
            )
            .await?
        }
        NonconformityActor::AssignedOwner => {
            let (requested_rev, engagement_id) = query.validate()?;
            if engagement_id.is_some() {
                return Err(not_found());
            }
            let latest_owner = sqlx::query_scalar::<_, String>(
                "SELECT owner_member_id FROM nonconformity_revisions
                 WHERE workspace_id = $1 AND nonconformity_id = $2
                 ORDER BY revision DESC LIMIT 1",
            )
            .bind(&member.workspace_id)
            .bind(nc_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if latest_owner.as_deref() != Some(member.member_id.as_str()) {
                return Err(not_found());
            }
            (requested_rev, requested_rev, ReadScope::Operator)
        }
    };
    let mut nonconformity = load_detail(
        &mut tx,
        &member.workspace_id,
        nc_id,
        target_revision,
        max_revision,
        scope,
    )
    .await?
    .ok_or_else(not_found)?;
    let reported_done = if !is_reviewer && target_revision.is_none() {
        reported_done(&mut tx, &member.workspace_id, nc_id).await?
    } else {
        None
    };
    names_as_seen_by(&member, [&mut nonconformity]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut nonconformity]);
    Ok(Json(NonconformityResponse {
        access: member,
        nonconformity,
        reported_done,
    }))
}

#[utoipa::path(
    get, path = "/api/nonconformities/{id}/revisions", operation_id = "listNonconformityRevisions",
    params(
        ("id" = String, Path, description = "Nonconformity ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding revision page"),
        ("revision" = Option<i32>, Query, description = "Optional maximum revision number to include"),
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID to cap revisions at its pinned snapshot")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable revisions, newest first; reviewers see revisions up to their pinned revision", body = NonconformityRevisionPage),
        (status = 400, description = "Invalid nonconformity ID, cursor or scope parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Assigned work capability or reviewer role required", body = ApiError),
        (status = 404, description = "Nonconformity unavailable in this scope", body = ApiError),
        (status = 500, description = "Revisions unavailable", body = ApiError)
    )
)]
pub async fn list_revisions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> Result<Json<NonconformityRevisionPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let actor = nonconformity_actor(&member)?;
    let nc_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|v| i32::try_from(positive_id(v)?).map_err(|_| invalid()))
        .transpose()?;
    let read_query = query.read_scope();
    let (target_revision, max_rev, scope) = match actor {
        NonconformityActor::ProgramManager => {
            resolve_detail_read(
                &mut tx,
                &member,
                Reader::Operator,
                PIN_TARGET,
                nc_id,
                &read_query,
            )
            .await?
        }
        NonconformityActor::Reviewer => {
            resolve_detail_read(
                &mut tx,
                &member,
                Reader::Reviewer,
                PIN_TARGET,
                nc_id,
                &read_query,
            )
            .await?
        }
        NonconformityActor::AssignedOwner => {
            let (requested_rev, engagement_id) = read_query.validate()?;
            if engagement_id.is_some() {
                return Err(not_found());
            }
            let latest_owner = sqlx::query_scalar::<_, String>(
                "SELECT owner_member_id FROM nonconformity_revisions
                 WHERE workspace_id = $1 AND nonconformity_id = $2
                 ORDER BY revision DESC LIMIT 1",
            )
            .bind(&member.workspace_id)
            .bind(nc_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if latest_owner.as_deref() != Some(member.member_id.as_str()) {
                return Err(not_found());
            }
            (requested_rev, requested_rev, ReadScope::Operator)
        }
    };
    if matches!(scope, ReadScope::Operator) {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT true FROM nonconformity_revisions
             WHERE workspace_id = $1 AND nonconformity_id = $2
               AND ($3::integer IS NULL OR revision = $3)
             LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .bind(target_revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if exists.is_none() {
            return Err(not_found());
        }
    }

    let mut revisions = sqlx::query_as::<_, NonconformitySummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM nonconformities nc
         JOIN nonconformity_revisions r
           ON (r.workspace_id, r.nonconformity_id) = (nc.workspace_id, nc.id)
         LEFT JOIN remediation_tasks rt
           ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
         WHERE nc.workspace_id = $1 AND nc.id = $2
           AND ($3::integer IS NULL OR r.revision <= $3)
           AND ($4::integer IS NULL OR r.revision < $4)
         ORDER BY r.revision DESC
         LIMIT $5",
        fields = summary_select("AND er.nonconformity_revision <= r.revision"),
    )))
    .bind(&member.workspace_id)
    .bind(nc_id)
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
    if !matches!(scope, ReadScope::Operator) {
        redact_unselected_summary_sources(&mut tx, &member.workspace_id, scope, &mut revisions)
            .await?;
    }
    let numbers: Vec<i32> = revisions.iter().map(|r| r.revision).collect();
    let mut notes = handover::revision_notes(
        &mut tx,
        &member.workspace_id,
        HandedOver::CorrectiveAction,
        nc_id,
        &numbers,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let mut revisions: Vec<NonconformityRevision> = revisions
        .into_iter()
        .map(|summary| NonconformityRevision {
            handover: notes.remove(&summary.revision),
            summary,
        })
        .collect();
    people::as_seen_by(member.role, &mut revisions);
    Ok(Json(NonconformityRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[derive(FromRow)]
struct LatestRevisionState {
    revision: i32,
    status: NonconformityStatus,
    severity: Severity,
    owner_member_id: String,
    due_on: NaiveDate,
    due_reason: Option<String>,
    control_id: Option<i64>,
}

#[utoipa::path(
    post, path = "/api/nonconformities/{id}/revisions", operation_id = "appendNonconformityRevision",
    params(("id" = String, Path, description = "Nonconformity ID")),
    request_body = ReviseNonconformity,
    responses(
        (status = 200, description = "Original revision for an exact retry", body = NonconformityResponse),
        (status = 201, description = "New nonconformity revision recorded and synced to remediation task", body = NonconformityResponse),
        (status = 400, description = "Invalid fields or custom due date without reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, assigned work capability or restricted field change refused", body = ApiError),
        (status = 404, description = "Nonconformity, owner or control unavailable", body = ApiError),
        (status = 409, description = "Stale revision, already closed, attempted closure without effectiveness review, or request ID reused", body = ApiError),
        (status = 500, description = "Nonconformity revision could not be recorded", body = ApiError)
    )
)]
pub async fn append_revision(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseNonconformity>, JsonRejection>,
) -> Result<(StatusCode, Json<NonconformityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let nc_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let status = revise(&mut tx, &member, nc_id, input).await?;

    let mut nonconformity = load_detail(
        &mut tx,
        &member.workspace_id,
        nc_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    names_as_seen_by(&member, [&mut nonconformity]);
    let reported_done = reported_done(&mut tx, &member.workspace_id, nc_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(NonconformityResponse {
            access: member,
            nonconformity,
            reported_done,
        }),
    ))
}

/// Applies an attributed revision without bypassing owner scope or effectiveness review.
pub async fn revise(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    nc_id: i64,
    input: ReviseNonconformity,
) -> Result<StatusCode, AppError> {
    let actor = nonconformity_actor(member)?;
    if actor == NonconformityActor::Reviewer {
        return Err(wrong_role_error());
    }
    if input.expected_revision < 1 || !valid_id(&input.owner_member_id) || !valid_date(input.due_on)
    {
        return Err(invalid());
    }
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(member)?;
    // Acceptance 3: closure happens only through an independent effectiveness review.
    if input.status == NonconformityStatus::Closed {
        return Err(conflict(ErrorCode::EffectivenessReviewRequired));
    }

    let title = text(&input.title, TITLE_MAX)?;
    let description = text(&input.description, TEXT_MAX)?;
    let correction = optional_text(input.correction.as_deref(), TEXT_MAX)?;
    let root_cause = optional_text(input.root_cause.as_deref(), TEXT_MAX)?;
    let corrective_action = optional_text(input.corrective_action.as_deref(), TEXT_MAX)?;
    let due_reason = optional_text(input.due_reason.as_deref(), TEXT_MAX)?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let digest = request_digest(&(
        input.expected_revision,
        &title,
        &description,
        correction.as_deref(),
        root_cause.as_deref(),
        corrective_action.as_deref(),
        &input.owner_member_id,
        input.due_on,
        due_reason.as_deref(),
        control_id,
        input.status,
    ));

    let nc_row = sqlx::query_as::<_, (Option<i64>, NaiveDate, Option<NaiveDate>)>(
        "SELECT nc.remediation_task_id, nc.discovered_on, rt.default_due_on
         FROM nonconformities nc
         LEFT JOIN remediation_tasks rt
           ON rt.workspace_id = nc.workspace_id AND rt.id = nc.remediation_task_id
         WHERE nc.workspace_id = $1 AND nc.id = $2 FOR UPDATE OF nc",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let current = sqlx::query_as::<_, LatestRevisionState>(
        "SELECT revision, status, severity, owner_member_id, due_on, due_reason, control_id
         FROM nonconformity_revisions
         WHERE workspace_id = $1 AND nonconformity_id = $2
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    if actor == NonconformityActor::AssignedOwner {
        if current.owner_member_id != member.member_id {
            return Err(not_found());
        }
        if input.owner_member_id != current.owner_member_id
            || input.due_on != current.due_on
            || control_id != current.control_id
            || due_reason != current.due_reason
        {
            return Err(wrong_role_error());
        }
    }

    let prior = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision, request_digest FROM nonconformity_revisions
         WHERE workspace_id = $1 AND nonconformity_id = $2
           AND revised_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut **tx)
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
        if current.status == NonconformityStatus::Closed {
            return Err(conflict(ErrorCode::NonconformityAlreadyClosed));
        }
        if current.revision != input.expected_revision {
            return Err(conflict(ErrorCode::StaleRevision));
        }
        let next_rev = current
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

        // Measured from the date the item was opened with, so a later change of the workspace's
        // periods asks no reason for a due date nobody moved.
        let opened_with = nc_row
            .2
            .or_else(|| {
                current
                    .severity
                    .default_due_on_date(nc_row.1, &WorkspacePeriods::default())
            })
            .ok_or_else(invalid)?;
        chosen_due_on(opened_with, Some(input.due_on), due_reason.as_deref())?;

        access::require_admitted_member(
            tx,
            &member.workspace_id,
            &input.owner_member_id,
            &REMEDIATION_OWNERS,
        )
        .await?;
        if let Some(cid) = control_id {
            let exists = sqlx::query_scalar::<_, bool>(
                "SELECT true FROM program_controls WHERE workspace_id = $1 AND id = $2 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(cid)
            .fetch_optional(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            if exists.is_none() {
                return Err(not_found());
            }
        }

        sqlx::query(
            "INSERT INTO nonconformity_revisions (
                 workspace_id, nonconformity_id, revision, title, description,
                 correction, root_cause, corrective_action, severity, owner_member_id,
                 due_on, due_reason, status, control_id,
                 revised_by_member_id, request_id, request_digest
             )
             VALUES (
                 $1, $2, $3, $4, $5,
                 $6, $7, $8, $9, $10,
                 $11, $12, $13, $14,
                 $15, $16, $17
             )",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .bind(next_rev)
        .bind(&title)
        .bind(&description)
        .bind(correction.as_deref())
        .bind(root_cause.as_deref())
        .bind(corrective_action.as_deref())
        .bind(current.severity)
        .bind(&input.owner_member_id)
        .bind(input.due_on)
        .bind(due_reason.as_deref())
        .bind(input.status.as_str())
        .bind(control_id)
        .bind(&member.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await
        .map_err(errors::database_input)?;

        if let Some(task_id) = nc_row.0 {
            update_nonconformity_task(
                tx,
                &member.workspace_id,
                &member.member_id,
                task_id,
                &input.owner_member_id,
                input.due_on,
                due_reason.as_deref(),
            )
            .await
            .map_err(errors::database_input)?;
        }

        record_event(
            tx,
            &member.workspace_id,
            &member.member_id,
            "nonconformity_revised",
            Some(nc_id),
        )
        .await?;
        if current.owner_member_id != input.owner_member_id {
            tell_owner(tx, member, nc_id, &title, &input.owner_member_id).await?;
        }
        StatusCode::CREATED
    };

    Ok(status)
}

#[derive(FromRow)]
struct CurrentRevisionRow {
    revision: i32,
    title: String,
    description: String,
    correction: Option<String>,
    root_cause: Option<String>,
    corrective_action: Option<String>,
    severity: Severity,
    owner_member_id: String,
    due_on: NaiveDate,
    due_reason: Option<String>,
    status: NonconformityStatus,
    control_id: Option<i64>,
}

/// Who last reported a corrective action done, and whose work it was until then. `None` while nobody
/// has reported it.
async fn reported_done(
    connection: &mut PgConnection,
    workspace: &str,
    nonconformity: i64,
) -> Result<Option<ReportedDone>, AppError> {
    sqlx::query_scalar::<_, sqlx::types::Json<ReportedDone>>(sqlx::AssertSqlSafe(format!(
        "SELECT jsonb_build_object('by', {by}, 'owner', {owner})
         FROM (SELECT workspace_id, revision, status, revised_by_member_id,
                      lag(status) OVER (ORDER BY revision) AS earlier,
                      lag(owner_member_id, 1, owner_member_id) OVER (ORDER BY revision) AS owner
               FROM nonconformity_revisions
               WHERE workspace_id = $1 AND nonconformity_id = $2) reported
         WHERE status = $3 AND earlier IS DISTINCT FROM status
         ORDER BY revision DESC LIMIT 1",
        by = person_json("reported.workspace_id", "reported.revised_by_member_id"),
        owner = person_json("reported.workspace_id", "reported.owner"),
    )))
    .bind(workspace)
    .bind(nonconformity)
    .bind(NonconformityStatus::ActionCompleted.as_str())
    .fetch_optional(connection)
    .await
    .map(|reported| reported.map(|sqlx::types::Json(reported)| reported))
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    post, path = "/api/nonconformities/{id}/effectiveness-reviews", operation_id = "recordNonconformityEffectivenessReview",
    params(("id" = String, Path, description = "Nonconformity ID")),
    request_body = RecordEffectivenessReview,
    responses(
        (status = 200, description = "Original effectiveness review for an exact retry", body = NonconformityResponse),
        (status = 201, description = "Effectiveness review recorded; an effective outcome closes the corrective action and backing remediation task", body = NonconformityResponse),
        (status = 400, description = "Invalid fields or evidence document reference", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Nonconformity or evidence document version unavailable", body = ApiError),
        (status = 409, description = "Reviewer is the corrective action owner, was when it was reported done or reported it, nonconformity already closed, corrective action missing for effective closure, or request ID reused", body = ApiError),
        (status = 500, description = "Effectiveness review could not be recorded", body = ApiError)
    )
)]
pub async fn record_effectiveness_review(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordEffectivenessReview>, JsonRejection>,
) -> Result<(StatusCode, Json<NonconformityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let nc_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = WriteBinding {
        workspace_id: input.workspace_id.clone(),
        member_id: input.member_id.clone(),
        request_id: input.request_id.clone(),
    };
    binding.bind(&member)?;
    if !valid_date(input.reviewed_on) {
        return Err(invalid());
    }
    let notes = text(&input.notes, TEXT_MAX)?;
    let (evidence_doc_id, evidence_doc_ver) = match (
        input.evidence_document_id.as_deref(),
        input.evidence_document_version,
    ) {
        (None, None) => (None, None),
        (Some(doc_id), Some(ver)) if ver >= 1 => (Some(positive_id(doc_id)?), Some(ver)),
        _ => return Err(invalid()),
    };
    let digest = request_digest(&(
        input.reviewed_on,
        input.outcome,
        &notes,
        evidence_doc_id,
        evidence_doc_ver,
    ));

    let task_id = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT remediation_task_id FROM nonconformities
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let prior = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT request_digest FROM nonconformity_effectiveness_reviews
         WHERE workspace_id = $1 AND nonconformity_id = $2
           AND reviewer_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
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
        let current = sqlx::query_as::<_, CurrentRevisionRow>(
            "SELECT revision, title, description, correction, root_cause, corrective_action,
                    severity, owner_member_id, due_on, due_reason, status, control_id
             FROM nonconformity_revisions
             WHERE workspace_id = $1 AND nonconformity_id = $2
             ORDER BY revision DESC LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        if current.status == NonconformityStatus::Closed {
            return Err(conflict(ErrorCode::NonconformityAlreadyClosed));
        }
        let read = input
            .expected_revision
            .ok_or_else(|| invalid_code(ErrorCode::ExpectedRevisionRequired))?;
        if read != current.revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        require_done_by_today(&mut tx, input.reviewed_on, ErrorCode::ReviewedOnInFuture).await?;
        // Acceptance 3: effectiveness review MUST be performed by someone other than the owner,
        // than whoever owned the action until it was reported done, and than whoever reported it:
        // a handover does not make their work somebody else's. Two people are never both refused
        // for good: the present owner opens it again and reports it done, and the other reviews it.
        if member.member_id == current.owner_member_id
            || reported_done(&mut tx, &member.workspace_id, nc_id)
                .await?
                .is_some_and(|reported| reported.names(&member.member_id))
        {
            return Err(conflict(ErrorCode::SamePersonEffectivenessReview));
        }
        if input.outcome == EffectivenessOutcome::Effective
            && current
                .corrective_action
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
        {
            return Err(conflict(ErrorCode::CorrectiveActionRequired));
        }
        if let (Some(doc_id), Some(doc_ver)) = (evidence_doc_id, evidence_doc_ver) {
            require_nameable(&mut tx, &member, doc_id).await?;
            let doc_tombstoned = sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(doc_id)
            .bind(doc_ver)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            match doc_tombstoned {
                None => return Err(not_found()),
                Some(true) => return Err(conflict(ErrorCode::EvidenceTombstoned)),
                Some(false) => {}
            }
        }

        let next_rev = current
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        let next_status = if input.outcome == EffectivenessOutcome::Effective {
            NonconformityStatus::Closed
        } else {
            current.status
        };
        let eff_request_id = format!("effectiveness:{}", binding.request_id);
        sqlx::query(
            "INSERT INTO nonconformity_revisions (
                 workspace_id, nonconformity_id, revision, title, description,
                 correction, root_cause, corrective_action, severity, owner_member_id,
                 due_on, due_reason, status, control_id,
                 revised_by_member_id, request_id, request_digest
             )
             VALUES (
                 $1, $2, $3, $4, $5,
                 $6, $7, $8, $9, $10,
                 $11, $12, $13, $14,
                 $15, $16, $17
             )",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .bind(next_rev)
        .bind(&current.title)
        .bind(&current.description)
        .bind(current.correction.as_deref())
        .bind(current.root_cause.as_deref())
        .bind(current.corrective_action.as_deref())
        .bind(current.severity)
        .bind(&current.owner_member_id)
        .bind(current.due_on)
        .bind(current.due_reason.as_deref())
        .bind(next_status.as_str())
        .bind(current.control_id)
        .bind(&member.member_id)
        .bind(&eff_request_id)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        if input.outcome == EffectivenessOutcome::Effective
            && let Some(task_id) = task_id
        {
            close_nonconformity_task(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                task_id,
                &notes,
            )
            .await
            .map_err(errors::database_input)?;
        }

        sqlx::query(
            "INSERT INTO nonconformity_effectiveness_reviews (
                 workspace_id, nonconformity_id, nonconformity_revision,
                 reviewed_owner_member_id, reviewer_member_id, reviewed_on,
                 outcome, notes, evidence_document_id, evidence_document_version,
                 request_id, request_digest
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .bind(next_rev)
        .bind(&current.owner_member_id)
        .bind(&member.member_id)
        .bind(input.reviewed_on)
        .bind(input.outcome.as_str())
        .bind(&notes)
        .bind(evidence_doc_id)
        .bind(evidence_doc_ver)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        record_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "nonconformity_effectiveness_reviewed",
            Some(nc_id),
        )
        .await?;
        StatusCode::CREATED
    };

    let mut nonconformity = load_detail(
        &mut tx,
        &member.workspace_id,
        nc_id,
        None,
        None,
        ReadScope::Operator,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    names_as_seen_by(&member, [&mut nonconformity]);
    let reported_done = reported_done(&mut tx, &member.workspace_id, nc_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(NonconformityResponse {
            access: member,
            nonconformity,
            reported_done,
        }),
    ))
}
