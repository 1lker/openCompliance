//! Request, response, database, and export types for records of processing activities and DPIA
//! screening/records.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};

use crate::{
    access::Member,
    people::{NamesPeople, PersonRef},
};
use open_compliance_core::csv_export::CsvSeparator;

/// Whether the workspace acts as a GDPR Article 30(1) controller or Article 30(2) processor.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "processing_activity_role", rename_all = "snake_case")]
pub enum ProcessingActivityRole {
    Controller,
    Processor,
}

impl ProcessingActivityRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::Processor => "processor",
        }
    }

    pub fn article_label(self) -> &'static str {
        match self {
            Self::Controller => "GDPR Art. 30(1)",
            Self::Processor => "GDPR Art. 30(2)",
        }
    }
}

/// Lifecycle status of a processing activity record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "processing_activity_status", rename_all = "snake_case")]
pub enum ProcessingActivityStatus {
    Active,
    Retired,
}

/// Filter for listing active, retired, or all processing activities.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProcessingActivityStatusFilter {
    #[default]
    Active,
    Retired,
    All,
}

/// GDPR Article 6(1) lawful bases for processing personal data.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "processing_legal_basis", rename_all = "snake_case")]
pub enum ProcessingLegalBasis {
    Consent,
    Contract,
    LegalObligation,
    VitalInterests,
    PublicTask,
    LegitimateInterests,
}

impl ProcessingLegalBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Consent => "consent",
            Self::Contract => "contract",
            Self::LegalObligation => "legal_obligation",
            Self::VitalInterests => "vital_interests",
            Self::PublicTask => "public_task",
            Self::LegitimateInterests => "legitimate_interests",
        }
    }
}

/// What kind of revision was recorded on a processing activity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "processing_activity_change", rename_all = "snake_case")]
pub enum ProcessingActivityChange {
    Created,
    Edited,
    Reviewed,
    OwnerChanged,
    ReviewIntervalChanged,
    Retired,
    Reactivated,
}

/// Server-computed review cadence state on the UTC calendar date.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProcessingReviewState {
    NotScheduled,
    Upcoming,
    DueSoon,
    Overdue,
}

impl TryFrom<String> for ProcessingReviewState {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "not_scheduled" => Ok(Self::NotScheduled),
            "upcoming" => Ok(Self::Upcoming),
            "due_soon" => Ok(Self::DueSoon),
            "overdue" => Ok(Self::Overdue),
            _ => Err("unknown processing review state"),
        }
    }
}

impl ProcessingReviewState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotScheduled => "not_scheduled",
            Self::Upcoming => "upcoming",
            Self::DueSoon => "due_soon",
            Self::Overdue => "overdue",
        }
    }
}

/// Overall DPIA screening and completion status for an activity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DpiaStatus {
    Unscreened,
    NotRequired,
    Required,
    Completed,
}

impl TryFrom<String> for DpiaStatus {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "unscreened" => Ok(Self::Unscreened),
            "not_required" => Ok(Self::NotRequired),
            "required" => Ok(Self::Required),
            "completed" => Ok(Self::Completed),
            _ => Err("unknown DPIA status"),
        }
    }
}

impl DpiaStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unscreened => "unscreened",
            Self::NotRequired => "not_required",
            Self::Required => "required",
            Self::Completed => "completed",
        }
    }
}

/// Outcome recorded on a DPIA screening.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "dpia_screening_outcome", rename_all = "snake_case")]
pub enum DpiaScreeningOutcome {
    NotRequired,
    Required,
}

/// Final decision recorded on a DPIA record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "dpia_decision", rename_all = "snake_case")]
pub enum DpiaDecision {
    Approved,
    ApprovedWithMeasures,
    ConsultAuthority,
    Rejected,
}

/// Export file format for Article 30 register exports.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "processing_export_format", rename_all = "snake_case")]
pub enum ProcessingExportFormat {
    Csv,
    Json,
}

impl ProcessingExportFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Csv => "text/csv; charset=utf-8",
            Self::Json => "application/json",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

/// WP29 (WP 248 rev.01 / GDPR Art. 35(3)) screening criteria answers.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DpiaScreeningAnswers {
    #[serde(default)]
    pub systematic_evaluation_or_profiling: bool,
    #[serde(default)]
    pub automated_decision_making: bool,
    #[serde(default)]
    pub systematic_monitoring: bool,
    #[serde(default)]
    pub sensitive_or_special_category_data: bool,
    #[serde(default)]
    pub large_scale_processing: bool,
    #[serde(default)]
    pub matching_or_combining_datasets: bool,
    #[serde(default)]
    pub vulnerable_data_subjects: bool,
    #[serde(default)]
    pub innovative_technology: bool,
    #[serde(default)]
    pub prevents_exercising_right_or_service: bool,
}

/// A vendor linked as a processor or subprocessor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedVendorRef {
    pub id: String,
    pub name: String,
    /// Null while nobody has stated where a proposed vendor processes data.
    #[schema(required = true)]
    pub country: Option<String>,
}

/// A program control linked as a technical or organisational security measure (Art. 32).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedControlRef {
    pub id: String,
    pub title: String,
}

/// A program scope entry linked as a system or environment processing personal data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedScopeRef {
    pub id: String,
    pub kind: String,
    pub name: String,
}

/// A risk register entry linked to a DPIA record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedRiskRef {
    pub id: String,
    pub title: String,
}

/// Summary counts over active processing activities for GDPR accountability and readiness views.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingRegisterSummary {
    pub total_active: i64,
    pub controller_count: i64,
    pub processor_count: i64,
    pub without_legal_basis: i64,
    pub without_retention: i64,
    pub overdue_review: i64,
    pub due_soon_review: i64,
    pub never_reviewed: i64,
    pub dpia_required_pending: i64,
    pub dpia_completed: i64,
    pub all_active_reviewed_within_interval: bool,
}

/// One processing activity revision (current or historical).
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivity {
    pub id: String,
    pub revision: i32,
    pub change: ProcessingActivityChange,
    pub name: String,
    pub purpose: String,
    #[serde(rename = "role")]
    #[sqlx(rename = "role")]
    pub processing_role: ProcessingActivityRole,
    pub status: ProcessingActivityStatus,
    #[schema(required = true)]
    pub legal_basis: Option<ProcessingLegalBasis>,
    #[schema(required = true)]
    pub legal_basis_notes: Option<String>,
    #[schema(required = true)]
    pub controller_details: Option<String>,
    pub categories_of_data_subjects: Vec<String>,
    pub categories_of_personal_data: Vec<String>,
    pub special_categories: bool,
    pub large_scale: bool,
    pub recipients: Vec<String>,
    #[sqlx(json)]
    pub processors: Vec<LinkedVendorRef>,
    #[schema(required = true)]
    pub third_country_transfers: Option<String>,
    #[schema(required = true)]
    pub transfer_safeguard: Option<String>,
    #[schema(required = true)]
    pub retention_period: Option<String>,
    #[sqlx(json)]
    pub security_measures: Vec<LinkedControlRef>,
    #[sqlx(json)]
    pub systems: Vec<LinkedScopeRef>,
    pub owner_member_id: String,
    pub owner_active: bool,
    #[sqlx(json)]
    pub owner: PersonRef,
    pub review_interval_days: i32,
    #[schema(required = true)]
    pub last_reviewed_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub last_reviewed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub review_note: Option<String>,
    #[schema(required = true)]
    pub next_review_due_on: Option<NaiveDate>,
    #[sqlx(try_from = "String")]
    pub review_state: ProcessingReviewState,
    pub overdue: bool,
    #[sqlx(try_from = "String")]
    pub dpia_status: DpiaStatus,
    pub dpia_screening_stale: bool,
    pub created_by_member_id: String,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
    pub revised_by_member_id: String,
    #[sqlx(json)]
    pub revised_by: PersonRef,
    pub revised_at: DateTime<Utc>,
}

/// One recorded DPIA screening decision for a processing activity.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DpiaScreening {
    pub id: String,
    pub activity_id: String,
    pub activity_revision: i32,
    #[sqlx(json)]
    pub answers: DpiaScreeningAnswers,
    pub outcome: DpiaScreeningOutcome,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub approver_member_id: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub approver: Option<PersonRef>,
    /// Approved without an independent approver in a workspace with one active operator.
    pub single_operator: bool,
    /// Sent to its approver, whose approval is a later screening. It changes nothing by itself.
    pub awaiting_approval: bool,
    /// Who submitted the screening that the approver approved.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub submitted_by: Option<PersonRef>,
    /// When they submitted it.
    #[schema(required = true)]
    pub submitted_at: Option<DateTime<Utc>>,
    pub screened_by_member_id: String,
    #[sqlx(json)]
    pub screened_by: PersonRef,
    pub screened_at: DateTime<Utc>,
}

/// One recorded DPIA assessment for an activity whose screening required a DPIA.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DpiaRecord {
    pub id: String,
    pub activity_id: String,
    pub version: i32,
    pub screening_id: String,
    pub description: String,
    pub necessity_and_proportionality: String,
    #[sqlx(json)]
    pub risks: Vec<LinkedRiskRef>,
    pub measures: String,
    /// Null only for assessments recorded before residual risk was collected.
    #[schema(required = true)]
    pub residual_risk: Option<String>,
    #[schema(required = true)]
    pub dpo_advice: Option<String>,
    /// The decision, or the proposed one while the version waits for its approver.
    pub decision: DpiaDecision,
    pub approver_member_id: String,
    #[sqlx(json)]
    pub approver: PersonRef,
    /// Approved without an independent approver in a workspace with one active operator.
    pub single_operator: bool,
    /// Sent to its approver, whose approval is the next version. It carries no decision.
    pub awaiting_approval: bool,
    /// Who submitted the version that the approver approved.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub submitted_by: Option<PersonRef>,
    /// When they submitted it.
    #[schema(required = true)]
    pub submitted_at: Option<DateTime<Utc>>,
    /// Null while the version waits for its approver.
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    pub recorded_by_member_id: String,
    #[sqlx(json)]
    pub recorded_by: PersonRef,
    pub recorded_at: DateTime<Utc>,
}

/// Metadata for a saved deterministic Article 30 register export snapshot.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityExportSummary {
    pub id: String,
    #[serde(rename = "role")]
    #[sqlx(rename = "role")]
    pub processing_role: ProcessingActivityRole,
    pub article: String,
    pub format: ProcessingExportFormat,
    #[schema(required = true)]
    pub as_of: Option<String>,
    #[schema(required = true)]
    pub state_revised_at: Option<DateTime<Utc>>,
    pub activity_count: i32,
    pub content_digest: String,
    pub byte_size: i64,
    pub created_by_member_id: String,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
}

impl NamesPeople for ProcessingActivityExportSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.created_by]
    }
}

/// A saved Article 30 export selected for an audit engagement.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementProcessingExport {
    pub engagement_id: String,
    pub export: ProcessingActivityExportSummary,
    pub selected_by_member_id: String,
    pub selected_by: PersonRef,
    pub selected_at: DateTime<Utc>,
}

impl NamesPeople for EngagementProcessingExport {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut refs = self.export.people();
        refs.push(&mut self.selected_by);
        refs
    }
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListActivitiesQuery {
    /// Use nextBefore from the preceding page; cannot be combined with page.
    pub before: Option<String>,
    /// 1-based page number; cannot be combined with before.
    pub page: Option<String>,
    /// Case-insensitive search across name, purpose, and controller details.
    pub q: Option<String>,
    /// Filter by controller or processor role.
    #[serde(rename = "role")]
    #[param(inline)]
    pub processing_role: Option<ProcessingActivityRole>,
    /// Filter by status: active (default), retired, or all.
    #[param(inline)]
    pub status: Option<ProcessingActivityStatusFilter>,
    /// Filter by server-computed review state.
    #[param(inline)]
    pub review_state: Option<ProcessingReviewState>,
    /// Filter by derived DPIA status.
    #[param(inline)]
    pub dpia_status: Option<DpiaStatus>,
    /// When true, return only controller activities with no recorded legal basis.
    pub missing_legal_basis: Option<bool>,
    /// When true, return only controller activities with no recorded retention period.
    pub missing_retention: Option<bool>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PagedQuery {
    /// Use nextBefore from the preceding page.
    pub before: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DirectExportQuery {
    /// Controller (Art. 30(1)) or processor (Art. 30(2)) view.
    #[serde(rename = "role")]
    #[param(inline)]
    pub processing_role: ProcessingActivityRole,
    /// Attachment format: csv or json.
    #[param(inline)]
    pub format: ProcessingExportFormat,
    /// Optional point-in-time UTC date (YYYY-MM-DD, end of day) or RFC 3339 timestamp.
    pub as_of: Option<String>,
    /// What stands between the cells of a CSV file: comma (default) or semicolon.
    #[serde(default)]
    #[param(inline, required = false)]
    pub separator: CsvSeparator,
}

// ---------------------------------------------------------------------------
// Request payloads
// ---------------------------------------------------------------------------

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateProcessingActivity {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(min_length = 1, max_length = 160)]
    pub name: String,
    #[schema(min_length = 1, max_length = 2000)]
    pub purpose: String,
    #[serde(rename = "role")]
    pub processing_role: ProcessingActivityRole,
    #[serde(default)]
    pub legal_basis: Option<ProcessingLegalBasis>,
    #[serde(default)]
    pub legal_basis_notes: Option<String>,
    #[serde(default)]
    pub controller_details: Option<String>,
    #[serde(default)]
    pub categories_of_data_subjects: Vec<String>,
    #[serde(default)]
    pub categories_of_personal_data: Vec<String>,
    #[serde(default)]
    pub special_categories: bool,
    #[serde(default)]
    pub large_scale: bool,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub processor_vendor_ids: Vec<String>,
    #[serde(default)]
    pub third_country_transfers: Option<String>,
    #[serde(default)]
    pub transfer_safeguard: Option<String>,
    #[serde(default)]
    pub retention_period: Option<String>,
    #[serde(default)]
    pub security_control_ids: Vec<String>,
    #[serde(default)]
    pub system_scope_entry_ids: Vec<String>,
    pub owner_member_id: String,
    #[schema(minimum = 1, maximum = 65535)]
    pub review_interval_days: i32,
    #[serde(default)]
    pub last_reviewed_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseProcessingActivity {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    #[schema(min_length = 1, max_length = 160)]
    pub name: String,
    #[schema(min_length = 1, max_length = 2000)]
    pub purpose: String,
    #[serde(rename = "role")]
    pub processing_role: ProcessingActivityRole,
    #[serde(default)]
    pub status: Option<ProcessingActivityStatus>,
    #[serde(default)]
    pub legal_basis: Option<ProcessingLegalBasis>,
    #[serde(default)]
    pub legal_basis_notes: Option<String>,
    #[serde(default)]
    pub controller_details: Option<String>,
    #[serde(default)]
    pub categories_of_data_subjects: Vec<String>,
    #[serde(default)]
    pub categories_of_personal_data: Vec<String>,
    #[serde(default)]
    pub special_categories: bool,
    #[serde(default)]
    pub large_scale: bool,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub processor_vendor_ids: Vec<String>,
    #[serde(default)]
    pub third_country_transfers: Option<String>,
    #[serde(default)]
    pub transfer_safeguard: Option<String>,
    #[serde(default)]
    pub retention_period: Option<String>,
    #[serde(default)]
    pub security_control_ids: Vec<String>,
    #[serde(default)]
    pub system_scope_entry_ids: Vec<String>,
    pub owner_member_id: String,
    #[schema(minimum = 1, maximum = 65535)]
    pub review_interval_days: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordActivityReview {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    #[serde(default)]
    pub reviewed_on: Option<NaiveDate>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeActivityOwner {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    pub owner_member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeActivityReviewInterval {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    #[schema(minimum = 1, maximum = 65535)]
    pub review_interval_days: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeActivityStatus {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    pub status: ProcessingActivityStatus,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordDpiaScreening {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub answers: DpiaScreeningAnswers,
    pub outcome: DpiaScreeningOutcome,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub approver_member_id: Option<String>,
    /// Approve a DPIA screening without an independent approver when the caller is the sole
    /// active operator in the workspace. Refused when another active operator exists or when
    /// `approverMemberId` is absent or names someone else.
    #[serde(default)]
    pub single_operator: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordDpia {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(min_length = 1, max_length = 16000)]
    pub description: String,
    #[schema(min_length = 1, max_length = 16000)]
    pub necessity_and_proportionality: String,
    #[serde(default)]
    pub risk_ids: Vec<String>,
    #[schema(min_length = 1, max_length = 16000)]
    pub measures: String,
    #[schema(min_length = 1, max_length = 16000)]
    pub residual_risk: String,
    #[serde(default)]
    #[schema(max_length = 16000)]
    pub dpo_advice: Option<String>,
    pub decision: DpiaDecision,
    pub approver_member_id: String,
    /// Approve a DPIA record without an independent approver when the caller is the sole
    /// active operator in the workspace. Refused when another active operator exists or when
    /// `approverMemberId` names someone else.
    #[serde(default)]
    pub single_operator: bool,
    /// The `version` of the DPIA record of the activity's latest screening as it was read, or 0 when it had none;
    /// when another version was saved since, or the activity was screened again, this one is refused.
    #[schema(required = true, value_type = i32, minimum = 0)]
    #[serde(default)]
    pub expected_version: Option<i32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateProcessingActivityExport {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(rename = "role")]
    pub processing_role: ProcessingActivityRole,
    pub format: ProcessingExportFormat,
    #[serde(default)]
    pub as_of: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectEngagementProcessingExport {
    pub workspace_id: String,
    pub member_id: String,
    pub export_id: String,
}

// ---------------------------------------------------------------------------
// Response envelopes
// ---------------------------------------------------------------------------

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityPage {
    pub access: Member,
    pub summary: ProcessingRegisterSummary,
    pub activities: Vec<ProcessingActivity>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityResponse {
    pub access: Member,
    pub activity: ProcessingActivity,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityDetail {
    pub access: Member,
    pub activity: ProcessingActivity,
    #[schema(required = true)]
    pub latest_screening: Option<DpiaScreening>,
    #[schema(required = true)]
    pub latest_dpia: Option<DpiaRecord>,
    /// The newest screening while it waits for its approver.
    #[schema(required = true)]
    pub waiting_screening: Option<DpiaScreening>,
    /// The newest DPIA version when it was sent for approval and nobody decided it. Its approver can approve it while its screening is the latest one.
    #[schema(required = true)]
    pub waiting_dpia: Option<DpiaRecord>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityRevisionPage {
    pub access: Member,
    pub revisions: Vec<ProcessingActivity>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DpiaScreeningResponse {
    pub access: Member,
    pub activity: ProcessingActivity,
    pub screening: DpiaScreening,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DpiaScreeningPage {
    pub access: Member,
    pub screenings: Vec<DpiaScreening>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DpiaRecordResponse {
    pub access: Member,
    pub activity: ProcessingActivity,
    pub record: DpiaRecord,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DpiaRecordPage {
    pub access: Member,
    pub records: Vec<DpiaRecord>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityExportResponse {
    pub access: Member,
    pub export: ProcessingActivityExportSummary,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingActivityExportPage {
    pub access: Member,
    pub exports: Vec<ProcessingActivityExportSummary>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementProcessingExportResponse {
    pub access: Member,
    pub selection: EngagementProcessingExport,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementProcessingExportPage {
    pub access: Member,
    pub exports: Vec<EngagementProcessingExport>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}
