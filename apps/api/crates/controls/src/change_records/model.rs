use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use open_compliance_core::invalid_field::InField;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::{IntoParams, ToSchema};

pub use open_compliance_parsers::change_records::{
    ChangeCategory, ChangeOutcome, ChangeType, TICKET_REF_MAX, has_happened, valid_day,
    valid_timestamp,
};

use crate::{
    AppError,
    access::Member,
    errors::invalid,
    evidence_documents::NamesDocuments,
    limits::{TEXT_MAX, TITLE_MAX},
    people::{NamesPeople, PersonRef},
    valid_id,
    validation::{optional_text, positive_id, text},
};

/// Minimum workspace emergency post-implementation approval window (positive whole number of hours;
/// no default and no upper bound).
pub const EMERGENCY_WINDOW_MIN_HOURS: i32 = 1;
pub const CHECKLIST_LEN: usize = 6;
pub const SOURCE_NAME_MAX: usize = TITLE_MAX;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "change_record_state", rename_all = "snake_case")]
pub enum ChangeState {
    Draft,
    AwaitingApproval,
    Approved,
    Implemented,
    ImplementedWithoutApproval,
    Closed,
    /// Approved, then ended with a reason without ever being carried out.
    NotCarriedOut,
    Rejected,
}

impl ChangeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Approved => "approved",
            Self::Implemented => "implemented",
            Self::ImplementedWithoutApproval => "implemented_without_approval",
            Self::Closed => "closed",
            Self::NotCarriedOut => "not_carried_out",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "change_record_source", rename_all = "snake_case")]
pub enum ChangeSource {
    Manual,
    CsvImport,
    AutomationApi,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum EmergencyApprovalStatus {
    NotApplicable,
    Pending,
    Overdue,
    Approved,
    ApprovedOnTime,
    ApprovedLate,
    Rejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ChangeHistoryAction {
    Created,
    Edited,
    Submitted,
    ReturnedToDraft,
    Approved,
    Rejected,
    Implemented,
    ImplementedWithoutApproval,
    Closed,
    ClosedWithoutApproval,
    NotCarriedOut,
    Imported,
    ApiRecorded,
}

impl ChangeHistoryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Edited => "edited",
            Self::Submitted => "submitted",
            Self::ReturnedToDraft => "returned_to_draft",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Implemented => "implemented",
            Self::ImplementedWithoutApproval => "implemented_without_approval",
            Self::Closed => "closed",
            Self::ClosedWithoutApproval => "closed_without_approval",
            Self::NotCarriedOut => "not_carried_out",
            Self::Imported => "imported",
            Self::ApiRecorded => "api_recorded",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "program_scope_kind", rename_all = "snake_case")]
pub enum ChangeSystemKind {
    System,
    Entity,
    Environment,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeRecord {
    pub id: String,
    pub title: String,
    pub description: String,
    #[schema(required = true)]
    pub system_scope_entry_id: Option<String>,
    #[schema(required = true)]
    pub system_name: Option<String>,
    #[schema(required = true)]
    pub system_kind: Option<ChangeSystemKind>,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    pub state: ChangeState,
    pub implemented_without_approval: bool,
    pub requester_member_id: String,
    /// Only on workspace details awaiting review. A service account's creator is not independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewer_is_independent: Option<bool>,
    /// Only on workspace details awaiting review. Whether an independent approver exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub independent_approver_available: Option<bool>,
    #[sqlx(json)]
    pub requester: PersonRef,
    #[schema(required = true)]
    pub planned_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub actual_at: Option<DateTime<Utc>>,
    pub risk_impact_note: String,
    pub testing_note: String,
    pub rollback_plan: String,
    #[schema(required = true)]
    pub linked_ticket_ref: Option<String>,
    pub checklist: Vec<bool>,
    pub source: ChangeSource,
    #[schema(required = true)]
    pub source_name: Option<String>,
    #[schema(required = true)]
    pub imported_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub external_ref: Option<String>,
    #[schema(required = true)]
    pub submitted_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub submitted_by: Option<PersonRef>,
    #[schema(required = true)]
    pub approved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub approved_by: Option<PersonRef>,
    #[schema(required = true)]
    pub approval_note: Option<String>,
    #[schema(required = true)]
    pub rejected_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub rejected_by: Option<PersonRef>,
    #[schema(required = true)]
    pub rejection_reason: Option<String>,
    #[schema(required = true)]
    pub implemented_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub implemented_by: Option<PersonRef>,
    #[schema(required = true)]
    pub outcome: Option<ChangeOutcome>,
    #[schema(required = true)]
    pub implementation_notes: Option<String>,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub closed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub closure_note: Option<String>,
    #[schema(required = true)]
    pub emergency_approval_window_hours: Option<i32>,
    #[schema(required = true)]
    pub emergency_approval_due_at: Option<DateTime<Utc>>,
    pub emergency_approval_status: EmergencyApprovalStatus,
    pub evidence_document_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl NamesPeople for ChangeRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.requester];
        if let Some(p) = &mut self.submitted_by {
            people.push(p);
        }
        if let Some(p) = &mut self.approved_by {
            people.push(p);
        }
        if let Some(p) = &mut self.rejected_by {
            people.push(p);
        }
        if let Some(p) = &mut self.implemented_by {
            people.push(p);
        }
        if let Some(p) = &mut self.closed_by {
            people.push(p);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSettings {
    #[schema(required = true)]
    pub emergency_approval_window_hours: Option<i32>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub updated_by: Option<PersonRef>,
}

impl NamesPeople for ChangeSettings {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.updated_by.iter_mut().collect()
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSystemChoice {
    pub id: String,
    pub name: String,
    pub kind: ChangeSystemKind,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEvidenceDocument {
    pub document_id: String,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub title: Option<String>,
    pub classification: String,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub file_name: Option<String>,
    pub version: i32,
    /// Absent when the member may not read the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub digest: Option<String>,
    pub linked_at: DateTime<Utc>,
    #[sqlx(json)]
    pub linked_by: PersonRef,
}

impl NamesDocuments for ChangeEvidenceDocument {
    const APPROVAL_OPENS: bool = true;

    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        vec![&mut self.title, &mut self.file_name]
    }
}

impl NamesPeople for ChangeEvidenceDocument {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.linked_by]
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeHistoryEvent {
    pub id: String,
    pub action: ChangeHistoryAction,
    #[sqlx(json)]
    pub actor: PersonRef,
    pub occurred_at: DateTime<Utc>,
    #[schema(required = true)]
    pub from_state: Option<ChangeState>,
    pub to_state: ChangeState,
    #[schema(required = true)]
    pub note: Option<String>,
}

impl NamesPeople for ChangeHistoryEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.actor]
    }
}

// --- Query & Response wrappers ---

/// Whose approved changes without a recorded implementation to list, as My work asks for them.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeWork {
    /// The signed-in member's own, and those whose requester may not record an implementation.
    Mine,
    Everyone,
    /// Those whose requester may not record an implementation.
    NoOwner,
}

/// When the implementation of an approved change is due, as My work groups it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeWorkState {
    Overdue,
    DueToday,
    DueSoon,
    Upcoming,
    /// No planned day is recorded.
    Waiting,
}

impl ChangeWorkState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Overdue => "overdue",
            Self::DueToday => "due_today",
            Self::DueSoon => "due_soon",
            Self::Upcoming => "upcoming",
            Self::Waiting => "waiting",
        }
    }
}

/// Sort order of the change register page.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSort {
    /// Newest change records first (by change ID descending).
    #[default]
    Newest,
    /// Title A to Z (case-insensitive), then newest first.
    TitleAsc,
    /// Title Z to A (case-insensitive), then newest first.
    TitleDesc,
    /// Latest change date first (actual, else planned, else recorded), then newest first.
    DateDesc,
    /// Earliest change date first (actual, else planned, else recorded), then newest first.
    DateAsc,
    /// Changes awaiting approval first, then the other open changes, then the finished
    /// ones; each group by planned date, earliest first (no planned date last), then newest first.
    NeedsAction,
}

impl ChangeSort {
    pub(super) const fn order_sql(self) -> &'static str {
        match self {
            Self::Newest => "c.id DESC",
            Self::TitleAsc => "lower(c.title) ASC, c.title ASC, c.id DESC",
            Self::TitleDesc => "lower(c.title) DESC, c.title DESC, c.id DESC",
            Self::DateDesc => "COALESCE(c.actual_at, c.planned_at, c.created_at) DESC, c.id DESC",
            Self::DateAsc => "COALESCE(c.actual_at, c.planned_at, c.created_at) ASC, c.id DESC",
            Self::NeedsAction => {
                "CASE WHEN c.state = 'awaiting_approval' THEN 0 \
                      WHEN c.state IN ('closed', 'not_carried_out', 'rejected') THEN 2 \
                      ELSE 1 END ASC, \
                 c.planned_at ASC NULLS LAST, c.id DESC"
            }
        }
    }
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListChangesQuery {
    /// Start UTC date of the period (inclusive, YYYY-MM-DD).
    pub from: Option<NaiveDate>,
    /// End UTC date of the period (inclusive, YYYY-MM-DD).
    pub to: Option<NaiveDate>,
    #[param(inline)]
    pub state: Option<ChangeState>,
    #[param(inline)]
    pub change_type: Option<ChangeType>,
    #[param(inline)]
    pub category: Option<ChangeCategory>,
    pub system_id: Option<String>,
    #[param(inline)]
    pub source: Option<ChangeSource>,
    /// Only approved changes whose implementation is not recorded, as My work lists them.
    #[param(inline)]
    pub work: Option<ChangeWork>,
    /// With work: only the changes in one of My work's groups.
    #[param(inline)]
    pub work_state: Option<ChangeWorkState>,
    pub q: Option<String>,
    /// Copy nextAfter from the preceding page (default newest order only; cannot be combined with
    /// page).
    pub after: Option<String>,
    /// Order of the page: newest (default), title_asc, title_desc, date_desc, date_asc or needs_action.
    #[param(inline)]
    pub sort: Option<ChangeSort>,
    /// 1-based page number; cannot be combined with after.
    pub page: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct SystemsQuery {
    /// Copy nextAfter from the preceding page.
    pub after: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DetailQuery {
    /// Copy nextHistoryBefore from the preceding detail response to page older history events.
    pub before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeRecordPage {
    pub access: Member,
    pub changes: Vec<ChangeRecord>,
    pub total: i64,
    /// Names the approved changes the filters match, for members who may end them. Null unless the state filter is `approved`.
    #[schema(required = true)]
    pub matching_digest: Option<String>,
    #[schema(required = true)]
    pub next_after: Option<String>,
    /// Whether another page follows under the active period, filters and sort.
    pub has_more: bool,
    pub settings: ChangeSettings,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeRecordResponse {
    pub access: Member,
    pub change: ChangeRecord,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeRecordDetailResponse {
    pub access: Member,
    pub change: ChangeRecord,
    pub evidence_documents: Vec<ChangeEvidenceDocument>,
    pub history: Vec<ChangeHistoryEvent>,
    #[schema(required = true)]
    pub next_history_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeImplementationResponse {
    pub access: Member,
    pub change: ChangeRecord,
    pub evidence_documents: Vec<ChangeEvidenceDocument>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSystemsPage {
    pub access: Member,
    pub systems: Vec<ChangeSystemChoice>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSettingsResponse {
    pub access: Member,
    pub settings: ChangeSettings,
}

// --- Request payloads ---

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateChangeRecord {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub system_scope_entry_id: Option<String>,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    #[serde(default)]
    pub planned_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub risk_impact_note: Option<String>,
    #[serde(default)]
    pub testing_note: Option<String>,
    #[serde(default)]
    pub rollback_plan: Option<String>,
    #[serde(default)]
    pub linked_ticket_ref: Option<String>,
    #[serde(default)]
    pub checklist: Option<Vec<bool>>,
    /// When true, submit the change immediately after creating it.
    #[serde(default)]
    pub submit: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateChangeRecord {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub system_scope_entry_id: Option<String>,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    #[serde(default)]
    pub planned_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub risk_impact_note: Option<String>,
    #[serde(default)]
    pub testing_note: Option<String>,
    #[serde(default)]
    pub rollback_plan: Option<String>,
    #[serde(default)]
    pub linked_ticket_ref: Option<String>,
    #[serde(default)]
    pub checklist: Option<Vec<bool>>,
    /// The record's `updatedAt` as it was read; a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitChangeRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// The record's `updatedAt` as it was read; a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnChangeToDraftRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveChangeRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub note: Option<String>,
    /// The record's `updatedAt` as the approver read it; a decision on a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RejectChangeRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub reason: String,
    /// The record's `updatedAt` as the approver read it; a decision on a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImplementChangeRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub actual_at: DateTime<Utc>,
    pub outcome: ChangeOutcome,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub evidence_document_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseChangeRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeNotCarriedOutRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub reason: String,
}

/// Ends several approved changes with one reason: the named ones, or every one a filter of the register matches.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangesNotCarriedOutRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub reason: String,
    /// One to 30 distinct changes; leave empty with `matching`.
    #[serde(default)]
    #[schema(max_items = 30)]
    pub change_ids: Vec<String>,
    #[serde(default)]
    pub matching: Option<MatchingChanges>,
}

/// The register's filters, and the approved changes the member saw them match.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MatchingChanges {
    /// The list's `matchingDigest`. Another set of changes is refused.
    pub digest: String,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
    pub change_type: Option<ChangeType>,
    pub category: Option<ChangeCategory>,
    pub source: Option<ChangeSource>,
    pub work: Option<ChangeWork>,
    pub work_state: Option<ChangeWorkState>,
    pub q: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangesNotCarriedOutResponse {
    pub access: Member,
    /// How many changes the request ended.
    pub count: i64,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateChangeSettings {
    pub emergency_approval_window_hours: i32,
}

// --- Validated / normalized domain helpers ---

pub struct ValidChangeFields {
    pub title: String,
    pub description: String,
    pub system_scope_entry_id: Option<i64>,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    pub planned_at: Option<DateTime<Utc>>,
    pub risk_impact_note: String,
    pub testing_note: String,
    pub rollback_plan: String,
    pub linked_ticket_ref: Option<String>,
    pub checklist: Vec<bool>,
}

pub(crate) fn optional_bounded_text(
    value: Option<&str>,
    max: usize,
) -> Result<Option<String>, AppError> {
    optional_text(value, max)
}

pub(crate) fn empty_or_bounded_text(value: Option<&str>, max: usize) -> Result<String, AppError> {
    Ok(optional_bounded_text(value, max)?.unwrap_or_default())
}

pub(crate) fn validate_checklist(value: Option<Vec<bool>>) -> Result<Vec<bool>, AppError> {
    match value {
        None => Ok(vec![false; CHECKLIST_LEN]),
        Some(steps) if steps.len() == CHECKLIST_LEN => Ok(steps),
        Some(_) => Err(invalid()),
    }
}

pub(crate) fn parse_optional_record_id(value: Option<&str>) -> Result<Option<i64>, AppError> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(positive_id)
        .transpose()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_change_fields(
    title: &str,
    description: &str,
    system_scope_entry_id: Option<&str>,
    category: ChangeCategory,
    change_type: ChangeType,
    planned_at: Option<DateTime<Utc>>,
    risk_impact_note: Option<&str>,
    testing_note: Option<&str>,
    rollback_plan: Option<&str>,
    linked_ticket_ref: Option<&str>,
    checklist: Option<Vec<bool>>,
) -> Result<ValidChangeFields, AppError> {
    let title = text(title, TITLE_MAX).in_field("title")?;
    let description = empty_or_bounded_text(Some(description), TEXT_MAX).in_field("description")?;
    let system_scope_entry_id =
        parse_optional_record_id(system_scope_entry_id).in_field("systemScopeEntryId")?;
    let planned_at = planned_at
        .map(valid_timestamp)
        .transpose()
        .in_field("plannedAt")?;
    let risk_impact_note =
        empty_or_bounded_text(risk_impact_note, TEXT_MAX).in_field("riskImpactNote")?;
    let testing_note = empty_or_bounded_text(testing_note, TEXT_MAX).in_field("testingNote")?;
    let rollback_plan = empty_or_bounded_text(rollback_plan, TEXT_MAX).in_field("rollbackPlan")?;
    let linked_ticket_ref =
        optional_bounded_text(linked_ticket_ref, TICKET_REF_MAX).in_field("linkedTicketRef")?;
    let checklist = validate_checklist(checklist).in_field("checklist")?;
    Ok(ValidChangeFields {
        title,
        description,
        system_scope_entry_id,
        category,
        change_type,
        planned_at,
        risk_impact_note,
        testing_note,
        rollback_plan,
        linked_ticket_ref,
        checklist,
    })
}

pub(crate) fn validate_request_id(request_id: &str) -> Result<String, AppError> {
    if valid_id(request_id) {
        Ok(request_id.to_owned())
    } else {
        Err(invalid())
    }
}

/// Computes the post-implementation approval deadline for an emergency change using checked
/// arithmetic against the workspace's configured window.
pub(crate) fn emergency_due_at(
    actual_at: DateTime<Utc>,
    window_hours: i32,
) -> Result<DateTime<Utc>, AppError> {
    if window_hours < EMERGENCY_WINDOW_MIN_HOURS {
        return Err(invalid());
    }
    let delta = TimeDelta::try_hours(i64::from(window_hours)).ok_or_else(invalid)?;
    let due = actual_at.checked_add_signed(delta).ok_or_else(invalid)?;
    valid_timestamp(due)
}

pub(crate) fn validate_evidence_document_ids(ids: &[String]) -> Result<Vec<i64>, AppError> {
    let mut parsed = Vec::with_capacity(ids.len());
    for raw in ids {
        parsed.push(positive_id(raw)?);
    }
    parsed.sort_unstable();
    parsed.dedup();
    Ok(parsed)
}

/// Names the set of changes `ids`, which must be in ascending order.
pub fn matching_digest(ids: &[i64]) -> Result<String, AppError> {
    let encoded = serde_json::to_vec(ids).map_err(|_| invalid())?;
    Ok(sha256_hex(&encoded))
}

pub fn sha256_digest<T: Serialize>(domain: &str, payload: &T) -> Result<Vec<u8>, AppError> {
    let encoded = serde_json::to_vec(payload).map_err(|_| invalid())?;
    Ok(Sha256::new()
        .chain_update(domain.as_bytes())
        .chain_update([0])
        .chain_update(&encoded)
        .finalize()
        .to_vec())
}
