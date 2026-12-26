//! Data types, DTO schemas, and input normalization for Data Subject Requests (IAN-97).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::deadline::{DeadlineError, MAX_RETENTION_DAYS, MIN_RETENTION_DAYS, valid_calendar_date};
pub use crate::validation::optional_text;
use crate::{
    AppError, ErrorCode,
    access::Member,
    audit_engagement::MAX_SELECTIONS,
    errors::{conflict, forbidden, invalid, invalid_code, not_found},
    evidence_retention::types::{
        EvidenceRetentionClass, MAX_RECORD_ID_LEN, RetentionBlocker, RetentionTombstone,
    },
    evidence_store::MAX_OBJECT_BYTES,
    limits::{BODY_LIMIT as CORE_BODY_LIMIT, EXTERNAL_CODE_MAX, TEXT_MAX, TITLE_MAX},
    people::{NamesPeople, PersonRef},
    remediation_tasks::store::FindingRemediation,
    system_accounts::SystemAccountState,
    valid_id,
    validation::{positive_id, single_line_text, stated, text},
};

pub const BODY_LIMIT: usize = CORE_BODY_LIMIT;
pub const NOTE_MAX: usize = TEXT_MAX;
/// RFC 5321 maximum email address length (`members::types::CONTACT_EMAIL_MAX_CHARS`).
pub const EMAIL_MAX: usize = crate::limits::EMAIL_MAX;
pub const IDENTIFYING_NOTES_MAX: usize = TEXT_MAX;
pub const REQUESTER_REF_MAX: usize = EXTERNAL_CODE_MAX;
pub const MAX_AFFECTED_SYSTEMS: usize = MAX_SELECTIONS;
pub const MAX_EXPORT_BYTES: usize = MAX_OBJECT_BYTES;
/// Derived body limit for create/update payloads so every valid combination of UTF-8 fields fits
/// (`summary`, `identityVerificationMethod`, `requesterDetails`, and `affectedSystemIds`).
pub const CREATE_UPDATE_BODY_LIMIT: usize = BODY_LIMIT
    + (TITLE_MAX + EMAIL_MAX + NOTE_MAX + IDENTIFYING_NOTES_MAX + TEXT_MAX + NOTE_MAX) * 4
    + MAX_AFFECTED_SYSTEMS * 32;
/// Derived body limit for `/workflow` payloads (`art19RecipientsNote` plus up to
/// `MAX_AFFECTED_SYSTEMS` per-system notes of `NOTE_MAX` UTF-8 characters).
pub const WORKFLOW_BODY_LIMIT: usize = BODY_LIMIT + MAX_AFFECTED_SYSTEMS * (NOTE_MAX * 4 + 256);
/// Derived body limit for `/response` payloads (four `TEXT_MAX` UTF-8 fields plus metadata).
pub const RESPONSE_BODY_LIMIT: usize = BODY_LIMIT + 4 * TEXT_MAX * 4;
/// Derived body limit for `/accept` payloads (up to `MAX_AFFECTED_SYSTEMS` per-system assignees).
pub const ACCEPT_BODY_LIMIT: usize = BODY_LIMIT + MAX_AFFECTED_SYSTEMS * 128;

/// The 7 GDPR Articles 15-22 data subject right types (from the DSR research playbook).
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DsrRightType {
    /// Art. 15 Right of access
    Access,
    /// Art. 16 Right to rectification
    Rectification,
    /// Art. 17 Right to erasure
    Erasure,
    /// Art. 18 Right to restriction of processing
    Restriction,
    /// Art. 20 Right to data portability
    Portability,
    /// Art. 21 Right to object
    Objection,
    /// Art. 22 Human intervention on solely automated decisions
    AutomatedDecisionReview,
}

impl DsrRightType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Rectification => "rectification",
            Self::Erasure => "erasure",
            Self::Restriction => "restriction",
            Self::Portability => "portability",
            Self::Objection => "objection",
            Self::AutomatedDecisionReview => "automated_decision_review",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "access" => Some(Self::Access),
            "rectification" => Some(Self::Rectification),
            "erasure" => Some(Self::Erasure),
            "restriction" => Some(Self::Restriction),
            "portability" => Some(Self::Portability),
            "objection" => Some(Self::Objection),
            "automated_decision_review" => Some(Self::AutomatedDecisionReview),
            _ => None,
        }
    }

    /// GDPR Art. 19 recipient notification applies to rectification, erasure, and restriction.
    pub const fn requires_art19_check(self) -> bool {
        matches!(
            self,
            Self::Rectification | Self::Erasure | Self::Restriction
        )
    }

    /// Accepting a rectification, erasure, or restriction request opens one remediation task per
    /// affected system (IAN-483).
    pub const fn requires_system_tasks(self) -> bool {
        matches!(
            self,
            Self::Rectification | Self::Erasure | Self::Restriction
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrIntakeChannel {
    Email,
    WebForm,
    SupportTicket,
    Postal,
    Verbal,
    Other,
}

impl DsrIntakeChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::WebForm => "web_form",
            Self::SupportTicket => "support_ticket",
            Self::Postal => "postal",
            Self::Verbal => "verbal",
            Self::Other => "other",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "email" => Some(Self::Email),
            "web_form" => Some(Self::WebForm),
            "support_ticket" => Some(Self::SupportTicket),
            "postal" => Some(Self::Postal),
            "verbal" => Some(Self::Verbal),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrProcessingRole {
    Controller,
    Processor,
}

impl DsrProcessingRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::Processor => "processor",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "controller" => Some(Self::Controller),
            "processor" => Some(Self::Processor),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrRequesterType {
    CustomerUser,
    Employee,
    Applicant,
    Prospect,
    Other,
}

impl DsrRequesterType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CustomerUser => "customer_user",
            Self::Employee => "employee",
            Self::Applicant => "applicant",
            Self::Prospect => "prospect",
            Self::Other => "other",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "customer_user" => Some(Self::CustomerUser),
            "employee" => Some(Self::Employee),
            "applicant" => Some(Self::Applicant),
            "prospect" => Some(Self::Prospect),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrVerificationStatus {
    NotNeeded,
    #[default]
    Pending,
    Requested,
    Verified,
    UnableToVerify,
}

impl DsrVerificationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotNeeded => "not_needed",
            Self::Pending => "pending",
            Self::Requested => "requested",
            Self::Verified => "verified",
            Self::UnableToVerify => "unable_to_verify",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not_needed" => Some(Self::NotNeeded),
            "pending" => Some(Self::Pending),
            "requested" => Some(Self::Requested),
            "verified" => Some(Self::Verified),
            "unable_to_verify" => Some(Self::UnableToVerify),
            _ => None,
        }
    }

    pub const fn satisfies_verification_step(self) -> bool {
        matches!(self, Self::Verified | Self::NotNeeded)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrQueueState {
    OnTrack,
    DueSoon,
    Overdue,
    ClosedOnTime,
    ClosedLate,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrOutcome {
    Fulfilled,
    PartiallyFulfilled,
    Refused,
    Withdrawn,
}

impl DsrOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fulfilled => "fulfilled",
            Self::PartiallyFulfilled => "partially_fulfilled",
            Self::Refused => "refused",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "fulfilled" => Some(Self::Fulfilled),
            "partially_fulfilled" => Some(Self::PartiallyFulfilled),
            "refused" => Some(Self::Refused),
            "withdrawn" => Some(Self::Withdrawn),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrArt19Status {
    NotApplicable,
    Pending,
    Sent,
    ImpossibleOrDisproportionate,
}

impl DsrArt19Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::ImpossibleOrDisproportionate => "impossible_or_disproportionate",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not_applicable" => Some(Self::NotApplicable),
            "pending" => Some(Self::Pending),
            "sent" => Some(Self::Sent),
            "impossible_or_disproportionate" => Some(Self::ImpossibleOrDisproportionate),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrSystemExecutionStatus {
    Pending,
    Completed,
    NotApplicable,
}

impl DsrSystemExecutionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::NotApplicable => "not_applicable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "completed" => Some(Self::Completed),
            "not_applicable" => Some(Self::NotApplicable),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrPauseReason {
    IdentityVerificationWait,
}

impl DsrPauseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityVerificationWait => "identity_verification_wait",
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrSettings {
    /// Due-soon window in days: the workspace's, else the server's (`OPEN_COMPLIANCE_DUE_SOON_DAYS`), or
    /// `null` when there is none.
    #[schema(required = true)]
    pub due_soon_days: Option<u16>,
    /// Workspace-configured retention period in days after closure, or `null` when not set.
    #[schema(required = true)]
    pub retention_days: Option<u16>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrQueueCounts {
    pub total: i64,
    pub open: i64,
    pub on_track: i64,
    pub due_soon: i64,
    pub overdue: i64,
    pub closed_on_time: i64,
    pub closed_late: i64,
    pub eligible_for_retention: i64,
}

/// Restricted identifying requester details — returned ONLY to members holding `privacy:workspace`
/// and physically deleted when a closed request is anonymised.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequesterDetails {
    #[schema(required = true)]
    pub full_name: Option<String>,
    #[schema(required = true)]
    pub contact_email: Option<String>,
    #[schema(required = true)]
    pub contact_details: Option<String>,
    #[schema(required = true)]
    pub identifying_notes: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequesterDetailsInput {
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub contact_email: Option<String>,
    #[serde(default)]
    pub contact_details: Option<String>,
    #[serde(default)]
    pub identifying_notes: Option<String>,
}

impl RequesterDetailsInput {
    pub fn normalize(self) -> Result<Option<Self>, AppError> {
        let full_name = optional_text(self.full_name.as_deref(), TITLE_MAX)?;
        let contact_email = optional_text(self.contact_email.as_deref(), EMAIL_MAX)?;
        let contact_details = optional_text(self.contact_details.as_deref(), NOTE_MAX)?;
        let identifying_notes =
            optional_text(self.identifying_notes.as_deref(), IDENTIFYING_NOTES_MAX)?;
        if full_name.is_none()
            && contact_email.is_none()
            && contact_details.is_none()
            && identifying_notes.is_none()
        {
            Ok(None)
        } else {
            Ok(Some(Self {
                full_name,
                contact_email,
                contact_details,
                identifying_notes,
            }))
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrWorkflowSteps {
    pub intake_done: bool,
    pub verification_done: bool,
    pub assessment_done: bool,
    pub execution_done: bool,
    pub delivery_done: bool,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrClockPause {
    pub id: String,
    pub reason: DsrPauseReason,
    #[schema(required = true)]
    pub note: Option<String>,
    pub paused_on: NaiveDate,
    #[schema(required = true)]
    pub resumed_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub paused_days: Option<i32>,
    pub paused_by: PersonRef,
    #[schema(required = true)]
    pub resumed_by: Option<PersonRef>,
    pub created_at: DateTime<Utc>,
}

impl NamesPeople for DsrClockPause {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.paused_by];
        people.extend(self.resumed_by.as_mut());
        people
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrAffectedSystem {
    pub scope_entry_id: String,
    pub name: String,
    pub kind: String,
    pub execution_status: DsrSystemExecutionStatus,
    #[schema(required = true)]
    pub completed_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub note: Option<String>,
    /// Remediation task opened when the request was accepted; omitted before acceptance or on
    /// request types that do not open system tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub remediation_task: Option<FindingRemediation>,
}

impl NamesPeople for DsrAffectedSystem {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        match &mut self.remediation_task {
            Some(task) => task.people(),
            None => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsrEventKind {
    Created,
    Edited,
    OwnerChanged,
    IdentityUpdated,
    ClockPaused,
    ClockResumed,
    DeadlineExtended,
    WorkflowUpdated,
    Accepted,
    SystemTaskClosed,
    Closed,
    Anonymised,
    EngagementSelected,
    EngagementRemoved,
}

impl DsrEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Edited => "edited",
            Self::OwnerChanged => "owner_changed",
            Self::IdentityUpdated => "identity_updated",
            Self::ClockPaused => "clock_paused",
            Self::ClockResumed => "clock_resumed",
            Self::DeadlineExtended => "deadline_extended",
            Self::WorkflowUpdated => "workflow_updated",
            Self::Accepted => "accepted",
            Self::SystemTaskClosed => "system_task_closed",
            Self::Closed => "closed",
            Self::Anonymised => "anonymised",
            Self::EngagementSelected => "engagement_selected",
            Self::EngagementRemoved => "engagement_removed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "created" => Some(Self::Created),
            "edited" => Some(Self::Edited),
            "owner_changed" => Some(Self::OwnerChanged),
            "identity_updated" => Some(Self::IdentityUpdated),
            "clock_paused" => Some(Self::ClockPaused),
            "clock_resumed" => Some(Self::ClockResumed),
            "deadline_extended" => Some(Self::DeadlineExtended),
            "workflow_updated" => Some(Self::WorkflowUpdated),
            "accepted" => Some(Self::Accepted),
            "system_task_closed" => Some(Self::SystemTaskClosed),
            "closed" => Some(Self::Closed),
            "anonymised" => Some(Self::Anonymised),
            "engagement_selected" => Some(Self::EngagementSelected),
            "engagement_removed" => Some(Self::EngagementRemoved),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrAuditEvent {
    pub id: String,
    pub kind: DsrEventKind,
    pub actor: PersonRef,
    pub occurred_at: DateTime<Utc>,
    #[schema(value_type = Object)]
    pub detail: serde_json::Value,
}

impl NamesPeople for DsrAuditEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.actor]
    }
}

/// Pseudonymised summary row returned on the register list. Never contains identifying PII.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataSubjectRequestSummary {
    pub id: String,
    pub requester_ref: String,
    pub received_on: NaiveDate,
    pub intake_channel: DsrIntakeChannel,
    pub processing_role: DsrProcessingRole,
    pub requester_type: DsrRequesterType,
    pub request_types: Vec<DsrRightType>,
    pub summary: String,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub identity_verification_status: DsrVerificationStatus,
    pub initial_due_on: NaiveDate,
    pub effective_due_on: NaiveDate,
    pub extension_applied: bool,
    pub extension_months: i32,
    pub clock_paused: bool,
    pub total_paused_days: i64,
    pub queue_state: DsrQueueState,
    #[schema(required = true)]
    pub outcome: Option<DsrOutcome>,
    #[schema(required = true)]
    pub responded_on: Option<NaiveDate>,
    pub answered_late: bool,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub anonymised_at: Option<DateTime<Utc>>,
    pub art19_applicable: bool,
    pub art19_notice_status: DsrArt19Status,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl NamesPeople for DataSubjectRequestSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner]
    }
}

/// Complete DSR record. `requesterDetails` is populated ONLY when the caller holds `privacy:workspace`
/// and the request has not been anonymised; otherwise it is omitted.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataSubjectRequestDetail {
    #[serde(flatten)]
    pub base: DataSubjectRequestSummary,
    #[schema(required = true)]
    pub identity_verification_method: Option<String>,
    #[schema(required = true)]
    pub identity_verified_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub extension_reason: Option<String>,
    #[schema(required = true)]
    pub extension_notified_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub extended_due_on: Option<NaiveDate>,
    /// Pause-adjusted end of the initial one-month window during which an Art. 12(3) extension
    /// notification may be sent (`initialDueOn + completedPauseDays`).
    pub extension_notice_due_on: NaiveDate,
    pub deadline_rule_summary: String,
    pub pauses: Vec<DsrClockPause>,
    #[schema(required = true)]
    pub active_pause: Option<DsrClockPause>,
    pub steps: DsrWorkflowSteps,
    #[schema(required = true)]
    pub art19_recipients_note: Option<String>,
    #[schema(required = true)]
    pub art19_notified_on: Option<NaiveDate>,
    pub third_party_rights_redacted: bool,
    #[schema(required = true)]
    pub refusal_reason: Option<String>,
    #[schema(required = true)]
    pub refusal_legal_basis: Option<String>,
    #[schema(required = true)]
    pub response_evidence_ref: Option<String>,
    #[schema(required = true)]
    pub effective_due_on_at_close: Option<NaiveDate>,
    #[schema(required = true)]
    pub closed_by: Option<PersonRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub accepted_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub accepted_by: Option<PersonRef>,
    #[schema(required = true)]
    pub anonymised_by: Option<PersonRef>,
    pub created_by: PersonRef,
    pub updated_by: PersonRef,
    pub affected_systems: Vec<DsrAffectedSystem>,
    pub selected_engagement_ids: Vec<String>,
    pub events: Vec<DsrAuditEvent>,
    pub events_total: i64,
    #[schema(required = true)]
    pub events_next_before: Option<String>,
    /// Restricted identifying details: omitted unless the caller holds `privacy:workspace` and the
    /// record has not been anonymised.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub requester_details: Option<RequesterDetails>,
    /// Immutable digest tombstones created by executing erasure under this DSR.
    pub erasure_tombstones: Vec<RetentionTombstone>,
    /// Targeted records retained during erasure execution together with their legal basis.
    pub erasure_retained_items: Vec<DsrErasureRetainedItem>,
    /// Accounts an erasure under this request kept, because they may be somebody else's who has the
    /// same email address. Empty for a member who may not read people records, and once anonymised.
    pub erasure_kept_accounts: Vec<DsrKeptAccount>,
    /// How many accounts were kept, also for a member who may not see which.
    pub erasure_kept_count: usize,
}

impl NamesPeople for DataSubjectRequestDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = self.base.people();
        people.push(&mut self.created_by);
        people.push(&mut self.updated_by);
        people.extend(self.closed_by.as_mut());
        people.extend(self.accepted_by.as_mut());
        people.extend(self.anonymised_by.as_mut());
        for system in &mut self.affected_systems {
            people.extend(system.people());
        }
        for pause in &mut self.pauses {
            people.extend(pause.people());
        }
        if let Some(active) = &mut self.active_pause {
            people.extend(active.people());
        }
        for event in &mut self.events {
            people.extend(event.people());
        }
        for tombstone in &mut self.erasure_tombstones {
            people.push(&mut tombstone.deleted_by);
        }
        for retained in &mut self.erasure_retained_items {
            people.push(&mut retained.recorded_by);
        }
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataSubjectRequestPage {
    pub access: Member,
    pub can_read_requester_details: bool,
    pub can_manage: bool,
    pub settings: DsrSettings,
    pub counts: DsrQueueCounts,
    pub requests: Vec<DataSubjectRequestSummary>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataSubjectRequestDetailResponse {
    pub access: Member,
    pub can_read_requester_details: bool,
    pub can_manage: bool,
    pub settings: DsrSettings,
    pub request: DataSubjectRequestDetail,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequesterDetailsResponse {
    pub access: Member,
    pub dsr_id: String,
    pub requester_ref: String,
    #[schema(required = true)]
    pub anonymised_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub requester_details: Option<RequesterDetails>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrSettingsResponse {
    pub access: Member,
    pub settings: DsrSettings,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrEventPage {
    pub access: Member,
    pub events: Vec<DsrAuditEvent>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrRetentionRunResult {
    pub access: Member,
    #[schema(required = true)]
    pub retention_days: Option<u16>,
    #[schema(required = true)]
    pub cutoff_date: Option<NaiveDate>,
    pub anonymised_count: i64,
    pub anonymised_ids: Vec<String>,
}

/// Strictly pseudonymised period export for audit evidence and quarterly timeliness summaries.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrPeriodExport {
    #[schema(minimum = 1, maximum = 1)]
    pub format_version: u8,
    pub pseudonymised_only: bool,
    pub workspace_id: String,
    pub period_from: NaiveDate,
    pub period_until: NaiveDate,
    pub exported_at: DateTime<Utc>,
    pub timeliness_summary: DsrTimelinessSummary,
    pub rows: Vec<DsrExportRow>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrTimelinessSummary {
    pub total_received: i64,
    pub closed_total: i64,
    pub closed_on_time: i64,
    pub closed_late: i64,
    pub open_on_track: i64,
    pub open_due_soon: i64,
    pub open_overdue: i64,
    pub extended_count: i64,
    pub paused_count: i64,
    pub anonymised_count: i64,
    #[schema(required = true)]
    pub on_time_rate_percent: Option<f64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrExportRow {
    pub id: String,
    pub requester_ref: String,
    pub received_on: NaiveDate,
    pub intake_channel: DsrIntakeChannel,
    pub processing_role: DsrProcessingRole,
    pub requester_type: DsrRequesterType,
    pub request_types: Vec<DsrRightType>,
    pub identity_verification_status: DsrVerificationStatus,
    pub initial_due_on: NaiveDate,
    #[schema(required = true)]
    pub extended_due_on: Option<NaiveDate>,
    pub extension_months: i32,
    #[schema(required = true)]
    pub extension_notified_on: Option<NaiveDate>,
    pub total_paused_days: i64,
    pub effective_due_on: NaiveDate,
    pub queue_state: DsrQueueState,
    #[schema(required = true)]
    pub outcome: Option<DsrOutcome>,
    #[schema(required = true)]
    pub responded_on: Option<NaiveDate>,
    pub answered_late: bool,
    pub art19_applicable: bool,
    pub art19_notice_status: DsrArt19Status,
    #[schema(required = true)]
    pub response_evidence_ref: Option<String>,
    #[schema(required = true)]
    pub anonymised_at: Option<DateTime<Utc>>,
}

// --- Request bodies & query params ---

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListDsrQuery {
    pub before: Option<String>,
    pub page: Option<String>,
    pub queue_state: Option<DsrQueueState>,
    pub request_type: Option<DsrRightType>,
    pub verification_status: Option<DsrVerificationStatus>,
    pub outcome: Option<DsrOutcome>,
    pub search: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListDsrEventsQuery {
    pub before: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDataSubjectRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub requester_ref: Option<String>,
    pub received_on: NaiveDate,
    pub intake_channel: DsrIntakeChannel,
    pub processing_role: DsrProcessingRole,
    pub requester_type: DsrRequesterType,
    pub request_types: Vec<DsrRightType>,
    pub summary: String,
    pub owner_member_id: String,
    #[serde(default)]
    pub identity_verification_status: DsrVerificationStatus,
    #[serde(default)]
    pub identity_verification_method: Option<String>,
    #[serde(default)]
    pub affected_system_ids: Vec<String>,
    #[serde(default)]
    pub requester_details: Option<RequesterDetailsInput>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateDataSubjectRequest {
    pub workspace_id: String,
    pub member_id: String,
    /// The request's `updatedAt` as the editor read it. The save is refused when the request changed since.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    pub intake_channel: DsrIntakeChannel,
    pub processing_role: DsrProcessingRole,
    pub requester_type: DsrRequesterType,
    pub request_types: Vec<DsrRightType>,
    pub summary: String,
    pub owner_member_id: String,
    #[serde(default)]
    pub affected_system_ids: Vec<String>,
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<RequesterDetailsInput>)]
    pub requester_details: Option<Option<RequesterDetailsInput>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeDsrOwner {
    pub workspace_id: String,
    pub member_id: String,
    pub owner_member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateDsrIdentity {
    pub workspace_id: String,
    pub member_id: String,
    /// The request's `updatedAt` as the member read it. If someone changed the request since, nothing is saved and the
    /// answer is `revision_changed`.
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    pub status: DsrVerificationStatus,
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<String>)]
    pub method: Option<Option<String>>,
    #[serde(default)]
    pub verified_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PauseDsrClock {
    pub workspace_id: String,
    pub member_id: String,
    pub reason: DsrPauseReason,
    pub paused_on: NaiveDate,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResumeDsrClock {
    pub workspace_id: String,
    pub member_id: String,
    pub resumed_on: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtendDsrDeadline {
    pub workspace_id: String,
    pub member_id: String,
    pub additional_months: i32,
    #[serde(default)]
    pub extension_reason: Option<String>,
    #[serde(default)]
    pub extension_notified_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DsrSystemExecutionUpdate {
    pub scope_entry_id: String,
    pub execution_status: DsrSystemExecutionStatus,
    #[serde(default)]
    pub completed_on: Option<NaiveDate>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateDsrWorkflow {
    pub workspace_id: String,
    pub member_id: String,
    /// The request's `updatedAt` as the member read it. If someone changed the request since, nothing is saved and the
    /// answer is `revision_changed`.
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub intake_done: Option<bool>,
    #[serde(default)]
    pub verification_done: Option<bool>,
    #[serde(default)]
    pub assessment_done: Option<bool>,
    #[serde(default)]
    pub execution_done: Option<bool>,
    #[serde(default)]
    pub delivery_done: Option<bool>,
    #[serde(default)]
    pub art19_notice_status: Option<DsrArt19Status>,
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<String>)]
    pub art19_recipients_note: Option<Option<String>>,
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>)]
    pub art19_notified_on: Option<Option<NaiveDate>>,
    #[serde(default)]
    pub third_party_rights_redacted: Option<bool>,
    #[serde(default)]
    pub system_updates: Vec<DsrSystemExecutionUpdate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordDsrResponse {
    pub workspace_id: String,
    pub member_id: String,
    pub outcome: DsrOutcome,
    pub responded_on: NaiveDate,
    #[serde(default)]
    pub refusal_reason: Option<String>,
    #[serde(default)]
    pub refusal_legal_basis: Option<String>,
    #[serde(default)]
    pub response_evidence_ref: Option<String>,
    #[serde(default)]
    pub art19_notice_status: Option<DsrArt19Status>,
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<String>)]
    pub art19_recipients_note: Option<Option<String>>,
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>)]
    pub art19_notified_on: Option<Option<NaiveDate>>,
    #[serde(default)]
    pub third_party_rights_redacted: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DsrActorBinding {
    pub workspace_id: String,
    pub member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateDsrSettings {
    pub workspace_id: String,
    pub member_id: String,
    #[serde(default)]
    pub retention_days: Option<i32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportDsrRequest {
    pub workspace_id: String,
    pub member_id: String,
    pub period_from: NaiveDate,
    pub period_until: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectDsrEngagement {
    pub workspace_id: String,
    pub member_id: String,
    pub engagement_id: String,
}

/// Optional per-system assignee override supplied when accepting an erasure, rectification, or
/// restriction data subject request.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DsrSystemAssignment {
    pub scope_entry_id: String,
    pub owner_member_id: String,
}

/// Request body for `POST /api/data-subject-requests/{id}/accept`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptDataSubjectRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub system_assignments: Vec<DsrSystemAssignment>,
}

/// Request body for `POST /api/data-subject-requests/{id}/systems/{scopeEntryId}/owner`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReassignDsrSystemTaskOwner {
    pub workspace_id: String,
    pub member_id: String,
    pub owner_member_id: String,
}

/// One evidence record targeted by a DSR erasure execution.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErasureTarget {
    pub evidence_class: EvidenceRetentionClass,
    /// Record identifier within `evidenceClass`: check ID (`connector_receipts`),
    /// `<document_id>:v<version>` (`uploaded_documents`), `<event_id>` (`activity_log`), or under
    /// `people_records`: `member:<member_id>`, `google_admin:<user_id>`, `hr_roster:<provider>`,
    /// `azure_devops_identity:<identity_key>`, `azure_devops_pr_author:<repository_id>:<pr_id>`,
    /// `bitbucket_identity:<user_uuid>`, `gitlab_identity:<project_id>:<username_lower>`,
    /// `gitlab_mr_author:<project_id>:<mr_iid>`,
    /// `gitlab_retrospective_approval:<project_id>:<mr_iid>`, `vendor_contact:<id>`, `training_snapshot:<provider>`,
    /// `people_joins_screening_import:<id>`, `people_joins_training_import:<id>`,
    /// `account_asset:<asset_id>`, `custom_list_record:<record_id>`, `okta_admin:<user_id>`,
    /// `entra_admin:<object_id>`, or
    /// `person:<person_id>` (with deterministic `:sha256:<64-hex>` compact form when a
    /// code-host key exceeds 256 characters or starts with `sha256:`).
    #[schema(min_length = 1, max_length = 256)]
    pub record_id: String,
}

/// Legal basis supplied by the privacy operator for a targeted record that is held or retained.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetainedLegalBasisInput {
    pub evidence_class: EvidenceRetentionClass,
    #[schema(min_length = 1, max_length = 256)]
    pub record_id: String,
    #[schema(min_length = 1, max_length = 2000)]
    pub legal_basis: String,
}

/// Request body for `POST /api/data-subject-requests/{id}/erasure/execute`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecuteDsrErasureRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub targets: Vec<ErasureTarget>,
    #[serde(default)]
    pub retained_legal_bases: Vec<RetainedLegalBasisInput>,
}

/// One targeted record retained during DSR erasure together with its blockers and legal basis.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrErasureRetainedItem {
    pub id: String,
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    pub original_digest: String,
    pub hold_blockers: Vec<RetentionBlocker>,
    pub legal_basis: String,
    pub recorded_by: PersonRef,
    pub recorded_at: DateTime<Utc>,
}

impl NamesPeople for DsrErasureRetainedItem {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.recorded_by]
    }
}

/// What an erasure kept of an account: one entry of the history of a connected system's account, or an
/// account of the people source.
#[derive(Clone, Debug, sqlx::FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrKeptAccount {
    pub id: String,
    /// The same for all entries of one account, which follow one another, the latest first.
    pub group_id: String,
    pub provider: String,
    pub account: String,
    /// The email address, unless `account` is it.
    pub email: Option<String>,
    /// What the last read of the system or the people source said.
    pub state: SystemAccountState,
    /// Whether the people source lists it, not a connected system.
    pub from_people_source: bool,
    /// The day a read first listed it like this, or the day the people source says it was made.
    pub since: Option<NaiveDate>,
    /// The day a read last listed it like this. Null for an account of the people source.
    pub last_seen: Option<NaiveDate>,
    /// Whether an administrator can remove it: it has closed, or only the history of accounts names it.
    /// Nobody knows whether one of those that is `unlisted` has closed, and no later read will tell.
    pub removable: bool,
}

/// How many kept entries one request removes at most.
pub const KEPT_ENTRIES_MAX: usize = 500;

/// Request body for `POST /api/data-subject-requests/{id}/erasure/kept-accounts/remove`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveDsrKeptAccountRequest {
    pub workspace_id: String,
    pub member_id: String,
    /// The `id` of each entry of `erasureKeptAccounts` to remove; nothing else goes.
    #[schema(min_items = 1, max_items = 500)]
    pub account_ids: Vec<String>,
}

/// Blocked target missing a legal basis when executing DSR erasure.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrErasureBlockedItem {
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    /// Current title of the held document, or `null` when the record is no document or the member
    /// may not open it.
    #[schema(required = true)]
    pub document_title: Option<String>,
    pub blockers: Vec<RetentionBlocker>,
}

/// Payload of `409 retention_legal_basis_required` listing every held target missing a legal basis.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrErasureBlockedError {
    pub error: ErrorCode,
    pub blocked_items: Vec<DsrErasureBlockedItem>,
}

/// Response for `POST /api/data-subject-requests/{id}/erasure/execute`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DsrErasureResultResponse {
    pub access: Member,
    pub dsr_id: String,
    pub tombstones: Vec<RetentionTombstone>,
    pub retained_items: Vec<DsrErasureRetainedItem>,
    /// Whether the framework figure of an audit that is over could not be stored before the erasure, so
    /// that it may be gone.
    pub audit_figure_lost: bool,
}

impl NamesPeople for DsrErasureResultResponse {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = Vec::new();
        for tombstone in &mut self.tombstones {
            people.push(&mut tombstone.deleted_by);
        }
        for retained in &mut self.retained_items {
            people.push(&mut retained.recorded_by);
        }
        people
    }
}

pub fn normalize_erasure_targets(
    targets: &[ErasureTarget],
) -> Result<Vec<ErasureTarget>, AppError> {
    if targets.is_empty() || targets.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut unique = BTreeSet::new();
    for target in targets {
        let record_id =
            single_line_text(&target.record_id, MAX_RECORD_ID_LEN).ok_or_else(invalid)?;
        unique.insert(ErasureTarget {
            evidence_class: target.evidence_class,
            record_id,
        });
    }
    Ok(unique.into_iter().collect())
}

pub fn normalize_retained_legal_bases(
    items: &[RetainedLegalBasisInput],
) -> Result<Vec<RetainedLegalBasisInput>, AppError> {
    if items.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut map = std::collections::BTreeMap::new();
    for item in items {
        let record_id = single_line_text(&item.record_id, MAX_RECORD_ID_LEN).ok_or_else(invalid)?;
        let legal_basis = text(&item.legal_basis, TEXT_MAX)?;
        let key = (item.evidence_class, record_id);
        if let Some(existing) = map.insert(key, legal_basis.clone())
            && existing != legal_basis
        {
            return Err(invalid());
        }
    }
    Ok(map
        .into_iter()
        .map(
            |((evidence_class, record_id), legal_basis)| RetainedLegalBasisInput {
                evidence_class,
                record_id,
                legal_basis,
            },
        )
        .collect())
}

pub fn erasure_request_digest(
    dsr_id: i64,
    targets: &[ErasureTarget],
    retained_legal_bases: &[RetainedLegalBasisInput],
) -> Result<[u8; 32], AppError> {
    let bytes =
        serde_json::to_vec(&(dsr_id, targets, retained_legal_bases)).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"execute_dsr_erasure\0");
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

// --- Validation & normalization helpers ---

pub fn bind_actor(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

pub fn normalize_requester_ref(value: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > REQUESTER_REF_MAX
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(invalid());
    }
    Ok(Some(raw.to_owned()))
}

pub fn normalize_request_types(types: &[DsrRightType]) -> Result<Vec<DsrRightType>, AppError> {
    let unique: BTreeSet<DsrRightType> = types.iter().copied().collect();
    if unique.is_empty() {
        return Err(invalid());
    }
    Ok(unique.into_iter().collect())
}

pub fn normalize_system_ids(ids: &[String]) -> Result<Vec<i64>, AppError> {
    if ids.len() > MAX_AFFECTED_SYSTEMS {
        return Err(invalid());
    }
    let mut unique = BTreeSet::new();
    for id in ids {
        unique.insert(positive_id(id)?);
    }
    Ok(unique.into_iter().collect())
}

pub fn validate_date(date: NaiveDate) -> Result<NaiveDate, AppError> {
    if valid_calendar_date(date) {
        Ok(date)
    } else {
        Err(invalid())
    }
}

pub fn validate_retention_days(retention_days: Option<i32>) -> Result<Option<u16>, AppError> {
    match retention_days {
        None => Ok(None),
        Some(days) => {
            if !(i32::from(MIN_RETENTION_DAYS)..=i32::from(MAX_RETENTION_DAYS)).contains(&days) {
                return Err(invalid());
            }
            u16::try_from(days).map(Some).map_err(|_| invalid())
        }
    }
}

pub fn normalize_optional_text_patch(
    patch: Option<Option<String>>,
    maximum: usize,
) -> Result<Option<Option<String>>, AppError> {
    match patch {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(value)) => Ok(Some(optional_text(Some(&value), maximum)?)),
    }
}

pub fn validate_member_id(value: &str) -> Result<(), AppError> {
    if !valid_id(value) {
        return Err(invalid());
    }
    Ok(())
}

pub fn request_digest(payload: &impl Serialize) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(payload).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"create_dsr\0");
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

pub fn deadline_error(error: DeadlineError) -> AppError {
    match error {
        DeadlineError::DateOutOfRange
        | DeadlineError::PauseOverflow
        | DeadlineError::NegativePauseInterval => invalid(),
        DeadlineError::InvalidExtensionMonths => invalid_code(ErrorCode::InvalidExtensionMonths),
        DeadlineError::ExtensionReasonRequired => invalid_code(ErrorCode::ExtensionReasonRequired),
        DeadlineError::ExtensionNotificationDateRequired => {
            invalid_code(ErrorCode::ExtensionNotificationDateRequired)
        }
        DeadlineError::ExtensionNoticeOutsideInitialMonth => {
            invalid_code(ErrorCode::ExtensionNoticeOutsideInitialMonth)
        }
        DeadlineError::ExtensionAlreadyApplied => conflict(ErrorCode::ExtensionAlreadyApplied),
    }
}

pub fn normalize_system_assignments(
    items: &[DsrSystemAssignment],
) -> Result<BTreeMap<i64, String>, AppError> {
    if items.len() > MAX_AFFECTED_SYSTEMS {
        return Err(invalid());
    }
    let mut map = BTreeMap::new();
    for item in items {
        let scope_id = positive_id(&item.scope_entry_id)?;
        validate_member_id(&item.owner_member_id)?;
        if map.insert(scope_id, item.owner_member_id.clone()).is_some() {
            return Err(invalid());
        }
    }
    Ok(map)
}

pub fn accept_request_digest(
    dsr_id: i64,
    assignments: &BTreeMap<i64, String>,
) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(&(dsr_id, assignments)).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"accept_dsr\0");
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

pub fn require_summary(value: &str) -> Result<String, AppError> {
    text(value, TEXT_MAX)
}
