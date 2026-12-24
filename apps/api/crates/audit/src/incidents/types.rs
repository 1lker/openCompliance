//! Wire and domain types for the security incidents and personal data breaches register (IAN-98).

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::exercise::{
    ExerciseRecord, ExerciseScheduleSetting, ExerciseScheduleStatus, ExerciseType,
};
use super::reporting::types::{IncidentNextReport, IncidentReportingDuty};
use crate::validation::stated;
use crate::{
    access::Member,
    evidence_documents::{Classification, NamesDocuments},
    people::{NamesPeople, PersonRef},
};

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_kind", rename_all = "snake_case")]
pub enum IncidentKind {
    Security,
    PersonalDataBreach,
    Both,
}

impl IncidentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::PersonalDataBreach => "personal_data_breach",
            Self::Both => "both",
        }
    }

    pub const fn involves_personal_data(self) -> bool {
        matches!(self, Self::PersonalDataBreach | Self::Both)
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "security" => Some(Self::Security),
            "personal_data_breach" => Some(Self::PersonalDataBreach),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_severity", rename_all = "snake_case")]
pub enum IncidentSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl IncidentSeverity {
    pub const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// The severity as a plain word, for sentences the server writes into the timeline.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }

    pub const fn default_code(self) -> &'static str {
        match self {
            Self::Critical => "sev-1",
            Self::High => "sev-2",
            Self::Medium => "sev-3",
            Self::Low => "sev-4",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_state", rename_all = "snake_case")]
pub enum IncidentState {
    Open,
    Investigating,
    Contained,
    Resolved,
    Closed,
}

impl IncidentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Investigating => "investigating",
            Self::Contained => "contained",
            Self::Resolved => "resolved",
            Self::Closed => "closed",
        }
    }

    /// The state as the web app names it, for sentences the server writes into the timeline.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Investigating => "Investigating",
            Self::Contained => "Contained",
            Self::Resolved => "Resolved",
            Self::Closed => "Closed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "investigating" => Some(Self::Investigating),
            "contained" => Some(Self::Contained),
            "resolved" => Some(Self::Resolved),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// NIST SP 800-61 Rev. 3 / CSF 2.0 functions.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_csf_function", rename_all = "snake_case")]
pub enum CsfFunction {
    Govern,
    Identify,
    Protect,
    Detect,
    Respond,
    Recover,
}

/// Sort order of the incident register page.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSort {
    /// Newest incidents first (by incident ID descending).
    #[default]
    Newest,
    /// Critical first, then high, medium and low, then newest first.
    SeverityDesc,
    /// Low first, then medium, high and critical, then newest first.
    SeverityAsc,
    /// Incidents with a notification or report still to be sent (GDPR, NIS2 or DORA), earliest
    /// deadline first; then every other incident, newest first.
    DeadlineAsc,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExerciseFilter {
    /// Real incidents only (default). Exercises never mix into default lists.
    #[default]
    Exclude,
    /// Exercises / drills only.
    Only,
    /// Both real incidents and exercises.
    Include,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "breach_processing_role", rename_all = "snake_case")]
pub enum BreachProcessingRole {
    #[default]
    Controller,
    Processor,
    Both,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BreachCiaType {
    Confidentiality,
    Integrity,
    Availability,
}

impl BreachCiaType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confidentiality => "confidentiality",
            Self::Integrity => "integrity",
            Self::Availability => "availability",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "confidentiality" => Some(Self::Confidentiality),
            "integrity" => Some(Self::Integrity),
            "availability" => Some(Self::Availability),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "breach_risk_level", rename_all = "snake_case")]
pub enum BreachRiskLevel {
    Unlikely,
    Likely,
    HighRisk,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "breach_notification_decision", rename_all = "snake_case")]
pub enum NotificationDecision {
    #[default]
    Pending,
    Notify,
    NotRequired,
}

impl NotificationDecision {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Notify => "notify",
            Self::NotRequired => "not required",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "breach_art34_exemption", rename_all = "snake_case")]
pub enum Art34ExemptionBasis {
    EncryptionUnintelligible,
    RiskMitigated,
    DisproportionateEffortPublicNotice,
}

/// Server-computed GDPR Art. 33(1) 72-hour notification clock state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BreachClockState {
    Unstarted,
    Pending,
    DueSoon,
    PastDeadline,
    NotifiedOnTime,
    NotifiedLate,
    NotRequired,
}

impl BreachClockState {
    pub const fn is_late(self) -> bool {
        matches!(self, Self::PastDeadline | Self::NotifiedLate)
    }
}

/// Filter token for `GET /api/incidents?breachStatus=...` (supports IAN-95 GDPR readiness queries).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BreachStatusFilter {
    OpenBreach,
    DecisionPending,
    DueSoon,
    PastDeadline,
    NotifiedOnTime,
    NotifiedLate,
    NotRequired,
}

impl BreachStatusFilter {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open_breach" => Some(Self::OpenBreach),
            "decision_pending" => Some(Self::DecisionPending),
            "due_soon" => Some(Self::DueSoon),
            "past_deadline" => Some(Self::PastDeadline),
            "notified_on_time" => Some(Self::NotifiedOnTime),
            "notified_late" => Some(Self::NotifiedLate),
            "not_required" => Some(Self::NotRequired),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_timeline_kind", rename_all = "snake_case")]
pub enum TimelineEntryKind {
    Detection,
    Triage,
    Containment,
    Investigation,
    BreachAssessment,
    Notification,
    Eradication,
    Recovery,
    Communication,
    Correction,
    StateChange,
    Closure,
    Note,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_follow_up_status", rename_all = "snake_case")]
pub enum IncidentFollowUpStatus {
    Open,
    Completed,
}

impl IncidentFollowUpStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Completed => "completed",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SeverityTierSetting {
    pub severity: IncidentSeverity,
    pub code: String,
    pub label: String,
    pub criteria: String,
    #[schema(required = true)]
    pub initial_response_sla_minutes: Option<i32>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChecklistStep {
    pub id: String,
    pub label: String,
    pub citation: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentWorkspaceSettings {
    /// Hours before the 72-hour GDPR Art. 33(1) deadline that count as due soon; null disables
    /// due-soon warnings.
    #[schema(required = true)]
    pub breach_due_soon_hours: Option<i32>,
    /// Editable workspace severity tiers (4 tiers; project-written defaults when not customized).
    pub severity_tiers: Vec<SeverityTierSetting>,
    /// Statutory GDPR Art. 33 supervisory authority notification checklist (6 steps).
    pub art33_checklist: Vec<ChecklistStep>,
    /// Statutory GDPR Art. 34 data subject communication checklist (4 steps).
    pub art34_checklist: Vec<ChecklistStep>,
    /// How often each exercise type is due (every type, in a fixed order).
    pub exercise_schedule: Vec<ExerciseScheduleSetting>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentScopeEntry {
    pub id: String,
    pub kind: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentControlRef {
    pub id: String,
    pub title: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentRiskRef {
    pub id: String,
    pub title: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDocumentRef {
    pub id: String,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub title: Option<String>,
    pub classification: Classification,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentBreachSummary {
    pub processing_role: BreachProcessingRole,
    #[schema(required = true)]
    pub aware_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub notification_deadline_at: Option<DateTime<Utc>>,
    pub clock_state: BreachClockState,
    pub is_late: bool,
    pub authority_notification_decision: NotificationDecision,
    pub data_subjects_notification_decision: NotificationDecision,
    #[schema(required = true)]
    pub authority_notified_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub data_subjects_notified_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub processor_controller_informed_at: Option<DateTime<Utc>>,
    pub restricted_fields_redacted: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BreachAssessment {
    pub processing_role: BreachProcessingRole,
    #[schema(required = true)]
    pub aware_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub notification_deadline_at: Option<DateTime<Utc>>,
    pub clock_state: BreachClockState,
    pub is_late: bool,
    pub breach_types: Vec<BreachCiaType>,
    #[schema(required = true)]
    pub risk_to_individuals: Option<BreachRiskLevel>,
    pub data_subject_categories: Vec<String>,
    #[schema(required = true)]
    pub approximate_data_subjects: Option<i64>,
    pub personal_data_categories: Vec<String>,
    #[schema(required = true)]
    pub approximate_records: Option<i64>,
    #[schema(required = true)]
    pub likely_consequences: Option<String>,
    #[schema(required = true)]
    pub measures_taken: Option<String>,
    #[schema(required = true)]
    pub dpo_contact: Option<String>,
    #[schema(required = true)]
    pub processor_controller_informed_at: Option<DateTime<Utc>>,
    pub authority_notification_decision: NotificationDecision,
    #[schema(required = true)]
    pub authority_decision_reasoning: Option<String>,
    #[schema(required = true)]
    pub authority_decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub authority_decided_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub authority_notified_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub authority_notification_ref: Option<String>,
    pub phased_update_refs: Vec<String>,
    #[schema(required = true)]
    pub delay_reason: Option<String>,
    pub data_subjects_notification_decision: NotificationDecision,
    #[schema(required = true)]
    pub data_subjects_decision_reasoning: Option<String>,
    #[schema(required = true)]
    pub data_subjects_decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub data_subjects_decided_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub data_subjects_notified_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub data_subjects_exemption_basis: Option<Art34ExemptionBasis>,
    pub art33_checklist: Vec<String>,
    pub art34_checklist: Vec<String>,
    pub restricted_fields_redacted: bool,
    /// When the stored assessment last changed, which a save sends back; null before anything is stored.
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

impl NamesPeople for BreachAssessment {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = Vec::new();
        if let Some(person) = &mut self.authority_decided_by {
            people.push(person);
        }
        if let Some(person) = &mut self.data_subjects_decided_by {
            people.push(person);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentTimelineEntry {
    pub id: String,
    pub incident_id: String,
    pub occurred_at: DateTime<Utc>,
    pub entry_kind: TimelineEntryKind,
    #[schema(required = true)]
    pub csf_function: Option<CsfFunction>,
    pub summary: String,
    /// Omitted (`null`) when `redacted` is true for an external reviewer.
    #[schema(required = true)]
    pub body: Option<String>,
    pub redacted: bool,
    #[schema(required = true)]
    pub correction_of_entry_id: Option<String>,
    pub author_member_id: String,
    pub author: PersonRef,
    pub recorded_at: DateTime<Utc>,
}

impl NamesPeople for IncidentTimelineEntry {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.author]
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentFollowUp {
    pub id: String,
    pub incident_id: String,
    pub incident_reference: String,
    pub incident_title: String,
    pub title: String,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub owner_active: bool,
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    pub overdue: bool,
    pub status: IncidentFollowUpStatus,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completion_note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub created_by: PersonRef,
}

impl NamesPeople for IncidentFollowUp {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.created_by];
        if let Some(person) = &mut self.completed_by {
            people.push(person);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentEngagementPin {
    pub engagement_id: String,
    pub title: String,
    pub redact_restricted_fields: bool,
    pub pinned_at: DateTime<Utc>,
    pub pinned_by: PersonRef,
}

impl NamesPeople for IncidentEngagementPin {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.pinned_by]
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentSummary {
    pub id: String,
    pub reference: String,
    pub kind: IncidentKind,
    pub is_exercise: bool,
    pub title: String,
    pub description: String,
    pub severity: IncidentSeverity,
    pub state: IncidentState,
    #[schema(required = true)]
    pub csf_function: Option<CsfFunction>,
    pub detected_at: DateTime<Utc>,
    pub reported_at: DateTime<Utc>,
    #[schema(required = true)]
    pub contained_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub owner_active: bool,
    pub reporter_member_id: String,
    pub reporter: PersonRef,
    pub affected_systems_count: i64,
    pub timeline_count: i64,
    pub open_follow_up_count: i64,
    pub engagement_count: i64,
    #[schema(required = true)]
    pub breach: Option<IncidentBreachSummary>,
    /// The unsent NIS2 or DORA report that is due first; null when none is counted.
    #[schema(required = true)]
    pub next_report: Option<IncidentNextReport>,
    /// The type of an exercise that has its exercise record; null otherwise.
    #[schema(required = true)]
    pub exercise_type: Option<ExerciseType>,
    /// Whether a closed exercise has been approved.
    pub exercise_approved: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl NamesPeople for IncidentSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner, &mut self.reporter]
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDetail {
    pub id: String,
    pub reference: String,
    pub kind: IncidentKind,
    pub is_exercise: bool,
    pub title: String,
    pub description: String,
    pub severity: IncidentSeverity,
    pub state: IncidentState,
    #[schema(required = true)]
    pub csf_function: Option<CsfFunction>,
    pub detected_at: DateTime<Utc>,
    pub reported_at: DateTime<Utc>,
    #[schema(required = true)]
    pub contained_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub owner_active: bool,
    pub reporter_member_id: String,
    pub reporter: PersonRef,
    pub affected_systems_count: i64,
    pub timeline_count: i64,
    pub open_follow_up_count: i64,
    pub engagement_count: i64,
    #[schema(required = true)]
    pub breach: Option<IncidentBreachSummary>,
    pub affected_systems: Vec<IncidentScopeEntry>,
    pub linked_controls: Vec<IncidentControlRef>,
    pub linked_risks: Vec<IncidentRiskRef>,
    pub linked_documents: Vec<IncidentDocumentRef>,
    #[schema(required = true)]
    pub root_cause: Option<String>,
    #[schema(required = true)]
    pub corrective_actions: Option<String>,
    #[schema(required = true)]
    pub lessons_learned: Option<String>,
    pub follow_up_items: Vec<IncidentFollowUp>,
    pub engagements: Vec<IncidentEngagementPin>,
    #[schema(required = true)]
    pub breach_assessment: Option<BreachAssessment>,
    /// The unsent NIS2 or DORA report that is due first; null when none is counted.
    #[schema(required = true)]
    pub next_report: Option<IncidentNextReport>,
    /// The reporting duties of NIS2 and DORA, each with a person's decision and its deadlines.
    pub reporting: Vec<IncidentReportingDuty>,
    /// The exercise record of an incident marked as an exercise, once it is added.
    #[schema(required = true)]
    pub exercise: Option<ExerciseRecord>,
    pub timeline: Vec<IncidentTimelineEntry>,
    #[schema(required = true)]
    pub timeline_next_before: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub created_by: PersonRef,
    pub updated_by: PersonRef,
}

impl NamesPeople for IncidentDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![
            &mut self.owner,
            &mut self.reporter,
            &mut self.created_by,
            &mut self.updated_by,
        ];
        for item in &mut self.follow_up_items {
            people.extend(item.people());
        }
        for pin in &mut self.engagements {
            people.extend(pin.people());
        }
        if let Some(breach) = &mut self.breach_assessment {
            people.extend(breach.people());
        }
        for duty in &mut self.reporting {
            people.extend(duty.people());
        }
        if let Some(exercise) = &mut self.exercise {
            people.extend(exercise.people());
        }
        for entry in &mut self.timeline {
            people.extend(entry.people());
        }
        people
    }
}

/// Workspace incident register counts. All incident & breach counts strictly exclude exercises
/// (`is_exercise = false`); `exerciseCount` is reported separately.
#[derive(Clone, Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentRegisterSummary {
    pub total_incidents: i64,
    pub open_incidents: i64,
    pub critical_or_high_open: i64,
    pub open_breaches: i64,
    pub breach_decision_pending: i64,
    pub breaches_past_deadline: i64,
    pub breaches_due_soon: i64,
    pub exercise_count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentPage {
    pub access: Member,
    pub as_of: DateTime<Utc>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
    /// Whether another page follows under the active search, filters and sort.
    pub has_more: bool,
    pub summary: IncidentRegisterSummary,
    pub settings: IncidentWorkspaceSettings,
    /// Each exercise type against its schedule: last held, next due, and due or overdue state.
    pub exercise_schedule: Vec<ExerciseScheduleStatus>,
    pub incidents: Vec<IncidentSummary>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDetailResponse {
    pub access: Member,
    pub as_of: DateTime<Utc>,
    pub settings: IncidentWorkspaceSettings,
    pub incident: IncidentDetail,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentSettingsResponse {
    pub access: Member,
    pub settings: IncidentWorkspaceSettings,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentTimelinePage {
    pub access: Member,
    pub entries: Vec<IncidentTimelineEntry>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentTimelineEntryResponse {
    pub access: Member,
    pub entry: IncidentTimelineEntry,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentFollowUpPage {
    pub access: Member,
    pub follow_ups: Vec<IncidentFollowUp>,
    pub total: i64,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentFollowUpResponse {
    pub access: Member,
    pub follow_up: IncidentFollowUp,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentActivityEvent {
    pub id: String,
    pub kind: String,
    pub recorded_at: DateTime<Utc>,
    pub member_id: String,
    pub member: PersonRef,
    #[schema(required = true)]
    pub audit_engagement_id: Option<String>,
    #[schema(required = true)]
    pub audit_engagement_title: Option<String>,
}

impl NamesPeople for IncidentActivityEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.member]
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentActivityPage {
    pub access: Member,
    pub events: Vec<IncidentActivityEvent>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

// ---------- Request payloads ----------

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIncident {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    pub description: String,
    pub kind: IncidentKind,
    #[serde(default)]
    pub is_exercise: bool,
    pub severity: IncidentSeverity,
    pub detected_at: DateTime<Utc>,
    #[serde(default)]
    pub reported_at: Option<DateTime<Utc>>,
    pub owner_member_id: String,
    #[serde(default)]
    pub reporter_member_id: Option<String>,
    #[serde(default)]
    pub csf_function: Option<CsfFunction>,
    #[serde(default)]
    pub affected_system_ids: Vec<String>,
    #[serde(default)]
    pub linked_control_ids: Vec<String>,
    #[serde(default)]
    pub linked_risk_ids: Vec<String>,
    #[serde(default)]
    pub linked_document_ids: Vec<String>,
    /// Optional initial awareness time (UTC) when `kind` is `personal_data_breach` or `both`.
    #[serde(default)]
    pub aware_at: Option<DateTime<Utc>>,
    /// Optional initial GDPR processing role when `kind` is `personal_data_breach` or `both`.
    #[serde(default)]
    pub processing_role: Option<BreachProcessingRole>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIncident {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// The incident's `updatedAt` as the editor read it. The save is refused when the incident changed since.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    pub title: String,
    pub description: String,
    pub kind: IncidentKind,
    pub is_exercise: bool,
    pub severity: IncidentSeverity,
    pub detected_at: DateTime<Utc>,
    pub reported_at: DateTime<Utc>,
    pub owner_member_id: String,
    pub reporter_member_id: String,
    #[serde(default)]
    pub csf_function: Option<CsfFunction>,
    #[serde(default)]
    pub affected_system_ids: Vec<String>,
    #[serde(default)]
    pub linked_control_ids: Vec<String>,
    #[serde(default)]
    pub linked_risk_ids: Vec<String>,
    #[serde(default)]
    pub linked_document_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeIncidentState {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub state: IncidentState,
    /// The state the member read. An incident that moved to another state since is refused with `revision_changed`.
    /// Required to reopen a closed incident.
    /// Left out of the request's fingerprint when absent, so a request sent before this field existed can be repeated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_state: Option<IncidentState>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub csf_function: Option<CsfFunction>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeIncidentOwner {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub owner_member_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeIncidentSeverity {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub severity: IncidentSeverity,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendTimelineEntry {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub entry_kind: TimelineEntryKind,
    #[serde(default)]
    pub occurred_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub csf_function: Option<CsfFunction>,
    pub summary: String,
    pub body: String,
    #[serde(default)]
    pub correction_of_entry_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertBreachAssessment {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// The assessment's `updatedAt` as the editor read it, or null when nothing was stored yet. The save is
    /// refused when the stored assessment changed since.
    #[schema(required = true, value_type = Option<DateTime<Utc>>)]
    #[serde(default, deserialize_with = "stated")]
    pub expected_updated_at: Option<Option<DateTime<Utc>>>,
    /// When true on a `security` incident, upgrades the incident's kind to `both`.
    #[serde(default)]
    pub flag_as_breach: bool,
    #[serde(default)]
    pub processing_role: BreachProcessingRole,
    #[serde(default)]
    pub aware_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub breach_types: Vec<BreachCiaType>,
    #[serde(default)]
    pub risk_to_individuals: Option<BreachRiskLevel>,
    #[serde(default)]
    pub data_subject_categories: Vec<String>,
    #[serde(default)]
    pub approximate_data_subjects: Option<i64>,
    #[serde(default)]
    pub personal_data_categories: Vec<String>,
    #[serde(default)]
    pub approximate_records: Option<i64>,
    #[serde(default)]
    pub likely_consequences: Option<String>,
    #[serde(default)]
    pub measures_taken: Option<String>,
    #[serde(default)]
    pub dpo_contact: Option<String>,
    #[serde(default)]
    pub processor_controller_informed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub authority_notification_decision: NotificationDecision,
    #[serde(default)]
    pub authority_decision_reasoning: Option<String>,
    #[serde(default)]
    pub authority_notified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub authority_notification_ref: Option<String>,
    #[serde(default)]
    pub phased_update_refs: Vec<String>,
    #[serde(default)]
    pub delay_reason: Option<String>,
    #[serde(default)]
    pub data_subjects_notification_decision: NotificationDecision,
    #[serde(default)]
    pub data_subjects_decision_reasoning: Option<String>,
    #[serde(default)]
    pub data_subjects_notified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub data_subjects_exemption_basis: Option<Art34ExemptionBasis>,
    #[serde(default)]
    pub art33_checklist: Vec<String>,
    #[serde(default)]
    pub art34_checklist: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseIncidentFollowUpInput {
    pub title: String,
    pub owner_member_id: String,
    #[serde(default)]
    pub due_on: Option<NaiveDate>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseIncident {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub root_cause: String,
    pub corrective_actions: String,
    #[serde(default)]
    pub lessons_learned: Option<String>,
    #[serde(default)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub follow_up_items: Vec<CloseIncidentFollowUpInput>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteFollowUp {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinIncidentEngagement {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub engagement_id: String,
    /// Defaults to true: restricted breach details are redacted for reviewers by default.
    #[serde(default = "default_redact_true")]
    pub redact_restricted_fields: bool,
}

const fn default_redact_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSeverityTierInput {
    pub severity: IncidentSeverity,
    pub label: String,
    pub criteria: String,
    #[serde(default)]
    pub initial_response_sla_minutes: Option<i32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIncidentSettings {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub breach_due_soon_hours: Option<i32>,
    pub severity_tiers: Vec<UpdateSeverityTierInput>,
    /// The exercise schedule to save; left out, the schedule stays as it is.
    #[serde(default)]
    pub exercise_schedule: Option<Vec<ExerciseScheduleSetting>>,
}

impl NamesDocuments for IncidentDetail {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.linked_documents
            .iter_mut()
            .map(|document| &mut document.title)
            .collect()
    }
}
