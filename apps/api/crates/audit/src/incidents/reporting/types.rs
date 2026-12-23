//! Wire and domain types for the reports an incident owes to authorities.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::people::{NamesPeople, PersonRef};

/// A law whose reporting deadlines are counted on an incident.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_reporting_law", rename_all = "snake_case")]
pub enum ReportingLaw {
    Nis2,
    Dora,
}

impl ReportingLaw {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nis2 => "nis2",
            Self::Dora => "dora",
        }
    }
}

/// Whether a law's reporting duty applies to an incident: a person's decision, never the
/// application's. No decision is a state of its own.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_reporting_decision", rename_all = "snake_case")]
pub enum ReportingDecision {
    Applies,
    NotApplicable,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "incident_authority_report", rename_all = "snake_case")]
pub enum AuthorityReport {
    EarlyWarning,
    IncidentNotification,
    ProgressReport,
    InitialNotification,
    IntermediateReport,
    FinalReport,
}

impl AuthorityReport {
    /// The report as a plain phrase, for sentences the server writes into the timeline.
    pub const fn label(self) -> &'static str {
        match self {
            Self::EarlyWarning => "early warning",
            Self::IncidentNotification => "incident notification",
            Self::ProgressReport => "progress report",
            Self::InitialNotification => "initial notification",
            Self::IntermediateReport => "intermediate report",
            Self::FinalReport => "final report",
        }
    }
}

/// The moment a deadline counts from.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportStart {
    /// The entity became aware of the incident.
    Aware,
    /// The incident was classified as major.
    Classified,
    /// Handling of the incident ended.
    Handled,
    /// The incident notification was sent.
    IncidentNotification,
    /// The initial notification was sent.
    InitialNotification,
    /// The intermediate report, or its latest update, was sent.
    IntermediateReport,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LimitUnit {
    Hours,
    Months,
}

/// One time limit a law sets for a report.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportLimit {
    pub from: ReportStart,
    pub amount: u32,
    pub unit: LimitUnit,
}

/// Where a report stands against its deadline at the time of the response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportClockState {
    /// The moment the deadline counts from is not known yet.
    Unstarted,
    Pending,
    DueSoon,
    PastDeadline,
    SentOnTime,
    SentLate,
}

/// One report of a law on an incident.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentAuthorityReport {
    pub report: AuthorityReport,
    /// The provision of the duty's act that asks for the report.
    pub citation: String,
    /// The time limits that bind it; the earliest one counts.
    pub limits: Vec<ReportLimit>,
    /// Limits that no longer bind it, because the incident was classified only after they had ended.
    pub lapsed_limits: Vec<ReportLimit>,
    #[schema(required = true)]
    pub due_at: Option<DateTime<Utc>>,
    pub clock_state: ReportClockState,
    #[schema(required = true)]
    pub submitted_at: Option<DateTime<Utc>>,
    /// When the latest updated intermediate report was sent.
    #[schema(required = true)]
    pub latest_update_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub reference: Option<String>,
    #[schema(required = true)]
    pub delay_reason: Option<String>,
    #[schema(required = true)]
    pub recorded_by: Option<PersonRef>,
}

/// One law's reporting duty on an incident. Every law is listed, also while nobody has decided.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentReportingDuty {
    pub law: ReportingLaw,
    /// The act that sets the deadlines.
    pub act: String,
    pub source_url: String,
    /// Null until a person decides whether the duty applies.
    #[schema(required = true)]
    pub decision: Option<ReportingDecision>,
    /// The workspace uses this law's framework and nobody has decided yet on an open, real incident.
    pub needs_decision: bool,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub aware_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub classified_at: Option<DateTime<Utc>>,
    pub trust_service: bool,
    #[schema(required = true)]
    pub handled_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    /// Whether the law asks for the reasons of a late report.
    pub delay_reason_required: bool,
    /// Whether free text and references are left out for an external reviewer.
    pub restricted_fields_redacted: bool,
    /// The law's reports, in the order it asks for them; empty unless the duty applies.
    pub reports: Vec<IncidentAuthorityReport>,
}

impl NamesPeople for IncidentReportingDuty {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.decided_by
            .iter_mut()
            .chain(
                self.reports
                    .iter_mut()
                    .filter_map(|report| report.recorded_by.as_mut()),
            )
            .collect()
    }
}

/// The unsent report of an incident that is due first.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IncidentNextReport {
    pub law: ReportingLaw,
    pub report: AuthorityReport,
    pub due_at: DateTime<Utc>,
    pub clock_state: ReportClockState,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideReportingDuty {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// The incident's `updatedAt` as the editor read it. The save is refused when the incident changed since.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    pub decision: ReportingDecision,
    #[serde(default)]
    pub reason: Option<String>,
    /// Required when the duty applies.
    #[serde(default)]
    pub aware_at: Option<DateTime<Utc>>,
    /// DORA only, required when the duty applies: when the incident was classified as major.
    #[serde(default)]
    pub classified_at: Option<DateTime<Utc>>,
    /// NIS2 only: the incident affects a trust service the workspace provides.
    #[serde(default)]
    pub trust_service: bool,
    /// NIS2 only: when handling of the incident ended.
    #[serde(default)]
    pub handled_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAuthorityReport {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// The incident's `updatedAt` as the editor read it. The save is refused when the incident changed since.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    /// When the report was sent; null takes back a report recorded by mistake.
    #[schema(required = true)]
    #[serde(default)]
    pub submitted_at: Option<DateTime<Utc>>,
    /// DORA's intermediate report only: when its latest update was sent.
    #[serde(default)]
    pub latest_update_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub delay_reason: Option<String>,
}
