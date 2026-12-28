use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    access::Member,
    check_review_store::Disposition,
    checks::CheckStatus,
    control_register::{
        evidence_items::EvidenceItemState,
        iso27001_soa::Iso27001SoaSummary,
        program_risks::{
            RiskLevel, snapshots::RiskAssessmentSnapshotHeader,
            treatment_items::RiskTreatmentItemStatus,
        },
    },
    evidence_documents::NamesDocuments,
    framework_packs::readiness::{ReadinessFigure, RequirementReadiness},
    people::PersonRef,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Iso27001ReadinessQuery {
    pub(super) engagement_id: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequirementSubsetSummary {
    pub total: i64,
    pub met: i64,
    pub due_soon: i64,
    pub not_met: i64,
    pub not_applicable: i64,
}

impl RequirementSubsetSummary {
    pub(super) fn record(&mut self, state: RequirementReadiness) {
        self.total += 1;
        match state {
            RequirementReadiness::Met => self.met += 1,
            RequirementReadiness::DueSoon => {
                self.met += 1;
                self.due_soon += 1;
            }
            RequirementReadiness::NotMet => self.not_met += 1,
            RequirementReadiness::NotApplicable | RequirementReadiness::OutsideLevel => {
                self.not_applicable += 1;
            }
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001ReadinessMetrics {
    pub as_of: DateTime<Utc>,
    pub judged_on: NaiveDate,
    pub figure: ReadinessFigure,
    pub evidence_not_defined_count: i64,
    pub clauses_summary: RequirementSubsetSummary,
    pub annex_a_summary: RequirementSubsetSummary,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001RiskSummary {
    pub method_documented: bool,
    #[schema(required = true)]
    pub method_updated_at: Option<DateTime<Utc>>,
    pub total_risks: i64,
    pub untreated_count: i64,
    pub accepted_without_approval_count: i64,
    pub overdue_treatment_item_count: i64,
    #[schema(required = true)]
    pub latest_snapshot: Option<RiskAssessmentSnapshotHeader>,
    pub snapshot_count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClauseMetric {
    pub key: String,
    pub label: String,
    pub count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClauseRegisterLink {
    pub label: String,
    pub view: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub section: Option<String>,
    pub count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsClauseStatus {
    pub clause: String,
    pub title: String,
    #[schema(required = true)]
    pub readiness_state: Option<RequirementReadiness>,
    pub metrics: Vec<ClauseMetric>,
    pub links: Vec<ClauseRegisterLink>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceAnnexASource {
    Pack,
    Citation,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceAnnexACode {
    pub edition: String,
    pub code: String,
    pub source: TraceAnnexASource,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TracePolicyVersion {
    pub policy_id: String,
    pub title: String,
    pub revision: i32,
    pub effective_from: NaiveDate,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceEvidenceItem {
    pub id: String,
    pub name: String,
    pub state: EvidenceItemState,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceCheckEvidence {
    pub check_id: String,
    pub title: String,
    pub result: CheckStatus,
    pub checked_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceDocumentEvidence {
    pub document_id: String,
    pub version: i32,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub title: Option<String>,
    pub evidence_on: NaiveDate,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceManualEvidence {
    pub id: String,
    pub control_id: String,
    pub title: String,
    pub evidence_on: NaiveDate,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceControlEvidence {
    pub required_items: Vec<TraceEvidenceItem>,
    pub checks: Vec<TraceCheckEvidence>,
    pub documents: Vec<TraceDocumentEvidence>,
    pub manual_evidence: Vec<TraceManualEvidence>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceControlNode {
    pub control_id: String,
    pub control_revision: i32,
    pub control_title: String,
    #[schema(required = true)]
    pub owner: Option<PersonRef>,
    pub evidence_defined: bool,
    pub annex_a_codes: Vec<TraceAnnexACode>,
    pub in_force_policies: Vec<TracePolicyVersion>,
    pub evidence: TraceControlEvidence,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceTreatmentItem {
    pub id: String,
    pub title: String,
    pub owner: PersonRef,
    pub due_on: NaiveDate,
    pub status: RiskTreatmentItemStatus,
    pub overdue: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceabilityRow {
    pub risk_id: String,
    pub risk_title: String,
    pub risk_revision: i32,
    #[schema(required = true)]
    pub inherent_likelihood: Option<RiskLevel>,
    #[schema(required = true)]
    pub inherent_impact: Option<RiskLevel>,
    #[schema(required = true)]
    pub residual_likelihood: Option<RiskLevel>,
    #[schema(required = true)]
    pub residual_impact: Option<RiskLevel>,
    #[schema(required = true)]
    pub treatment_rationale: Option<String>,
    pub treatment_items: Vec<TraceTreatmentItem>,
    pub controls: Vec<TraceControlNode>,
    pub trace_gaps: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsGapKind {
    AnnexAUnlinked,
    AnnexAEvidenceNotDefined,
    AnnexAEvidenceMissingOrStale,
    AnnexACheckFailed,
    RequiredPolicyNotInForce,
    RiskNoTreatment,
    RiskAcceptedUnapproved,
    TreatmentItemOverdue,
}

/// Why the record is a gap; the interface words it in the reader's language.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsGapReason {
    NoControlMapped,
    EvidenceItemMissing,
    EvidenceItemStale,
    EvidenceNotDefined,
    EvidenceNeverProvided,
    EvidenceStale,
    /// The control has evidence, but not every document it needs for the period.
    EvidenceNotCollected,
    CheckFailed,
    CheckInsufficientEvidence,
    /// A custom rule that did not report within its cadence.
    CheckNotReported,
    ControlNotAdopted,
    NoPolicyLinked,
    PolicyNotInForce,
    NoTreatment,
    AcceptanceNotProposed,
    AcceptancePending,
    AcceptanceRejected,
    AcceptanceWithdrawn,
    AcceptanceLapsed,
    /// Accepted for an earlier revision of the risk.
    AcceptanceSuperseded,
    AcceptanceReviewDue,
    TreatmentItemOverdue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsGapSeverity {
    High,
    Medium,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsGap {
    pub id: String,
    pub kind: IsmsGapKind,
    pub severity: IsmsGapSeverity,
    #[schema(required = true)]
    pub reference_code: Option<String>,
    /// The evidence item, check, control, policy, risk or treatment item the gap is about.
    pub title: String,
    /// The control an evidence item or a check belongs to, or the risk of a treatment item; null on every other gap.
    #[schema(required = true)]
    pub parent_title: Option<String>,
    pub reason: IsmsGapReason,
    /// Every requirement the gap holds back, in pack order; empty for a risk or a treatment item.
    pub requirements: Vec<String>,
    /// The day an overdue treatment item was due; null on every other gap.
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    pub target_kind: String,
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub secondary_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsReviewerTargetKind {
    Iso27001Soa,
    RiskSnapshot,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsReviewerDisposition {
    pub engagement_id: String,
    pub engagement_title: String,
    pub assurance_type: String,
    pub target_kind: IsmsReviewerTargetKind,
    pub target_id: String,
    pub target_title: String,
    pub disposition: Disposition,
    #[schema(required = true)]
    pub rationale: Option<String>,
    pub recorded_at: DateTime<Utc>,
    pub reviewer: PersonRef,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001IsmsReadinessResponse {
    pub access: Member,
    pub pack_activated: bool,
    #[schema(required = true)]
    pub readiness: Option<Iso27001ReadinessMetrics>,
    pub soa_summary: Iso27001SoaSummary,
    pub risk_summary: Iso27001RiskSummary,
    pub clauses: Vec<IsmsClauseStatus>,
    pub traceability: Vec<TraceabilityRow>,
    pub gaps: Vec<IsmsGap>,
    pub reviewer_dispositions: Vec<IsmsReviewerDisposition>,
}

impl NamesDocuments for TraceabilityRow {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.controls
            .iter_mut()
            .flat_map(|control| &mut control.evidence.documents)
            .map(|document| &mut document.title)
            .collect()
    }
}
