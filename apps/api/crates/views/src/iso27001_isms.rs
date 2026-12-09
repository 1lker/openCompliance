//! Unified ISO/IEC 27001:2022 ISMS readiness read model (`GET /api/iso-27001/readiness`).
//!
//! Calls `framework_packs::readiness::compute_for_pack` verbatim so every surface (`/frameworks`,
//! `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022`, Home, audit engagements, and `/iso-27001`)
//! reports ONE single canonical readiness figure. Aggregates Clauses 4–10 live counts from
//! existing registers without duplicating any register, builds Treatment-to-Evidence traceability
//! chains for `"mitigate"` ("Reduce") risks, builds the unified filterable gap list, and keeps
//! external reviewer dispositions strictly separate from the organisation's own readiness/status.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_controls::custom_rules::check_not_reported;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    check_review_store::Disposition,
    checks::CheckStatus,
    config::DueSoonWindow,
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, TODAY_UTC,
        evidence_items::{
            EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus, item_state,
        },
        evidence_schedule, isms_objectives,
        iso27001_soa::{self, Iso27001SoaSummary},
        program_risks::{
            RiskLevel,
            acceptances::ACCEPTANCE_SQL,
            method as risk_method,
            snapshots::{self as risk_snapshots, RiskAssessmentSnapshotHeader},
            treatment_items::RiskTreatmentItemStatus,
        },
    },
    errors::{database_unavailable, invalid, not_found},
    framework_packs::{
        Origin,
        readiness::{self as pack_readiness, ReadinessFigure, RequirementReadiness},
    },
    people::{PersonRef, person_json, person_sql},
    valid_id,
};

const ISO27001_FRAMEWORK: &str = "iso-iec-27001";
const ISO27001_EDITION: &str = "2022";
const PACK_ACTIVE: &str = "COALESCE((SELECT a.active FROM framework_pack_activations a
     WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
     ORDER BY a.id DESC LIMIT 1), false)";
const ISMS_CLAUSES: [(&str, &str); 7] = [
    ("4", "Context & Scope"),
    ("5", "Leadership, Policies & Roles"),
    ("6", "Planning — Risks, SoA & Objectives"),
    ("7", "Support"),
    ("8", "Operation"),
    ("9", "Performance Evaluation"),
    ("10", "Improvement"),
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Iso27001ReadinessQuery {
    engagement_id: Option<String>,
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
    fn record(&mut self, state: RequirementReadiness) {
        self.total += 1;
        match state {
            RequirementReadiness::Met => self.met += 1,
            RequirementReadiness::DueSoon => {
                self.met += 1;
                self.due_soon += 1;
            }
            RequirementReadiness::NotMet => self.not_met += 1,
            RequirementReadiness::NotApplicable => self.not_applicable += 1,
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
    pub title: String,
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
    pub title: String,
    pub detail: String,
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

#[derive(FromRow)]
struct LiveRiskStatusRow {
    risk_id: i64,
    risk_revision: i32,
    title: String,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    residual_likelihood: Option<RiskLevel>,
    residual_impact: Option<RiskLevel>,
    treatment_strategy: Option<String>,
    treatment_rationale: Option<String>,
    acceptance_state: Option<String>,
}

#[derive(FromRow)]
struct TreatmentItemSummaryRow {
    id: i64,
    risk_id: i64,
    risk_title: String,
    title: String,
    #[sqlx(json)]
    owner: PersonRef,
    due_on: NaiveDate,
    status: RiskTreatmentItemStatus,
    overdue: bool,
}

#[derive(FromRow)]
struct ActiveTreatmentControlRow {
    risk_id: i64,
    control_id: i64,
    control_revision: i32,
    control_title: String,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
}

#[derive(FromRow)]
struct ControlStandingRow {
    id: i64,
    excluded: bool,
    freshness_state: String,
    active_item_count: i64,
    non_na_check_count: i64,
    failing_or_not_reported_check_count: i64,
}

#[derive(FromRow)]
struct AnnexARefRow {
    control_id: i64,
    edition: String,
    code: String,
    source: String,
}

#[derive(FromRow)]
struct InForcePolicyRow {
    control_id: i64,
    policy_id: i64,
    title: String,
    revision: i32,
    effective_from: NaiveDate,
}

#[derive(FromRow)]
struct ControlItemRow {
    control_id: i64,
    id: i64,
    name: String,
    definition: DbJson<EvidenceItemDefinition>,
    latest_on: Option<NaiveDate>,
}

#[derive(FromRow)]
struct ControlCheckRow {
    control_id: i64,
    check_id: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ControlDocumentRow {
    control_id: i64,
    document_id: i64,
    version: i32,
    title: String,
    evidence_on: NaiveDate,
}

#[derive(FromRow)]
struct ControlManualRow {
    control_id: i64,
    id: i64,
    title: String,
    evidence_on: NaiveDate,
}

#[derive(FromRow)]
struct ClauseRegisterCounts {
    scope_entries_total: i64,
    scope_entries_active: i64,
    active_scope_periods: i64,
    policies_total: i64,
    policies_in_force: i64,
    policies_draft_or_review: i64,
    active_members_total: i64,
    compliance_managers: i64,
    administrators: i64,
    control_owners: i64,
    contributors: i64,
    controls_total: i64,
    controls_with_owner: i64,
    evidence_documents_total: i64,
    policy_acks_assigned: i64,
    policy_acks_completed: i64,
    internal_audits_total: i64,
    internal_audits_completed: i64,
    management_reviews_total: i64,
    management_reviews_completed: i64,
    nonconformities_total: i64,
    nonconformities_open: i64,
    nonconformities_overdue: i64,
    nonconformities_closed: i64,
}

#[derive(FromRow)]
struct UnlinkedAnnexARow {
    identifier: String,
    title: String,
}

#[derive(FromRow)]
struct ReviewerDispositionRow {
    engagement_id: String,
    engagement_title: String,
    assurance_type: String,
    iso27001_soa_version_id: Option<i64>,
    risk_snapshot_id: Option<i64>,
    target_title: String,
    disposition: Disposition,
    rationale: Option<String>,
    recorded_at: DateTime<Utc>,
    #[sqlx(json)]
    reviewer: PersonRef,
}

async fn read_clause_register_counts(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<ClauseRegisterCounts, AppError> {
    sqlx::query_as(&format!(
        "SELECT
            (SELECT count(*)::bigint FROM program_scope_entries WHERE workspace_id = $1)
                AS scope_entries_total,
            (SELECT count(*)::bigint FROM program_scope_entries e
             WHERE e.workspace_id = $1 AND program_scope_entry_active(e.workspace_id, e.id))
                AS scope_entries_active,
            (SELECT count(*)::bigint FROM program_scope_periods p
             WHERE p.workspace_id = $1
               AND p.in_scope_from <= {TODAY_UTC}
               AND (p.retired_on IS NULL OR p.retired_on > {TODAY_UTC}))
                AS active_scope_periods,
            (SELECT count(*)::bigint FROM program_policies
             WHERE workspace_id = $1 AND retired_at IS NULL)
                AS policies_total,
            (SELECT count(*)::bigint FROM program_policies p
             JOIN program_policy_review_schedule s
               ON (s.workspace_id, s.policy_id) = (p.workspace_id, p.id)
             WHERE p.workspace_id = $1 AND p.retired_at IS NULL AND s.in_force_revision IS NOT NULL)
                AS policies_in_force,
            (SELECT count(*)::bigint FROM program_policies p
             LEFT JOIN program_policy_review_schedule s
               ON (s.workspace_id, s.policy_id) = (p.workspace_id, p.id)
             WHERE p.workspace_id = $1 AND p.retired_at IS NULL AND s.in_force_revision IS NULL)
                AS policies_draft_or_review,
            (SELECT count(*)::bigint FROM workspace_members WHERE workspace_id = $1)
                AS active_members_total,
            (SELECT count(*)::bigint FROM workspace_members
             WHERE workspace_id = $1 AND role = 'operator' AND 'compliance_manager' = ANY(presets))
                AS compliance_managers,
            (SELECT count(*)::bigint FROM workspace_members
             WHERE workspace_id = $1 AND role = 'operator' AND 'administrator' = ANY(presets))
                AS administrators,
            (SELECT count(*)::bigint FROM workspace_members
             WHERE workspace_id = $1 AND role = 'operator' AND 'control_owner' = ANY(presets))
                AS control_owners,
            (SELECT count(*)::bigint FROM workspace_members
             WHERE workspace_id = $1 AND role = 'operator' AND 'contributor' = ANY(presets))
                AS contributors,
            (SELECT count(*)::bigint FROM program_controls WHERE workspace_id = $1)
                AS controls_total,
            (SELECT count(*)::bigint FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = $1
               AND EXISTS (
                   SELECT 1 FROM workspace_members m
                   WHERE m.workspace_id = c.workspace_id
                     AND m.member_id = COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)
                     AND m.role = 'operator'
               )) AS controls_with_owner,
            (SELECT count(*)::bigint FROM evidence_documents WHERE workspace_id = $1)
                AS evidence_documents_total,
            (SELECT count(*)::bigint FROM policy_acknowledgement_assignments a
             JOIN policy_acknowledgement_grants g
               ON (g.workspace_id, g.assignment_id) = (a.workspace_id, a.id)
             WHERE a.workspace_id = $1)
                AS policy_acks_assigned,
            (SELECT count(*)::bigint FROM policy_acknowledgement_assignments a
             JOIN policy_acknowledgement_grants g
               ON (g.workspace_id, g.assignment_id) = (a.workspace_id, a.id)
             JOIN policy_acknowledgements ack
               ON (ack.workspace_id, ack.assignment_id) = (a.workspace_id, a.id)
             WHERE a.workspace_id = $1)
                AS policy_acks_completed,
            (SELECT count(*)::bigint FROM internal_audits WHERE workspace_id = $1)
                AS internal_audits_total,
            (SELECT count(*)::bigint FROM internal_audits ia
             JOIN LATERAL (
                 SELECT r.status FROM internal_audit_revisions r
                 WHERE (r.workspace_id, r.audit_id) = (ia.workspace_id, ia.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE ia.workspace_id = $1 AND latest.status = 'completed')
                AS internal_audits_completed,
            (SELECT count(*)::bigint FROM management_reviews WHERE workspace_id = $1)
                AS management_reviews_total,
            (SELECT count(*)::bigint FROM management_reviews mr
             JOIN LATERAL (
                 SELECT r.status FROM management_review_revisions r
                 WHERE (r.workspace_id, r.review_id) = (mr.workspace_id, mr.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE mr.workspace_id = $1 AND latest.status = 'completed')
                AS management_reviews_completed,
            (SELECT count(*)::bigint FROM nonconformities WHERE workspace_id = $1)
                AS nonconformities_total,
            (SELECT count(*)::bigint FROM nonconformities nc
             JOIN LATERAL (
                 SELECT r.status FROM nonconformity_revisions r
                 WHERE (r.workspace_id, r.nonconformity_id) = (nc.workspace_id, nc.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE nc.workspace_id = $1 AND latest.status <> 'closed')
                AS nonconformities_open,
            (SELECT count(*)::bigint FROM nonconformities nc
             JOIN LATERAL (
                 SELECT r.status, r.due_on FROM nonconformity_revisions r
                 WHERE (r.workspace_id, r.nonconformity_id) = (nc.workspace_id, nc.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE nc.workspace_id = $1 AND latest.status <> 'closed'
               AND latest.due_on < {TODAY_UTC})
                AS nonconformities_overdue,
            (SELECT count(*)::bigint FROM nonconformities nc
             JOIN LATERAL (
                 SELECT r.status FROM nonconformity_revisions r
                 WHERE (r.workspace_id, r.nonconformity_id) = (nc.workspace_id, nc.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE nc.workspace_id = $1 AND latest.status = 'closed')
                AS nonconformities_closed"
    ))
    .bind(workspace_id)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)
}

async fn read_unlinked_annex_a(
    connection: &mut PgConnection,
    workspace_id: &str,
    authoritative_soa_id: Option<i64>,
    pack_activated: bool,
) -> Result<Vec<UnlinkedAnnexARow>, AppError> {
    if let Some(soa_id) = authoritative_soa_id {
        return sqlx::query_as(&format!(
            "SELECT se.annex_a_code AS identifier, se.annex_a_title AS title
             FROM iso27001_soa_entries se
             WHERE se.workspace_id = $1
               AND se.soa_version_id = $2
               AND se.applicable = true
               AND NOT EXISTS (
                   SELECT 1
                   FROM jsonb_array_elements(se.linked_controls) lc
                   JOIN program_controls c
                     ON c.workspace_id = $1
                    AND c.id = CASE
                            WHEN (lc->>'controlId') ~ '^[1-9][0-9]*$'
                            THEN (lc->>'controlId')::bigint
                        END
                   {LATEST_CONTROL_REVISION}
                   WHERE COALESCE(latest.definition->>'applicability', c.applicability::text)
                       <> 'excluded'
               )
               AND NOT EXISTS (
                   SELECT 1
                   FROM framework_packs p
                   JOIN framework_pack_requirements r
                     ON (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
                   JOIN framework_requirement_mappings m
                     ON (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                   JOIN program_controls c
                     ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
                   {LATEST_CONTROL_REVISION}
                   WHERE p.workspace_id = $1
                     AND p.origin = 'shipped'
                     AND p.framework = $3
                     AND p.edition = $4
                     AND {PACK_ACTIVE}
                     AND r.identifier = se.annex_a_code
                     AND COALESCE(latest.definition->>'applicability', c.applicability::text)
                         <> 'excluded'
               )
             ORDER BY se.position ASC"
        ))
        .bind(workspace_id)
        .bind(soa_id)
        .bind(ISO27001_FRAMEWORK)
        .bind(ISO27001_EDITION)
        .fetch_all(connection)
        .await
        .map_err(database_unavailable);
    }

    if !pack_activated {
        return Ok(Vec::new());
    }

    let rows: Vec<UnlinkedAnnexARow> = sqlx::query_as(&format!(
        "SELECT r.identifier, r.title
         FROM framework_packs p
         JOIN framework_pack_requirements r
           ON (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
         WHERE p.workspace_id = $1
           AND p.origin = 'shipped'
           AND p.framework = $2
           AND p.edition = $3
           AND {PACK_ACTIVE}
           AND r.identifier ~ '^A\\.[5-8]\\.[1-9][0-9]?$'
           AND NOT EXISTS (
               SELECT 1 FROM framework_requirement_mappings m
               WHERE (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
           )
         ORDER BY r.position ASC"
    ))
    .bind(workspace_id)
    .bind(ISO27001_FRAMEWORK)
    .bind(ISO27001_EDITION)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(rows
        .into_iter()
        .filter(|row| iso27001_soa::is_valid_annex_a_code(&row.identifier))
        .collect())
}

async fn build_traceability(
    connection: &mut PgConnection,
    workspace_id: &str,
    today: NaiveDate,
    due_soon_days: Option<u16>,
    mitigate_risks: &[&LiveRiskStatusRow],
    items_by_risk: &HashMap<i64, Vec<TraceTreatmentItem>>,
) -> Result<Vec<TraceabilityRow>, AppError> {
    if mitigate_risks.is_empty() {
        return Ok(Vec::new());
    }
    let risk_ids: Vec<i64> = mitigate_risks.iter().map(|risk| risk.risk_id).collect();
    let owner_sql = person_json(
        "c.workspace_id",
        "COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)",
    );
    let active_links: Vec<ActiveTreatmentControlRow> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (link.risk_id, link.control_id)
                link.risk_id,
                c.id AS control_id,
                COALESCE(latest.revision, 1) AS control_revision,
                COALESCE(latest.definition->>'title', c.title) AS control_title,
                {owner_sql} AS owner
         FROM risk_treatment_controls link
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE link.workspace_id = $1
           AND link.risk_id = ANY($2)
           AND link.unlinked_at IS NULL
         ORDER BY link.risk_id ASC, link.control_id ASC, link.id DESC"
    ))
    .bind(workspace_id)
    .bind(&risk_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;

    let control_ids: Vec<i64> = active_links
        .iter()
        .map(|row| row.control_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut standing_by_control: HashMap<i64, ControlStandingRow> = HashMap::new();
    let mut annex_a_by_control: HashMap<i64, Vec<TraceAnnexACode>> = HashMap::new();
    let mut policies_by_control: HashMap<i64, Vec<TracePolicyVersion>> = HashMap::new();
    let mut items_by_control: HashMap<i64, Vec<TraceEvidenceItem>> = HashMap::new();
    let mut checks_by_control: HashMap<i64, Vec<TraceCheckEvidence>> = HashMap::new();
    let mut docs_by_control: HashMap<i64, Vec<TraceDocumentEvidence>> = HashMap::new();
    let mut manual_by_control: HashMap<i64, Vec<TraceManualEvidence>> = HashMap::new();

    if !control_ids.is_empty() {
        // 0. Canonical control standing matching framework_packs/readiness.rs & evidence_schedule.rs.
        let freshness = evidence_schedule::freshness_join(
            "c.workspace_id",
            "c.id",
            "snapshot.revision",
            "snapshot.definition",
        );
        let not_reported = check_not_reported(
            "link.workspace_id",
            "link.check_id",
            "statement_timestamp()",
            None,
        );
        let standing_rows: Vec<ControlStandingRow> = sqlx::query_as(&format!(
            "SELECT c.id,
                    COALESCE(latest.definition->>'applicability', c.applicability::text)
                        = 'excluded' AS excluded,
                    freshness.freshness AS freshness_state,
                    (SELECT count(*)::bigint
                     FROM control_evidence_items i
                     CROSS JOIN LATERAL (
                         SELECT r.status FROM control_evidence_item_revisions r
                         WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                         ORDER BY r.revision DESC LIMIT 1
                     ) item_latest
                     WHERE i.workspace_id = c.workspace_id AND i.control_id = c.id
                       AND item_latest.status = 'active') AS active_item_count,
                    (SELECT count(*)::bigint
                     FROM control_evidence_links link
                     WHERE (link.workspace_id, link.control_id, link.control_revision)
                         = (c.workspace_id, c.id, snapshot.revision)
                       AND link.result <> 'not_applicable') AS non_na_check_count,
                    (SELECT count(*)::bigint
                     FROM (
                         SELECT DISTINCT ON (link.check_id)
                                link.result::text AS result,
                                {not_reported} AS not_reported
                         FROM control_evidence_links link
                         WHERE (link.workspace_id, link.control_id, link.control_revision)
                             = (c.workspace_id, c.id, snapshot.revision)
                           AND link.result <> 'not_applicable'
                         ORDER BY link.check_id,
                                  CASE link.result WHEN 'failed' THEN 0
                                                   WHEN 'insufficient_evidence' THEN 1
                                                   WHEN 'passed' THEN 2 ELSE 3 END,
                                  link.checked_at DESC, link.id DESC
                     ) pinned
                     WHERE pinned.result IN ('failed', 'insufficient_evidence')
                        OR (pinned.result = 'passed' AND pinned.not_reported))
                        AS failing_or_not_reported_check_count
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             CROSS JOIN LATERAL (
                 SELECT COALESCE(latest.revision, 1) AS revision,
                        COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
             ) snapshot
             {freshness}
             WHERE c.workspace_id = $1 AND c.id = ANY($2)"
        ))
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in standing_rows {
            standing_by_control.insert(row.id, row);
        }

        // 1. Annex A references with edition = '2022' from pack mappings + legacy control citations.
        let ref_rows: Vec<AnnexARefRow> = sqlx::query_as(&format!(
            "SELECT m.control_id, lower(p.edition) AS edition, upper(r.identifier) AS code,
                    'pack'::text AS source
             FROM framework_requirement_mappings m
             JOIN framework_pack_requirements r
               ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
             JOIN framework_packs p
               ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
             WHERE m.workspace_id = $1
               AND m.control_id = ANY($2)
               AND {PACK_ACTIVE}
               AND (p.legacy_framework = 'iso27001'
                    OR lower(p.framework) IN ('iso-iec-27001', 'iso27001'))
               AND lower(p.edition) = '2022'
               AND upper(r.identifier) ~ '^A\\.[5-8]\\.[1-9][0-9]?$'
             UNION ALL
             SELECT ref.control_id, lower(ref.edition) AS edition, upper(ref.reference_code) AS code,
                    'citation'::text AS source
             FROM control_framework_references ref
             JOIN program_controls c
               ON (c.workspace_id, c.id) = (ref.workspace_id, ref.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE ref.workspace_id = $1
               AND ref.control_id = ANY($2)
               AND ref.control_revision = COALESCE(latest.revision, 1)
               AND ref.framework = 'iso27001'
               AND lower(ref.edition) = '2022'
               AND upper(ref.reference_code) ~ '^A\\.[5-8]\\.[1-9][0-9]?$'"
        ))
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;

        let mut dedup_refs: HashMap<i64, BTreeMap<(String, String), TraceAnnexASource>> =
            HashMap::new();
        for row in ref_rows {
            if !iso27001_soa::is_valid_annex_a_code(&row.code) {
                continue;
            }
            let source = if row.source == "pack" {
                TraceAnnexASource::Pack
            } else {
                TraceAnnexASource::Citation
            };
            let entry = dedup_refs
                .entry(row.control_id)
                .or_default()
                .entry((row.code, row.edition))
                .or_insert(source);
            if source == TraceAnnexASource::Pack {
                *entry = TraceAnnexASource::Pack;
            }
        }
        for (cid, map) in dedup_refs {
            annex_a_by_control.insert(
                cid,
                map.into_iter()
                    .map(|((code, edition), source)| TraceAnnexACode {
                        edition,
                        code,
                        source,
                    })
                    .collect(),
            );
        }

        // 2. Linked in-force policy versions.
        let policy_rows: Vec<InForcePolicyRow> = sqlx::query_as(
            "SELECT DISTINCT ON (link.control_id, p.id)
                    link.control_id,
                    p.id AS policy_id,
                    rev.title,
                    s.in_force_revision AS revision,
                    s.effective_from
             FROM program_policy_control_links link
             JOIN program_policies p
               ON (p.workspace_id, p.id) = (link.workspace_id, link.policy_id)
             JOIN program_policy_review_schedule s
               ON (s.workspace_id, s.policy_id) = (p.workspace_id, p.id)
             JOIN program_policy_revisions rev
               ON (rev.workspace_id, rev.policy_id, rev.revision)
                = (p.workspace_id, p.id, s.in_force_revision)
             WHERE link.workspace_id = $1
               AND link.control_id = ANY($2)
               AND link.unlinked_at IS NULL
               AND p.retired_at IS NULL
               AND s.in_force_revision IS NOT NULL
               AND s.effective_from IS NOT NULL
             ORDER BY link.control_id ASC, p.id ASC, link.id DESC",
        )
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in policy_rows {
            policies_by_control
                .entry(row.control_id)
                .or_default()
                .push(TracePolicyVersion {
                    policy_id: row.policy_id.to_string(),
                    title: row.title,
                    revision: row.revision,
                    effective_from: row.effective_from,
                });
        }

        // 3. Required active evidence items.
        let item_rows: Vec<ControlItemRow> = sqlx::query_as(
            "SELECT i.control_id,
                    i.id,
                    latest.definition->>'name' AS name,
                    latest.definition,
                    (SELECT max(p.evidence_on)
                     FROM control_evidence_item_documents l
                     JOIN control_document_pins p
                       ON (p.workspace_id, p.id) = (l.workspace_id, l.pin_id)
                     WHERE (l.workspace_id, l.item_id) = (i.workspace_id, i.id)) AS latest_on
             FROM control_evidence_items i
             CROSS JOIN LATERAL (
                 SELECT r.definition, r.status FROM control_evidence_item_revisions r
                 WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest
             WHERE i.workspace_id = $1
               AND i.control_id = ANY($2)
               AND latest.status = 'active'
               AND latest.definition->>'need' = 'required'
             ORDER BY i.control_id ASC, i.id ASC",
        )
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in item_rows {
            let (state, _) = item_state(
                &row.definition.0,
                EvidenceItemStatus::Active,
                row.latest_on,
                today,
                due_soon_days,
            );
            items_by_control
                .entry(row.control_id)
                .or_default()
                .push(TraceEvidenceItem {
                    id: row.id.to_string(),
                    name: row.name,
                    state,
                });
        }

        // 4. Pinned checks on latest control revision.
        let check_rows: Vec<ControlCheckRow> = sqlx::query_as(&format!(
            "SELECT DISTINCT ON (link.control_id, link.check_id)
                    link.control_id,
                    link.check_id,
                    link.check_title AS title,
                    link.result,
                    link.checked_at
             FROM control_evidence_links link
             JOIN program_controls c
               ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE link.workspace_id = $1
               AND link.control_id = ANY($2)
               AND link.control_revision = COALESCE(latest.revision, 1)
             ORDER BY link.control_id ASC, link.check_id ASC,
                      CASE link.result
                          WHEN 'failed' THEN 0
                          WHEN 'insufficient_evidence' THEN 1
                          WHEN 'passed' THEN 2
                          ELSE 3
                      END,
                      link.checked_at DESC, link.id DESC"
        ))
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in check_rows {
            checks_by_control
                .entry(row.control_id)
                .or_default()
                .push(TraceCheckEvidence {
                    check_id: row.check_id,
                    title: row.title,
                    result: row.result,
                    checked_at: row.checked_at,
                });
        }

        // 5. Pinned documents on latest control revision.
        let doc_rows: Vec<ControlDocumentRow> = sqlx::query_as(&format!(
            "SELECT p.control_id,
                    p.document_id,
                    p.document_version AS version,
                    d.title,
                    p.evidence_on
             FROM control_document_pins p
             JOIN evidence_documents d
               ON (d.workspace_id, d.id) = (p.workspace_id, p.document_id)
             JOIN program_controls c
               ON (c.workspace_id, c.id) = (p.workspace_id, p.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE p.workspace_id = $1
               AND p.control_id = ANY($2)
               AND p.control_revision = COALESCE(latest.revision, 1)
             ORDER BY p.control_id ASC, p.evidence_on DESC, p.id DESC"
        ))
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in doc_rows {
            docs_by_control
                .entry(row.control_id)
                .or_default()
                .push(TraceDocumentEvidence {
                    document_id: row.document_id.to_string(),
                    version: row.version,
                    title: row.title,
                    evidence_on: row.evidence_on,
                });
        }

        // 6. Manual evidence on latest control revision.
        let manual_rows: Vec<ControlManualRow> = sqlx::query_as(&format!(
            "SELECT me.control_id,
                    me.id,
                    me.title,
                    me.evidence_on
             FROM control_manual_evidence me
             JOIN program_controls c
               ON (c.workspace_id, c.id) = (me.workspace_id, me.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE me.workspace_id = $1
               AND me.control_id = ANY($2)
               AND me.control_revision = COALESCE(latest.revision, 1)
             ORDER BY me.control_id ASC, me.evidence_on DESC, me.id DESC"
        ))
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in manual_rows {
            manual_by_control
                .entry(row.control_id)
                .or_default()
                .push(TraceManualEvidence {
                    id: row.id.to_string(),
                    control_id: row.control_id.to_string(),
                    title: row.title,
                    evidence_on: row.evidence_on,
                });
        }
    }

    let mut controls_by_risk: HashMap<i64, Vec<TraceControlNode>> = HashMap::new();
    let mut has_current_evidence_by_control: HashMap<i64, bool> = HashMap::new();
    for link in active_links {
        let required_items = items_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let checks = checks_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let documents = docs_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let manual_evidence = manual_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let has_missing_or_stale_required_item = required_items.iter().any(|item| {
            matches!(
                item.state,
                EvidenceItemState::Missing | EvidenceItemState::Stale
            )
        });
        let (evidence_defined, has_current_evidence) =
            match standing_by_control.get(&link.control_id) {
                Some(state) => {
                    let defined = state.excluded
                        || state.active_item_count > 0
                        || state.non_na_check_count > 0
                        || state.freshness_state != "never_provided";
                    let current = !state.excluded
                        && matches!(state.freshness_state.as_str(), "current" | "due_soon")
                        && !has_missing_or_stale_required_item
                        && state.failing_or_not_reported_check_count == 0;
                    (defined, current)
                }
                None => (false, false),
            };
        has_current_evidence_by_control.insert(link.control_id, has_current_evidence);
        controls_by_risk
            .entry(link.risk_id)
            .or_default()
            .push(TraceControlNode {
                control_id: link.control_id.to_string(),
                control_revision: link.control_revision,
                control_title: link.control_title,
                owner: link.owner,
                evidence_defined,
                annex_a_codes: annex_a_by_control
                    .get(&link.control_id)
                    .cloned()
                    .unwrap_or_default(),
                in_force_policies: policies_by_control
                    .get(&link.control_id)
                    .cloned()
                    .unwrap_or_default(),
                evidence: TraceControlEvidence {
                    required_items,
                    checks,
                    documents,
                    manual_evidence,
                },
            });
    }

    let mut rows = Vec::with_capacity(mitigate_risks.len());
    for risk in mitigate_risks {
        let controls = controls_by_risk.remove(&risk.risk_id).unwrap_or_default();
        let mut trace_gaps = Vec::new();
        if controls.is_empty() {
            trace_gaps.push("no_linked_control".to_owned());
        } else {
            if !controls.iter().any(|c| !c.annex_a_codes.is_empty()) {
                trace_gaps.push("missing_annex_a_reference".to_owned());
            }
            if !controls.iter().any(|c| !c.in_force_policies.is_empty()) {
                trace_gaps.push("missing_in_force_policy".to_owned());
            }
            let has_evidence = controls.iter().any(|c| {
                c.control_id
                    .parse::<i64>()
                    .ok()
                    .and_then(|cid| has_current_evidence_by_control.get(&cid).copied())
                    .unwrap_or(false)
            });
            if !has_evidence {
                trace_gaps.push("missing_evidence".to_owned());
            }
        }
        rows.push(TraceabilityRow {
            risk_id: risk.risk_id.to_string(),
            risk_title: risk.title.clone(),
            risk_revision: risk.risk_revision,
            inherent_likelihood: risk.likelihood,
            inherent_impact: risk.impact,
            residual_likelihood: risk.residual_likelihood,
            residual_impact: risk.residual_impact,
            treatment_rationale: risk.treatment_rationale.clone(),
            treatment_items: items_by_risk
                .get(&risk.risk_id)
                .cloned()
                .unwrap_or_default(),
            controls,
            trace_gaps,
        });
    }

    Ok(rows)
}

async fn read_reviewer_dispositions(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: Option<&str>,
) -> Result<Vec<IsmsReviewerDisposition>, AppError> {
    let rows: Vec<ReviewerDispositionRow> = sqlx::query_as(concat!(
        "SELECT DISTINCT ON (f.engagement_id, f.iso27001_soa_version_id, f.risk_snapshot_id)
                e.id AS engagement_id,
                e.title AS engagement_title,
                e.assurance_type,
                f.iso27001_soa_version_id,
                f.risk_snapshot_id,
                COALESCE(soa.title, snap.title, '') AS target_title,
                f.disposition,
                f.message AS rationale,
                f.recorded_at, ",
        person_sql!("f.workspace_id", "f.author_member_id"),
        " AS reviewer
         FROM audit_engagement_feedback f
         JOIN audit_engagements e
           ON (e.workspace_id, e.id) = (f.workspace_id, f.engagement_id)
         LEFT JOIN iso27001_soa_versions soa
           ON (soa.workspace_id, soa.id) = (f.workspace_id, f.iso27001_soa_version_id)
         LEFT JOIN program_risk_assessment_snapshots snap
           ON (snap.workspace_id, snap.id) = (f.workspace_id, f.risk_snapshot_id)
         WHERE f.workspace_id = $1
           AND f.kind = 'disposition'
           AND (f.iso27001_soa_version_id IS NOT NULL OR f.risk_snapshot_id IS NOT NULL)
           AND (
               ($2::text IS NOT NULL AND e.id = $2)
               OR ($2::text IS NULL AND e.revoked_at IS NULL AND e.completed_at IS NULL)
           )
         ORDER BY f.engagement_id, f.iso27001_soa_version_id, f.risk_snapshot_id, f.id DESC"
    ))
    .bind(workspace_id)
    .bind(engagement_id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;

    let mut dispositions: Vec<IsmsReviewerDisposition> = rows
        .into_iter()
        .filter_map(|row| {
            let (target_kind, target_id) = match (row.iso27001_soa_version_id, row.risk_snapshot_id)
            {
                (Some(soa_id), None) => (IsmsReviewerTargetKind::Iso27001Soa, soa_id.to_string()),
                (None, Some(snap_id)) => {
                    (IsmsReviewerTargetKind::RiskSnapshot, snap_id.to_string())
                }
                _ => return None,
            };
            Some(IsmsReviewerDisposition {
                engagement_id: row.engagement_id,
                engagement_title: row.engagement_title,
                assurance_type: row.assurance_type,
                target_kind,
                target_id,
                target_title: row.target_title,
                disposition: row.disposition,
                rationale: row.rationale,
                recorded_at: row.recorded_at,
                reviewer: row.reviewer,
            })
        })
        .collect();
    dispositions.sort_by_key(|b| std::cmp::Reverse(b.recorded_at));
    Ok(dispositions)
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/readiness",
    operation_id = "readIso27001IsmsReadiness",
    params(
        ("engagementId" = Option<String>, Query, description = "Optional audit engagement ID in this workspace to scope external reviewer dispositions")
    ),
    responses(
        (status = 200, description = "Unified ISO/IEC 27001:2022 ISMS readiness overview, Clauses 4-10 live register links, treatment-to-evidence traceability, unified gaps and separate reviewer dispositions", body = Iso27001IsmsReadinessResponse),
        (status = 400, description = "Invalid engagementId query parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Requested engagement unavailable in this workspace", body = ApiError),
        (status = 500, description = "ISO 27001 ISMS readiness could not be computed", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<Iso27001ReadinessQuery>, QueryRejection>,
) -> Result<Json<Iso27001IsmsReadinessResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let engagement_id = match query.engagement_id.as_deref() {
        Some(raw) => {
            if !valid_id(raw) {
                return Err(invalid());
            }
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM audit_engagements
                     WHERE workspace_id = $1 AND id = $2
                 )",
            )
            .bind(&member.workspace_id)
            .bind(raw)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_unavailable)?;
            if !exists {
                return Err(not_found());
            }
            Some(raw.to_owned())
        }
        None => None,
    };

    let due_soon = window.map(|Extension(window)| window);
    let today: NaiveDate = sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;

    // Single canonical readiness calculation shared verbatim with /api/framework-packs/.../readiness.
    let computed = pack_readiness::compute_for_pack(
        &mut tx,
        &member,
        Origin::Shipped,
        ISO27001_FRAMEWORK,
        ISO27001_EDITION,
        due_soon,
        None,
    )
    .await?;

    let pack_activated = computed.is_some();
    let readiness = computed.as_ref().map(|comp| {
        let mut clauses_summary = RequirementSubsetSummary::default();
        let mut annex_a_summary = RequirementSubsetSummary::default();
        for (identifier, &state) in &comp.requirements_by_identifier {
            if ISMS_CLAUSES.iter().any(|(clause, _)| clause == identifier) {
                clauses_summary.record(state);
            } else if iso27001_soa::is_valid_annex_a_code(identifier) {
                annex_a_summary.record(state);
            }
        }
        Iso27001ReadinessMetrics {
            as_of: comp.report.as_of(),
            judged_on: comp.report.judged_on(),
            figure: comp.report.figure().clone(),
            evidence_not_defined_count: comp.evidence_not_defined_count,
            clauses_summary,
            annex_a_summary,
        }
    });

    let soa_summary = iso27001_soa::read_summary(&mut tx, &member.workspace_id).await?;
    let method = risk_method::read_method(&mut tx, &member.workspace_id).await?;
    let (latest_snapshot, snapshot_count) =
        risk_snapshots::read_latest_snapshot_header(&mut tx, &member.workspace_id).await?;
    let objectives_summary = isms_objectives::count_summary(&mut tx, &member.workspace_id).await?;
    let counts = read_clause_register_counts(&mut tx, &member.workspace_id).await?;

    // Live risk status & acceptance checks (strictly using `acceptance_sql!()` for accepted risks).
    let live_risks: Vec<LiveRiskStatusRow> = sqlx::query_as(&format!(
        "SELECT risk.id AS risk_id,
                snapshot.revision AS risk_revision,
                snapshot.title,
                snapshot.likelihood,
                snapshot.impact,
                snapshot.residual_likelihood,
                snapshot.residual_impact,
                snapshot.treatment_strategy::text AS treatment_strategy,
                snapshot.treatment_rationale,
                ({ACCEPTANCE_SQL})->>'state' AS acceptance_state
         FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id, risk_id) = (risk.workspace_id, risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         WHERE risk.workspace_id = $1
         ORDER BY risk.id ASC"
    ))
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let treatment_item_rows: Vec<TreatmentItemSummaryRow> = sqlx::query_as(&format!(
        concat!(
            "SELECT item.id,
                    item.risk_id,
                    snapshot.title AS risk_title,
                    item.title, ",
            person_sql!("item.workspace_id", "item.owner_member_id"),
            " AS owner,
                    item.due_on,
                    item.status,
                    (item.status <> 'completed' AND item.due_on < {today}) AS overdue
             FROM program_risk_treatment_items item
             JOIN LATERAL (
                 SELECT s.title FROM program_risk_snapshots s
                 WHERE (s.workspace_id, s.risk_id) = (item.workspace_id, item.risk_id)
                 ORDER BY s.revision DESC LIMIT 1
             ) snapshot ON TRUE
             WHERE item.workspace_id = $1
             ORDER BY item.due_on ASC, item.id ASC"
        ),
        today = TODAY_UTC
    ))
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let mut total_risks = 0_i64;
    let mut untreated_count = 0_i64;
    let mut accepted_without_approval_count = 0_i64;
    let mut mitigate_risks: Vec<&LiveRiskStatusRow> = Vec::new();
    for risk in &live_risks {
        total_risks += 1;
        match risk.treatment_strategy.as_deref() {
            None => untreated_count += 1,
            Some("accept") if risk.acceptance_state.as_deref() != Some("approved") => {
                accepted_without_approval_count += 1;
            }
            Some("mitigate") => mitigate_risks.push(risk),
            _ => {}
        }
    }

    let mut treatment_items_open = 0_i64;
    let mut treatment_items_in_progress = 0_i64;
    let mut treatment_items_completed = 0_i64;
    let mut overdue_treatment_item_count = 0_i64;
    let mut items_by_risk: HashMap<i64, Vec<TraceTreatmentItem>> = HashMap::new();
    for row in &treatment_item_rows {
        match row.status {
            RiskTreatmentItemStatus::Open => treatment_items_open += 1,
            RiskTreatmentItemStatus::InProgress => treatment_items_in_progress += 1,
            RiskTreatmentItemStatus::Completed => treatment_items_completed += 1,
        }
        if row.overdue {
            overdue_treatment_item_count += 1;
        }
        items_by_risk
            .entry(row.risk_id)
            .or_default()
            .push(TraceTreatmentItem {
                id: row.id.to_string(),
                title: row.title.clone(),
                owner: row.owner.clone(),
                due_on: row.due_on,
                status: row.status,
                overdue: row.overdue,
            });
    }

    let risk_summary = Iso27001RiskSummary {
        method_documented: method.is_some(),
        method_updated_at: method.as_ref().map(|m| m.updated_at),
        total_risks,
        untreated_count,
        accepted_without_approval_count,
        overdue_treatment_item_count,
        latest_snapshot,
        snapshot_count,
    };

    let required_policies_missing = computed
        .as_ref()
        .map(|comp| comp.policy_gaps.iter().filter(|gap| gap.required).count() as i64)
        .unwrap_or(0);
    let figure_controls_met = computed
        .as_ref()
        .map(|comp| comp.report.figure().met)
        .unwrap_or(0);
    let figure_controls_applicable = computed
        .as_ref()
        .map(|comp| comp.report.figure().applicable)
        .unwrap_or(0);

    let clauses = ISMS_CLAUSES
        .iter()
        .map(|&(clause, title)| {
            let readiness_state = computed
                .as_ref()
                .and_then(|comp| comp.requirements_by_identifier.get(clause).copied());
            let (metrics, links) = match clause {
                "4" => (
                    vec![
                        ClauseMetric {
                            key: "scope_entries_active".to_owned(),
                            label: "Active scope entries".to_owned(),
                            count: counts.scope_entries_active,
                        },
                        ClauseMetric {
                            key: "scope_entries_total".to_owned(),
                            label: "Total scope entries".to_owned(),
                            count: counts.scope_entries_total,
                        },
                        ClauseMetric {
                            key: "active_scope_periods".to_owned(),
                            label: "Active scope periods".to_owned(),
                            count: counts.active_scope_periods,
                        },
                    ],
                    vec![ClauseRegisterLink {
                        label: "Program scope".to_owned(),
                        view: "program-scope".to_owned(),
                        section: None,
                        count: counts.scope_entries_active,
                    }],
                ),
                "5" => (
                    vec![
                        ClauseMetric {
                            key: "policies_in_force".to_owned(),
                            label: "Policies in force".to_owned(),
                            count: counts.policies_in_force,
                        },
                        ClauseMetric {
                            key: "policies_draft_or_review".to_owned(),
                            label: "Policies not in force".to_owned(),
                            count: counts.policies_draft_or_review,
                        },
                        ClauseMetric {
                            key: "required_policies_missing".to_owned(),
                            label: "Required ISO policies missing".to_owned(),
                            count: required_policies_missing,
                        },
                        ClauseMetric {
                            key: "active_members_total".to_owned(),
                            label: "Workspace members".to_owned(),
                            count: counts.active_members_total,
                        },
                        ClauseMetric {
                            key: "compliance_managers".to_owned(),
                            label: "Compliance managers".to_owned(),
                            count: counts.compliance_managers,
                        },
                        ClauseMetric {
                            key: "administrators".to_owned(),
                            label: "Administrators".to_owned(),
                            count: counts.administrators,
                        },
                        ClauseMetric {
                            key: "control_owners".to_owned(),
                            label: "Control owners".to_owned(),
                            count: counts.control_owners,
                        },
                        ClauseMetric {
                            key: "contributors".to_owned(),
                            label: "Contributors".to_owned(),
                            count: counts.contributors,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Policies".to_owned(),
                            view: "policies".to_owned(),
                            section: None,
                            count: counts.policies_total,
                        },
                        ClauseRegisterLink {
                            label: "Members & roles".to_owned(),
                            view: "members".to_owned(),
                            section: None,
                            count: counts.active_members_total,
                        },
                    ],
                ),
                "6" => (
                    vec![
                        ClauseMetric {
                            key: "risk_method_documented".to_owned(),
                            label: "Risk assessment method documented".to_owned(),
                            count: i64::from(risk_summary.method_documented),
                        },
                        ClauseMetric {
                            key: "risks_total".to_owned(),
                            label: "Assessed risks".to_owned(),
                            count: risk_summary.total_risks,
                        },
                        ClauseMetric {
                            key: "soa_approved_count".to_owned(),
                            label: "Approved SoA versions".to_owned(),
                            count: soa_summary.approved_count,
                        },
                        ClauseMetric {
                            key: "objectives_active".to_owned(),
                            label: "Active ISMS objectives".to_owned(),
                            count: objectives_summary.active,
                        },
                        ClauseMetric {
                            key: "objectives_met".to_owned(),
                            label: "Met ISMS objectives".to_owned(),
                            count: objectives_summary.met,
                        },
                        ClauseMetric {
                            key: "objectives_total".to_owned(),
                            label: "Total ISMS objectives".to_owned(),
                            count: objectives_summary.total,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Statement of Applicability".to_owned(),
                            view: "iso27001-isms".to_owned(),
                            section: Some("soa".to_owned()),
                            count: soa_summary.approved_count,
                        },
                        ClauseRegisterLink {
                            label: "Risk register".to_owned(),
                            view: "risk-register".to_owned(),
                            section: None,
                            count: risk_summary.total_risks,
                        },
                    ],
                ),
                "7" => (
                    vec![
                        ClauseMetric {
                            key: "evidence_documents_total".to_owned(),
                            label: "Evidence documents".to_owned(),
                            count: counts.evidence_documents_total,
                        },
                        ClauseMetric {
                            key: "policy_acknowledgements_completed".to_owned(),
                            label: "Completed policy acknowledgements".to_owned(),
                            count: counts.policy_acks_completed,
                        },
                        ClauseMetric {
                            key: "policy_acknowledgements_assigned".to_owned(),
                            label: "Assigned policy acknowledgements".to_owned(),
                            count: counts.policy_acks_assigned,
                        },
                        ClauseMetric {
                            key: "controls_with_owner".to_owned(),
                            label: "Controls with active owner".to_owned(),
                            count: counts.controls_with_owner,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Evidence documents".to_owned(),
                            view: "evidence-documents".to_owned(),
                            section: None,
                            count: counts.evidence_documents_total,
                        },
                        ClauseRegisterLink {
                            label: "Controls".to_owned(),
                            view: "controls".to_owned(),
                            section: None,
                            count: counts.controls_total,
                        },
                    ],
                ),
                "8" => (
                    vec![
                        ClauseMetric {
                            key: "treatment_items_open".to_owned(),
                            label: "Open treatment plan items".to_owned(),
                            count: treatment_items_open + treatment_items_in_progress,
                        },
                        ClauseMetric {
                            key: "treatment_items_completed".to_owned(),
                            label: "Completed treatment plan items".to_owned(),
                            count: treatment_items_completed,
                        },
                        ClauseMetric {
                            key: "treatment_items_overdue".to_owned(),
                            label: "Overdue treatment plan items".to_owned(),
                            count: overdue_treatment_item_count,
                        },
                        ClauseMetric {
                            key: "risk_snapshots_count".to_owned(),
                            label: "Frozen risk snapshots".to_owned(),
                            count: risk_summary.snapshot_count,
                        },
                        ClauseMetric {
                            key: "requirements_met".to_owned(),
                            label: "ISO requirements met".to_owned(),
                            count: figure_controls_met,
                        },
                        ClauseMetric {
                            key: "requirements_applicable".to_owned(),
                            label: "Applicable ISO requirements".to_owned(),
                            count: figure_controls_applicable,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Risk assessment & snapshots".to_owned(),
                            view: "iso27001-isms".to_owned(),
                            section: Some("risks".to_owned()),
                            count: risk_summary.snapshot_count,
                        },
                        ClauseRegisterLink {
                            label: "Traceability".to_owned(),
                            view: "iso27001-isms".to_owned(),
                            section: Some("traceability".to_owned()),
                            count: mitigate_risks.len() as i64,
                        },
                    ],
                ),
                "9" => (
                    vec![
                        ClauseMetric {
                            key: "internal_audits_total".to_owned(),
                            label: "Internal audits".to_owned(),
                            count: counts.internal_audits_total,
                        },
                        ClauseMetric {
                            key: "internal_audits_completed".to_owned(),
                            label: "Completed internal audits".to_owned(),
                            count: counts.internal_audits_completed,
                        },
                        ClauseMetric {
                            key: "management_reviews_total".to_owned(),
                            label: "Management reviews".to_owned(),
                            count: counts.management_reviews_total,
                        },
                        ClauseMetric {
                            key: "management_reviews_completed".to_owned(),
                            label: "Completed management reviews".to_owned(),
                            count: counts.management_reviews_completed,
                        },
                    ],
                    vec![ClauseRegisterLink {
                        label: "Internal audits & management reviews".to_owned(),
                        view: "internal-audits".to_owned(),
                        section: None,
                        count: counts.internal_audits_total + counts.management_reviews_total,
                    }],
                ),
                "10" => (
                    vec![
                        ClauseMetric {
                            key: "nonconformities_total".to_owned(),
                            label: "Nonconformities & CAPA".to_owned(),
                            count: counts.nonconformities_total,
                        },
                        ClauseMetric {
                            key: "nonconformities_open".to_owned(),
                            label: "Open nonconformities".to_owned(),
                            count: counts.nonconformities_open,
                        },
                        ClauseMetric {
                            key: "nonconformities_overdue".to_owned(),
                            label: "Overdue nonconformities".to_owned(),
                            count: counts.nonconformities_overdue,
                        },
                        ClauseMetric {
                            key: "nonconformities_closed".to_owned(),
                            label: "Closed nonconformities".to_owned(),
                            count: counts.nonconformities_closed,
                        },
                    ],
                    vec![ClauseRegisterLink {
                        label: "Nonconformities & corrective actions".to_owned(),
                        view: "internal-audits".to_owned(),
                        section: None,
                        count: counts.nonconformities_total,
                    }],
                ),
                _ => (Vec::new(), Vec::new()),
            };
            IsmsClauseStatus {
                clause: clause.to_owned(),
                title: title.to_owned(),
                readiness_state,
                metrics,
                links,
            }
        })
        .collect();

    let traceability = build_traceability(
        &mut tx,
        &member.workspace_id,
        today,
        due_soon.map(DueSoonWindow::days),
        &mitigate_risks,
        &items_by_risk,
    )
    .await?;

    // Unified gaps list across all required classes.
    let mut gaps: Vec<IsmsGap> = Vec::new();
    let authoritative_soa_id = soa_summary
        .latest_approved
        .as_ref()
        .or(soa_summary.active_draft.as_ref())
        .and_then(|soa| soa.id.parse::<i64>().ok());

    // 1. Applicable Annex A controls with no applicable linked control (runs whenever an
    //    authoritative SoA exists, even before the shipped ISO pack is activated, or when the pack
    //    is active).
    let unlinked_annex_a = read_unlinked_annex_a(
        &mut tx,
        &member.workspace_id,
        authoritative_soa_id,
        pack_activated,
    )
    .await?;
    for row in unlinked_annex_a {
        gaps.push(IsmsGap {
            id: format!("annex_a_unlinked:{}", row.identifier),
            kind: IsmsGapKind::AnnexAUnlinked,
            severity: IsmsGapSeverity::High,
            reference_code: Some(row.identifier.clone()),
            title: format!("{} — {}", row.identifier, row.title),
            detail: "Applicable Annex A requirement has no mapped workspace control.".to_owned(),
            target_kind: "soa_entry".to_owned(),
            target_id: row.identifier,
            secondary_id: None,
        });
    }

    if let Some(comp) = &computed {
        // 2. Controls with evidence not defined vs missing/stale evidence.
        let mut doc_gap_controls: HashSet<&str> = HashSet::new();
        for doc_gap in &comp.document_gaps {
            doc_gap_controls.insert(doc_gap.control_id.as_str());
            let first_req = doc_gap.requirements.first().cloned();
            let state_label = match doc_gap.state {
                "missing" => "missing",
                "stale" => "stale",
                "due_soon" => "due soon",
                "not_applicable" => "not applicable",
                other => other,
            };
            gaps.push(IsmsGap {
                id: format!(
                    "annex_a_evidence_doc:{}:{}",
                    doc_gap.control_id, doc_gap.item_id
                ),
                kind: IsmsGapKind::AnnexAEvidenceMissingOrStale,
                severity: IsmsGapSeverity::Medium,
                reference_code: first_req,
                title: format!("{} — {}", doc_gap.control_title, doc_gap.name),
                detail: format!(
                    "Required evidence item is {state_label} ({}).",
                    doc_gap.requirements.join(", ")
                ),
                target_kind: "evidence_item".to_owned(),
                target_id: doc_gap.control_id.clone(),
                secondary_id: Some(doc_gap.item_id.clone()),
            });
        }

        for ctrl_gap in &comp.control_gaps {
            let first_req = ctrl_gap.requirements.first().cloned();
            if ctrl_gap.evidence_not_defined {
                gaps.push(IsmsGap {
                    id: format!("annex_a_evidence_not_defined:{}", ctrl_gap.control_id),
                    kind: IsmsGapKind::AnnexAEvidenceNotDefined,
                    severity: IsmsGapSeverity::High,
                    reference_code: first_req,
                    title: format!("Evidence not defined — {}", ctrl_gap.title),
                    detail: format!(
                        "Mapped control has no defined evidence items, checks, or evidence ({}).",
                        ctrl_gap.requirements.join(", ")
                    ),
                    target_kind: "control".to_owned(),
                    target_id: ctrl_gap.control_id.clone(),
                    secondary_id: None,
                });
            } else if ctrl_gap.freshness_state == "never_provided"
                || ctrl_gap.freshness_state == "stale"
                || !doc_gap_controls.contains(ctrl_gap.control_id.as_str())
            {
                let state_label = match ctrl_gap.freshness_state {
                    "never_provided" => "never provided",
                    "stale" => "stale",
                    other => other,
                };
                gaps.push(IsmsGap {
                    id: format!("annex_a_evidence_control:{}", ctrl_gap.control_id),
                    kind: IsmsGapKind::AnnexAEvidenceMissingOrStale,
                    severity: IsmsGapSeverity::Medium,
                    reference_code: first_req,
                    title: ctrl_gap.title.clone(),
                    detail: format!(
                        "Control evidence is {state_label} ({}).",
                        ctrl_gap.requirements.join(", ")
                    ),
                    target_kind: "control".to_owned(),
                    target_id: ctrl_gap.control_id.clone(),
                    secondary_id: None,
                });
            }
        }

        // 3. Failing or unreported checks.
        for chk_gap in &comp.check_gaps {
            let first_req = chk_gap.requirements.first().cloned();
            let reason = if chk_gap.not_reported {
                "custom rule not reported within cadence"
            } else if chk_gap.result == CheckStatus::InsufficientEvidence {
                "insufficient evidence"
            } else {
                "check failed"
            };
            gaps.push(IsmsGap {
                id: format!("annex_a_check:{}:{}", chk_gap.control_id, chk_gap.check_id),
                kind: IsmsGapKind::AnnexACheckFailed,
                severity: IsmsGapSeverity::High,
                reference_code: first_req,
                title: format!("{} — {}", chk_gap.control_title, chk_gap.title),
                detail: format!(
                    "Pinned check holds back {} ({reason}).",
                    chk_gap.requirements.join(", ")
                ),
                target_kind: "check".to_owned(),
                target_id: chk_gap.check_id.clone(),
                secondary_id: Some(chk_gap.control_id.clone()),
            });
        }

        // 4. Required or linked policies not in force.
        for (index, pol_gap) in comp.policy_gaps.iter().enumerate() {
            let first_req = pol_gap.requirements.first().cloned();
            let (target_kind, target_id) = if let Some(policy_id) = &pol_gap.policy_id {
                ("policy".to_owned(), policy_id.clone())
            } else if let Some(control_id) = pol_gap.control_ids.first() {
                ("control".to_owned(), control_id.clone())
            } else {
                ("policies".to_owned(), String::new())
            };
            let detail = match pol_gap.state {
                "control_not_adopted" => format!(
                    "Required policy carrier control is not adopted ({}).",
                    pol_gap.requirements.join(", ")
                ),
                "no_policy_linked" => format!(
                    "No policy is linked to the carrier control ({}).",
                    pol_gap.requirements.join(", ")
                ),
                _ => format!(
                    "Linked policy does not have a published revision in force ({}).",
                    pol_gap.requirements.join(", ")
                ),
            };
            gaps.push(IsmsGap {
                id: format!("required_policy:{}:{index}", pol_gap.title),
                kind: IsmsGapKind::RequiredPolicyNotInForce,
                severity: if pol_gap.required {
                    IsmsGapSeverity::High
                } else {
                    IsmsGapSeverity::Medium
                },
                reference_code: first_req,
                title: pol_gap.title.clone(),
                detail,
                target_kind,
                target_id,
                secondary_id: None,
            });
        }
    }

    // 5. Risks without treatment & accepted risks without an approved acceptance.
    for risk in &live_risks {
        match risk.treatment_strategy.as_deref() {
            None => {
                gaps.push(IsmsGap {
                    id: format!("risk_no_treatment:{}", risk.risk_id),
                    kind: IsmsGapKind::RiskNoTreatment,
                    severity: IsmsGapSeverity::High,
                    reference_code: Some("6.1.3".to_owned()),
                    title: risk.title.clone(),
                    detail: "Risk has no recorded treatment option.".to_owned(),
                    target_kind: "risk".to_owned(),
                    target_id: risk.risk_id.to_string(),
                    secondary_id: None,
                });
            }
            Some("accept") if risk.acceptance_state.as_deref() != Some("approved") => {
                let state_desc = match risk.acceptance_state.as_deref() {
                    None => "no acceptance proposed",
                    Some("pending") => "acceptance pending approval",
                    Some("rejected") => "acceptance rejected",
                    Some("lapsed") => "acceptance lapsed",
                    Some("superseded") => "acceptance superseded by a newer risk revision",
                    Some("review_due") => "approved acceptance past review date",
                    Some(other) => other,
                };
                gaps.push(IsmsGap {
                    id: format!("risk_accepted_unapproved:{}", risk.risk_id),
                    kind: IsmsGapKind::RiskAcceptedUnapproved,
                    severity: IsmsGapSeverity::High,
                    reference_code: Some("6.1.3".to_owned()),
                    title: risk.title.clone(),
                    detail: format!(
                        "Accepted risk lacks a current approved risk acceptance ({state_desc})."
                    ),
                    target_kind: "risk".to_owned(),
                    target_id: risk.risk_id.to_string(),
                    secondary_id: None,
                });
            }
            _ => {}
        }
    }

    // 6. Overdue treatment plan items.
    for item in &treatment_item_rows {
        if item.overdue {
            gaps.push(IsmsGap {
                id: format!("treatment_item_overdue:{}", item.id),
                kind: IsmsGapKind::TreatmentItemOverdue,
                severity: IsmsGapSeverity::Medium,
                reference_code: Some("8.3".to_owned()),
                title: format!("{} — {}", item.risk_title, item.title),
                detail: format!(
                    "Treatment item overdue since {} UTC.",
                    item.due_on.format("%-d %b %Y")
                ),
                target_kind: "risk".to_owned(),
                target_id: item.risk_id.to_string(),
                secondary_id: Some(item.id.to_string()),
            });
        }
    }

    let reviewer_dispositions =
        read_reviewer_dispositions(&mut tx, &member.workspace_id, engagement_id.as_deref()).await?;

    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(Iso27001IsmsReadinessResponse {
        access: member,
        pack_activated,
        readiness,
        soa_summary,
        risk_summary,
        clauses,
        traceability,
        gaps,
        reviewer_dispositions,
    }))
}
