//! Unified ISO/IEC 27001:2022 ISMS readiness read model (`GET /api/iso-27001/readiness`).
//!
//! Calls `framework_packs::readiness::compute_for_pack` verbatim so every surface (`/frameworks`,
//! `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022`, Home, audit engagements, and `/iso-27001`)
//! reports ONE single canonical readiness figure. Aggregates Clauses 4–10 live counts from
//! existing registers without duplicating any register, builds Treatment-to-Evidence traceability
//! chains for `"mitigate"` ("Reduce") risks, builds the unified filterable gap list, and keeps
//! external reviewer dispositions strictly separate from the organisation's own readiness/status.

use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;

use crate::{
    ApiError, AppError, AppState, access,
    config::DueSoonWindow,
    control_register::{
        TODAY_UTC, isms_objectives, iso27001_soa,
        program_risks::{
            SUGGESTED_SQL, acceptances::ACCEPTANCE_SQL, method as risk_method,
            snapshots as risk_snapshots, treatment_items::RiskTreatmentItemStatus,
        },
    },
    errors::{database_unavailable, invalid, not_found},
    evidence_documents::names_as_seen_by,
    framework_packs::{Origin, readiness as pack_readiness},
    people::person_sql,
    valid_id,
};

mod clauses;
mod gaps;
mod queries;
mod traceability;
mod types;

pub use types::*;

use clauses::{ClauseInputs, build_clauses};
use gaps::build_gaps;
use queries::{
    LiveRiskStatusRow, TreatmentItemSummaryRow, read_clause_register_counts,
    read_reviewer_dispositions, read_unlinked_annex_a,
};
use traceability::build_traceability;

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

/// Whether requirement `identifier` is clause `clause` or one of its sub-clauses.
fn in_clause(identifier: &str, clause: &str) -> bool {
    identifier.split('.').next() == Some(clause)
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
    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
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
            if ISMS_CLAUSES
                .iter()
                .any(|(clause, _)| in_clause(identifier, clause))
            {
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
    // A risk whose rating and treatment are only suggested counts as untreated.
    let live_risks: Vec<LiveRiskStatusRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT risk.id AS risk_id,
                snapshot.revision AS risk_revision,
                snapshot.title,
                CASE WHEN NOT suggested.held THEN snapshot.likelihood END AS likelihood,
                CASE WHEN NOT suggested.held THEN snapshot.impact END AS impact,
                CASE WHEN NOT suggested.held THEN snapshot.residual_likelihood END AS residual_likelihood,
                CASE WHEN NOT suggested.held THEN snapshot.residual_impact END AS residual_impact,
                CASE WHEN NOT suggested.held THEN snapshot.treatment_strategy::text END AS treatment_strategy,
                CASE WHEN NOT suggested.held THEN snapshot.treatment_rationale END AS treatment_rationale,
                ({ACCEPTANCE_SQL})->>'state' AS acceptance_state
         FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id, risk_id) = (risk.workspace_id, risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         CROSS JOIN LATERAL (SELECT {SUGGESTED_SQL} AS held) suggested
         WHERE risk.workspace_id = $1 AND risk.closed_at IS NULL
         ORDER BY risk.id ASC"
    )))
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let treatment_item_rows: Vec<TreatmentItemSummaryRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
             JOIN program_risks risk
               ON (risk.workspace_id, risk.id) = (item.workspace_id, item.risk_id)
             JOIN LATERAL (
                 SELECT s.title FROM program_risk_snapshots s
                 WHERE (s.workspace_id, s.risk_id) = (item.workspace_id, item.risk_id)
                 ORDER BY s.revision DESC LIMIT 1
             ) snapshot ON TRUE
             WHERE item.workspace_id = $1
               AND item.cancelled_at IS NULL
               AND risk.closed_at IS NULL
             ORDER BY item.due_on ASC, item.id ASC"
            ),
            today = TODAY_UTC
        )))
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
    let mut overdue_treatment_item_count = 0_i64;
    let mut items_by_risk: HashMap<i64, Vec<TraceTreatmentItem>> = HashMap::new();
    for row in &treatment_item_rows {
        match row.status {
            RiskTreatmentItemStatus::Open => treatment_items_open += 1,
            RiskTreatmentItemStatus::InProgress => treatment_items_in_progress += 1,
            RiskTreatmentItemStatus::Completed => {}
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

    let clauses = build_clauses(ClauseInputs {
        computed: computed.as_ref(),
        counts: &counts,
        risk_summary: &risk_summary,
        soa_summary: &soa_summary,
        objectives_summary: &objectives_summary,
        required_policies_missing,
        treatment_items_open,
        treatment_items_in_progress,
        overdue_treatment_item_count,
        mitigate_risk_count: mitigate_risks.len(),
    });

    let mut traceability = build_traceability(
        &mut tx,
        &member.workspace_id,
        today,
        due_soon.map(DueSoonWindow::days),
        &mitigate_risks,
        &items_by_risk,
    )
    .await?;
    names_as_seen_by(&member, &mut traceability);

    // Unified gaps list across all required classes.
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
    let gaps = build_gaps(
        unlinked_annex_a,
        computed.as_ref(),
        &live_risks,
        &treatment_item_rows,
    );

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
