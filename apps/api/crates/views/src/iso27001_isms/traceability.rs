mod evidence;

use std::collections::{BTreeSet, HashMap};

use chrono::NaiveDate;
use open_compliance_controls::custom_rules::check_not_reported;
use sqlx::{FromRow, PgConnection};

use super::{
    TraceControlEvidence, TraceControlNode, TraceTreatmentItem, TraceabilityRow,
    queries::LiveRiskStatusRow,
};
use crate::{
    AppError,
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION,
        evidence_items::{EvidenceItemState, item_asked_sql},
        evidence_links::counted_link_join,
        evidence_schedule,
    },
    errors::database_unavailable,
    people::{PersonRef, person_json},
};
use evidence::ControlEvidenceMaps;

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

pub(super) async fn build_traceability(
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
    let active_links: Vec<ActiveTreatmentControlRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
           AND c.retired_at IS NULL
         ORDER BY link.risk_id ASC, link.control_id ASC, link.id DESC"
        )))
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
    let evidence_maps = if !control_ids.is_empty() {
        // 0. Canonical control standing matching framework_packs/readiness.rs & evidence_schedule.rs.
        let freshness = evidence_schedule::freshness_join(
            "c.workspace_id",
            "c.id",
            "snapshot.revision",
            "snapshot.definition",
        );
        let own_tests_not_passing =
            evidence_schedule::own_tests_not_passing("c.workspace_id", "c.id");
        let asked = item_asked_sql("i", None);
        let counted = counted_link_join("link", None);
        let not_reported = check_not_reported(
            "link.workspace_id",
            "counted.check_id",
            "statement_timestamp()",
            None,
        );
        let standing_rows: Vec<ControlStandingRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
                       AND item_latest.status = 'active' AND {asked}) AS active_item_count,
                    (SELECT count(*)::bigint
                     FROM control_evidence_links link
                     {counted}
                     WHERE (link.workspace_id, link.control_id, link.control_revision)
                         = (c.workspace_id, c.id, snapshot.revision)
                       AND link.removed_at IS NULL AND counted.result <> 'not_applicable') AS non_na_check_count,
                    (SELECT count(*)::bigint
                     FROM (
                         SELECT DISTINCT ON (counted.check_id)
                                counted.result::text AS result,
                                {not_reported} AS not_reported
                         FROM control_evidence_links link
                         {counted}
                         WHERE (link.workspace_id, link.control_id, link.control_revision)
                             = (c.workspace_id, c.id, snapshot.revision)
                           AND link.removed_at IS NULL AND link.result <> 'not_applicable'
                         ORDER BY counted.check_id,
                                  CASE counted.result WHEN 'failed' THEN 0
                                                   WHEN 'insufficient_evidence' THEN 1
                                                   WHEN 'passed' THEN 2 ELSE 3 END,
                                  counted.checked_at DESC, link.id DESC
                     ) pinned
                     WHERE pinned.result IN ('failed', 'insufficient_evidence')
                        OR (pinned.result = 'passed' AND pinned.not_reported)) + {own_tests_not_passing}
                        AS failing_or_not_reported_check_count
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             CROSS JOIN LATERAL (
                 SELECT COALESCE(latest.revision, 1) AS revision,
                        COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
             ) snapshot
             {freshness}
             WHERE c.workspace_id = $1 AND c.id = ANY($2)"
        )))
        .bind(workspace_id)
        .bind(&control_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for row in standing_rows {
            standing_by_control.insert(row.id, row);
        }

        evidence::load_control_evidence(
            connection,
            workspace_id,
            today,
            due_soon_days,
            &control_ids,
        )
        .await?
    } else {
        ControlEvidenceMaps::default()
    };

    let mut controls_by_risk: HashMap<i64, Vec<TraceControlNode>> = HashMap::new();
    let mut has_current_evidence_by_control: HashMap<i64, bool> = HashMap::new();
    let mut has_check_not_passing_by_control: HashMap<i64, bool> = HashMap::new();
    for link in active_links {
        let required_items = evidence_maps
            .items_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let checks = evidence_maps
            .checks_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let documents = evidence_maps
            .docs_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let manual_evidence = evidence_maps
            .manual_by_control
            .get(&link.control_id)
            .cloned()
            .unwrap_or_default();
        let has_missing_or_stale_required_item = required_items.iter().any(|item| {
            matches!(
                item.state,
                EvidenceItemState::Missing | EvidenceItemState::Stale
            )
        });
        let (evidence_defined, has_current_evidence, has_check_not_passing) =
            match standing_by_control.get(&link.control_id) {
                Some(state) => {
                    let defined = state.excluded
                        || state.active_item_count > 0
                        || state.non_na_check_count > 0
                        || state.freshness_state != "never_provided";
                    // Match framework_packs/readiness.rs standing(control): evidence standing
                    // depends on control freshness and required items, distinct from check status.
                    let current = !state.excluded
                        && matches!(state.freshness_state.as_str(), "current" | "due_soon")
                        && !has_missing_or_stale_required_item;
                    let check_not_passing =
                        !state.excluded && state.failing_or_not_reported_check_count > 0;
                    (defined, current, check_not_passing)
                }
                None => (false, false, false),
            };
        has_current_evidence_by_control.insert(link.control_id, has_current_evidence);
        has_check_not_passing_by_control.insert(link.control_id, has_check_not_passing);
        controls_by_risk
            .entry(link.risk_id)
            .or_default()
            .push(TraceControlNode {
                control_id: link.control_id.to_string(),
                control_revision: link.control_revision,
                control_title: link.control_title,
                owner: link.owner,
                evidence_defined,
                annex_a_codes: evidence_maps
                    .annex_a_by_control
                    .get(&link.control_id)
                    .cloned()
                    .unwrap_or_default(),
                in_force_policies: evidence_maps
                    .policies_by_control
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
            let has_check_not_passing = controls.iter().any(|c| {
                c.control_id
                    .parse::<i64>()
                    .ok()
                    .and_then(|cid| has_check_not_passing_by_control.get(&cid).copied())
                    .unwrap_or(false)
            });
            if has_check_not_passing {
                trace_gaps.push("check_not_passing".to_owned());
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
