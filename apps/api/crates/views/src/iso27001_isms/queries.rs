use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{FromRow, PgConnection};

use super::{
    ISO27001_EDITION, ISO27001_FRAMEWORK, IsmsReviewerDisposition, IsmsReviewerTargetKind,
    PACK_ACTIVE,
};
use crate::{
    AppError,
    check_review_store::Disposition,
    control_register::{
        LATEST_CONTROL_REVISION, TODAY_UTC, iso27001_soa,
        program_risks::{RiskLevel, treatment_items::RiskTreatmentItemStatus},
    },
    errors::database_unavailable,
    people::{PersonRef, person_sql},
};

#[derive(FromRow)]
pub(super) struct LiveRiskStatusRow {
    pub(super) risk_id: i64,
    pub(super) risk_revision: i32,
    pub(super) title: String,
    pub(super) likelihood: Option<RiskLevel>,
    pub(super) impact: Option<RiskLevel>,
    pub(super) residual_likelihood: Option<RiskLevel>,
    pub(super) residual_impact: Option<RiskLevel>,
    pub(super) treatment_strategy: Option<String>,
    pub(super) treatment_rationale: Option<String>,
    pub(super) acceptance_state: Option<String>,
}

#[derive(FromRow)]
pub(super) struct TreatmentItemSummaryRow {
    pub(super) id: i64,
    pub(super) risk_id: i64,
    pub(super) risk_title: String,
    pub(super) title: String,
    #[sqlx(json)]
    pub(super) owner: PersonRef,
    pub(super) due_on: NaiveDate,
    pub(super) status: RiskTreatmentItemStatus,
    pub(super) overdue: bool,
}

#[derive(FromRow)]
pub(super) struct ClauseRegisterCounts {
    pub(super) scope_entries_total: i64,
    pub(super) scope_entries_active: i64,
    pub(super) active_scope_periods: i64,
    pub(super) policies_total: i64,
    pub(super) policies_in_force: i64,
    pub(super) policies_draft_or_review: i64,
    pub(super) active_members_total: i64,
    pub(super) compliance_managers: i64,
    pub(super) administrators: i64,
    pub(super) control_owners: i64,
    pub(super) contributors: i64,
    pub(super) controls_total: i64,
    pub(super) controls_with_owner: i64,
    pub(super) evidence_documents_total: i64,
    pub(super) policy_acks_assigned: i64,
    pub(super) policy_acks_completed: i64,
    pub(super) internal_audits_total: i64,
    pub(super) internal_audits_completed: i64,
    pub(super) management_reviews_total: i64,
    pub(super) management_reviews_completed: i64,
    pub(super) nonconformities_total: i64,
    pub(super) nonconformities_open: i64,
    pub(super) nonconformities_overdue: i64,
    pub(super) nonconformities_closed: i64,
}

#[derive(FromRow)]
pub(super) struct UnlinkedAnnexARow {
    pub(super) identifier: String,
    pub(super) title: String,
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

pub(super) async fn read_clause_register_counts(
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
            (SELECT count(*)::bigint FROM program_controls WHERE workspace_id = $1 AND retired_at IS NULL)
                AS controls_total,
            (SELECT count(*)::bigint FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = $1
               AND c.retired_at IS NULL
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

pub(super) async fn read_unlinked_annex_a(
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
                   WHERE c.retired_at IS NULL
                     AND COALESCE(latest.definition->>'applicability', c.applicability::text)
                       <> 'excluded'
               )
               AND NOT EXISTS (
                   SELECT 1
                   FROM framework_packs p
                   JOIN framework_pack_requirements r
                     ON (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
                   JOIN framework_requirement_mappings m
                     ON (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                    AND m.unmapped_at IS NULL
                   JOIN program_controls c
                     ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
                   {LATEST_CONTROL_REVISION}
                   WHERE p.workspace_id = $1
                     AND p.origin = 'shipped'
                     AND p.framework = $3
                     AND p.edition = $4
                     AND {PACK_ACTIVE}
                     AND r.identifier = se.annex_a_code
                     AND c.retired_at IS NULL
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
               JOIN program_controls c
                 ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
               WHERE (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                 AND m.unmapped_at IS NULL
                 AND c.retired_at IS NULL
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

pub(super) async fn read_reviewer_dispositions(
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
