use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use sqlx::PgConnection;

use super::{
    AuditEngagement, AuditEngagementDetail, AuditEngagementPage, AuditTarget, ENGAGEMENT_FIELDS,
    MAX_SELECTIONS, PAGE_SIZE, PEOPLE_SQL, ReviewSummary, SCOPE, applicability_statement,
    assurance::assurance_sql, document_versions, engagement_in_scope, event, github_window_sample,
    governance_records, handoff, iso27001_soa, manual_evidence, named_selections,
    period::PERIOD_STATE_SQL, policies, policy_rosters, prowler, risk_snapshots, risks, team,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::NextAuditMilestone,
    errors,
    page_cursor::{AfterQuery, after_cursor},
    people, vendors,
};

async fn review_summary(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<ReviewSummary, AppError> {
    const QUERY: &str = concat!(
        "WITH pinned_policies AS (
             SELECT sp.policy_id, sp.revision
             FROM audit_engagements _e
             CROSS JOIN LATERAL (",
        pinned_policy_revisions_sql!(),
        ") sp
             WHERE _e.workspace_id = $1 AND _e.id = $2
         ),
         latest AS (
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = c.workspace_id AND f.engagement_id = c.engagement_id
                       AND f.kind = 'disposition' AND f.check_id = c.check_id
                       AND f.evidence_revision_digest = c.evidence_revision_digest
                     ORDER BY f.id DESC LIMIT 1) AS disposition
             FROM audit_engagement_checks c WHERE c.workspace_id = $1 AND c.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = r.workspace_id AND f.engagement_id = r.engagement_id
                       AND f.kind = 'disposition' AND f.finding_id = r.finding_id AND f.report_id = r.report_id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_reports r WHERE r.workspace_id = $1 AND r.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = $1 AND f.engagement_id = $2
                       AND f.kind = 'disposition' AND f.policy_id = sp.policy_id
                       AND f.policy_revision = sp.revision
                     ORDER BY f.id DESC LIMIT 1)
             FROM pinned_policies sp
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = pr.workspace_id AND f.engagement_id = pr.engagement_id
                       AND f.kind = 'disposition' AND f.policy_roster_id = pr.id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_policy_rosters pr WHERE pr.workspace_id = $1 AND pr.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = s.workspace_id AND f.engagement_id = s.engagement_id
                       AND f.kind = 'disposition' AND f.iso27001_soa_version_id = s.soa_version_id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_iso27001_soa s WHERE s.workspace_id = $1 AND s.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = rs.workspace_id AND f.engagement_id = rs.engagement_id
                       AND f.kind = 'disposition' AND f.risk_snapshot_id = rs.snapshot_id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_risk_snapshots rs WHERE rs.workspace_id = $1 AND rs.engagement_id = $2)
         SELECT count(*) FILTER (WHERE disposition = 'accepted') AS accepted,
                count(*) FILTER (WHERE disposition IN ('follow_up_requested', 'exception_noted')) AS flagged,
                count(*) FILTER (WHERE disposition IS NULL) AS waiting_for_review
         FROM latest"
    );
    sqlx::query_as(QUERY)
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// The nearest upcoming date of an open audit engagement visible to `member`: `None` when the
/// member cannot read engagements, or when no visible open engagement has an upcoming date.
/// Completed and revoked engagements, and the open-ended access sentinel (`9999-12-31`), are
/// ignored.
pub async fn next_milestone(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Option<NextAuditMilestone>, sqlx::Error> {
    let (manages_program, reviewer) = if crate::route_guard::MANAGE_PROGRAM.admits(member) {
        (true, "")
    } else if let Some(reviewer) = member.reviewer_scope() {
        (false, reviewer)
    } else {
        return Ok(None);
    };
    let query = format!(
        "WITH today AS (
             SELECT (now() AT TIME ZONE 'UTC')::date AS day
         ),
         open_engagements AS (
             SELECT e.id, e.title, e.as_of_on, e.period_from, e.period_until,
                    e.access_starts_on, e.access_ends_on
             FROM audit_engagements e
             WHERE {SCOPE}
               AND e.completed_at IS NULL
               AND e.revoked_at IS NULL
         ),
         candidates AS (
             SELECT e.id AS engagement_id, e.title AS engagement_title, m.kind, m.date, m.priority
             FROM open_engagements e
             CROSS JOIN today
             CROSS JOIN LATERAL (
                 VALUES
                     ('as_of'::text, e.as_of_on, 1),
                     ('period_starts'::text, CASE WHEN e.as_of_on IS NULL THEN e.period_from END, 2),
                     ('period_ends'::text, CASE WHEN e.as_of_on IS NULL THEN e.period_until END, 3),
                     ('access_starts'::text, e.access_starts_on, 4),
                     ('access_ends'::text, CASE WHEN e.access_ends_on < DATE '9999-12-31' THEN e.access_ends_on END, 5)
             ) AS m(kind, date, priority)
             WHERE m.date IS NOT NULL
               AND (
                   (m.kind IN ('as_of', 'access_ends') AND m.date >= today.day)
                   OR (m.kind IN ('period_starts', 'period_ends', 'access_starts') AND m.date > today.day)
               )
         )
         SELECT engagement_id, engagement_title, kind, date
         FROM candidates
         ORDER BY date ASC, priority ASC, engagement_id ASC
         LIMIT 1"
    );
    sqlx::query_as::<_, NextAuditMilestone>(&query)
        .bind(&member.workspace_id)
        .bind(manages_program)
        .bind(reviewer)
        .fetch_optional(connection)
        .await
}

#[utoipa::path(
    get, path = "/api/audit-engagements", operation_id = "listAuditEngagements",
    params(("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Engagements visible to the current member", body = AuditEngagementPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Audit engagements unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    cursor: Result<Query<AfterQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let after = after_cursor(cursor)?;
    let assurance = assurance_sql(false);
    let query = format!(
        "SELECT e.*, {PERIOD_STATE_SQL}, {ENGAGEMENT_FIELDS}, {PEOPLE_SQL}, {assurance}
         FROM audit_engagements e WHERE {SCOPE}
         AND ($4::text IS NULL OR e.id > $4) ORDER BY e.id LIMIT $5 FOR SHARE OF e"
    );
    let mut engagements = sqlx::query_as::<_, AuditEngagement>(&query)
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(after)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(AuditEngagement::with_lifecycle)
        .collect::<Vec<_>>();
    let next_after = if engagements.len() > PAGE_SIZE {
        engagements.truncate(PAGE_SIZE);
        engagements.last().map(|row| row.id.clone())
    } else {
        None
    };
    event(&mut tx, &member, "audit_engagement_read", AuditTarget::List).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut engagements);
    Ok(Json(AuditEngagementPage {
        access: member,
        engagements,
        next_after,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}", operation_id = "getAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Engagement metadata, selected evidence identifiers and retained Prowler projections", body = AuditEngagementDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 422, description = "The engagement exceeds 50 selections", body = ApiError),
        (status = 500, description = "Engagement or selected statement could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let mut selections =
        named_selections(&mut tx, &member, &engagement, (MAX_SELECTIONS + 1) as i64).await?;
    let manual_evidence_selections = manual_evidence::pinned(&mut tx, &engagement).await?;
    let mut prowler_evidence = prowler::named(&mut tx, &engagement).await?;
    let mut applicability_statement =
        applicability_statement::header(&mut tx, &member, &engagement).await?;
    let github_window_sample = github_window_sample::read(&mut tx, &engagement).await?;
    let vendor_ids = vendors::selection::selected(
        &mut tx,
        &member.workspace_id,
        &id,
        (MAX_SELECTIONS + 1) as i64,
    )
    .await?;
    let mut document_versions =
        document_versions::selections(&mut tx, &engagement, member.is_reviewer(), false).await?;
    let mut policies = policies::selected(&mut tx, &engagement, false).await?;
    let policy_rosters = policy_rosters::summaries(&mut tx, &engagement).await?;
    let mut risks = risks::selected(&mut tx, &engagement).await?;
    let mut internal_audits =
        governance_records::selected_internal_audits(&mut tx, &engagement).await?;
    let mut management_reviews =
        governance_records::selected_management_reviews(&mut tx, &engagement).await?;
    let mut nonconformities =
        governance_records::selected_nonconformities(&mut tx, &engagement).await?;
    let mut iso27001_soa = iso27001_soa::header(&mut tx, &engagement).await?;
    let risk_snapshots =
        risk_snapshots::selected_headers(&mut tx, &engagement, member.role).await?;
    let reviewers = team::reviewers(&mut tx, &member, &engagement.id).await?;
    let review_summary = review_summary(&mut tx, &engagement).await?;
    if selections.len()
        + vendor_ids.len()
        + manual_evidence_selections.len()
        + prowler_evidence.len()
        + usize::from(applicability_statement.is_some())
        + usize::from(github_window_sample.is_some())
        + document_versions.len()
        + policies::count(&policies)
        + policy_rosters.len()
        + risks.len()
        + internal_audits.len()
        + management_reviews.len()
        + nonconformities.len()
        + usize::from(iso27001_soa.is_some())
        + risk_snapshots.len()
        + engagement.scope_entries.as_ref().map_or(0, Vec::len)
        > MAX_SELECTIONS
    {
        return Err(handoff::too_large());
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_read",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut engagement]);
    people::as_seen_by(member.role, &mut selections);
    people::as_seen_by(member.role, &mut document_versions);
    people::as_seen_by(member.role, &mut applicability_statement);
    people::as_seen_by(member.role, &mut prowler_evidence);
    people::as_seen_by(member.role, &mut policies);
    people::as_seen_by(member.role, &mut risks);
    people::as_seen_by(member.role, &mut internal_audits);
    people::as_seen_by(member.role, &mut management_reviews);
    people::as_seen_by(member.role, &mut nonconformities);
    people::as_seen_by(member.role, &mut iso27001_soa);
    Ok(Json(AuditEngagementDetail {
        access: member,
        engagement,
        reviewers,
        selections,
        manual_evidence_selections,
        prowler_evidence,
        applicability_statement,
        github_window_sample,
        vendor_ids,
        document_versions,
        policies,
        policy_rosters,
        risks,
        internal_audits,
        management_reviews,
        nonconformities,
        iso27001_soa,
        risk_snapshots,
        review_summary,
    }))
}
