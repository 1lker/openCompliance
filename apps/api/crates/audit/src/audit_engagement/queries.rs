use std::collections::HashSet;

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use serde::Deserialize;
use sqlx::{FromRow, PgConnection};

use super::{
    AuditEngagement, AuditEngagementDetail, AuditEngagementPage, AuditTarget, ENGAGEMENT_FIELDS,
    ENGAGEMENT_STATE_SQL, EngagementFrameworkReadiness, EngagementListCounts,
    MAX_ENGAGEMENT_RECORDS, PAGE_SIZE, PEOPLE_SQL, PinnedSelection, ReviewEvidenceKind,
    ReviewKindSummary, ReviewSummary, SCOPE, applicability_statement, assurance::assurance_sql,
    controls, document_versions, engagement_in_scope, event, feedback, github_window_sample,
    governance_records, handoff, iso27001_soa, manual_evidence, named_selections,
    period::PERIOD_STATE_SQL, policies, policy_rosters, prowler, responsibilities, risk_snapshots,
    risks, team,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::NextAuditMilestone,
    config::DueSoonWindow,
    errors, people, vendors, workspace_brand,
};

#[derive(FromRow)]
struct ReviewLedgerRow {
    kind: String,
    item_key: String,
    disposition: Option<String>,
}

async fn review_summary(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selections: &[PinnedSelection],
    document_versions: &[document_versions::SelectedDocumentVersion],
) -> Result<ReviewSummary, AppError> {
    const QUERY: &str = concat!(
        "WITH pinned_policies AS (
             SELECT sp.policy_id, sp.revision
             FROM audit_engagements _e
             CROSS JOIN LATERAL (",
        pinned_policy_revisions_sql!(),
        ") sp
             WHERE _e.workspace_id = $1 AND _e.id = $2
         )
         SELECT 'check'::text AS kind,
                (c.check_id || ':' || c.evidence_revision_digest) AS item_key,
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = c.workspace_id AND f.engagement_id = c.engagement_id
                   AND f.kind = 'disposition' AND f.check_id = c.check_id
                   AND f.evidence_revision_digest = c.evidence_revision_digest
                 ORDER BY f.id DESC LIMIT 1) AS disposition
         FROM audit_engagement_checks c WHERE c.workspace_id = $1 AND c.engagement_id = $2
         UNION ALL
         SELECT 'report'::text,
                (r.finding_id || ':' || r.report_id),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = r.workspace_id AND f.engagement_id = r.engagement_id
                   AND f.kind = 'disposition' AND f.finding_id = r.finding_id AND f.report_id = r.report_id
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_reports r WHERE r.workspace_id = $1 AND r.engagement_id = $2
         UNION ALL
         SELECT 'policy'::text,
                (sp.policy_id::text || ':' || sp.revision::text),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = $1 AND f.engagement_id = $2
                   AND f.kind = 'disposition' AND f.policy_id = sp.policy_id
                   AND f.policy_revision = sp.revision
                 ORDER BY f.id DESC LIMIT 1)
         FROM pinned_policies sp
         UNION ALL
         SELECT 'policy_roster'::text,
                pr.id::text,
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = pr.workspace_id AND f.engagement_id = pr.engagement_id
                   AND f.kind = 'disposition' AND f.policy_roster_id = pr.id
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_policy_rosters pr WHERE pr.workspace_id = $1 AND pr.engagement_id = $2
         UNION ALL
         SELECT CASE WHEN dv.evidence_request_id IS NOT NULL
                     THEN 'evidence_request_upload'::text
                     ELSE 'document_version'::text END,
                (dv.document_id::text || ':' || dv.document_version::text),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = dv.workspace_id AND f.engagement_id = dv.engagement_id
                   AND f.kind = 'disposition' AND f.document_id = dv.document_id
                   AND f.document_version = dv.document_version
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_document_versions dv WHERE dv.workspace_id = $1 AND dv.engagement_id = $2
         UNION ALL
         SELECT 'control'::text,
                (ctrl.control_id::text || ':' || ctrl.control_revision::text),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = ctrl.workspace_id AND f.engagement_id = ctrl.engagement_id
                   AND f.kind = 'disposition' AND f.pinned_control_id = ctrl.control_id
                   AND f.pinned_control_revision = ctrl.control_revision
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_controls ctrl WHERE ctrl.workspace_id = $1 AND ctrl.engagement_id = $2
         UNION ALL
         SELECT 'manual_evidence'::text,
                (me.control_id::text || ':' || me.manual_evidence_id::text),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = me.workspace_id AND f.engagement_id = me.engagement_id
                   AND f.kind = 'disposition' AND f.control_id = me.control_id
                   AND f.manual_evidence_id = me.manual_evidence_id
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_manual_evidence me WHERE me.workspace_id = $1 AND me.engagement_id = $2
         UNION ALL
         SELECT 'prowler_evidence'::text,
                (pe.control_id::text || ':' || pe.prowler_evidence_id::text || ':' || pe.control_revision::text),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = pe.workspace_id AND f.engagement_id = pe.engagement_id
                   AND f.kind = 'disposition' AND f.prowler_control_id = pe.control_id
                   AND f.prowler_evidence_id = pe.prowler_evidence_id
                   AND f.prowler_control_revision = pe.control_revision
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_prowler_evidence pe WHERE pe.workspace_id = $1 AND pe.engagement_id = $2
         UNION ALL
         SELECT 'applicability_statement'::text,
                st.statement_id::text,
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = st.workspace_id AND f.engagement_id = st.engagement_id
                   AND f.kind = 'disposition' AND f.applicability_statement_id = st.statement_id
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_applicability_statements st WHERE st.workspace_id = $1 AND st.engagement_id = $2
         UNION ALL
         SELECT 'iso27001_soa'::text,
                s.soa_version_id::text,
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = s.workspace_id AND f.engagement_id = s.engagement_id
                   AND f.kind = 'disposition' AND f.iso27001_soa_version_id = s.soa_version_id
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_iso27001_soa s WHERE s.workspace_id = $1 AND s.engagement_id = $2
         UNION ALL
         SELECT 'risk'::text,
                (rk.risk_id::text || ':' || rk.risk_revision::text),
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = rk.workspace_id AND f.engagement_id = rk.engagement_id
                   AND f.kind = 'disposition' AND f.risk_id = rk.risk_id
                   AND f.risk_revision = rk.risk_revision
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_risks rk WHERE rk.workspace_id = $1 AND rk.engagement_id = $2
         UNION ALL
         SELECT 'risk_snapshot'::text,
                rs.snapshot_id::text,
                (SELECT f.disposition::text FROM audit_engagement_feedback f
                 WHERE f.workspace_id = rs.workspace_id AND f.engagement_id = rs.engagement_id
                   AND f.kind = 'disposition' AND f.risk_snapshot_id = rs.snapshot_id
                 ORDER BY f.id DESC LIMIT 1)
         FROM audit_engagement_risk_snapshots rs WHERE rs.workspace_id = $1 AND rs.engagement_id = $2"
    );
    let rows: Vec<ReviewLedgerRow> = sqlx::query_as(QUERY)
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;

    let mut unavailable: HashSet<(&'static str, String)> = HashSet::new();
    for selection in selections {
        if selection.unavailable_for_review() {
            unavailable.insert(selection.summary_key());
        }
    }
    for doc in document_versions {
        if doc.unavailable_for_review()
            && let Ok(doc_id) = doc.document_id()
        {
            let kind = if doc.is_evidence_request_upload() {
                "evidence_request_upload"
            } else {
                "document_version"
            };
            unavailable.insert((kind, format!("{doc_id}:{}", doc.version())));
        }
    }

    let mut buckets: Vec<ReviewKindSummary> = ReviewEvidenceKind::ALL
        .iter()
        .map(|&kind| ReviewKindSummary {
            kind,
            total: 0,
            accepted: 0,
            waiting_for_review: 0,
            flagged: 0,
            not_provided: 0,
        })
        .collect();

    for row in rows {
        let Some(kind) = ReviewEvidenceKind::from_str(&row.kind) else {
            continue;
        };
        let Some(bucket) = buckets.iter_mut().find(|entry| entry.kind == kind) else {
            continue;
        };
        bucket.total += 1;
        let kind_key = match kind {
            ReviewEvidenceKind::Check => Some("check"),
            ReviewEvidenceKind::Report => Some("report"),
            ReviewEvidenceKind::DocumentVersion => Some("document_version"),
            ReviewEvidenceKind::EvidenceRequestUpload => Some("evidence_request_upload"),
            _ => None,
        };
        if kind_key.is_some_and(|tag| unavailable.contains(&(tag, row.item_key.clone()))) {
            bucket.not_provided += 1;
        } else {
            match row.disposition.as_deref() {
                Some("accepted") => bucket.accepted += 1,
                Some("follow_up_requested" | "exception_noted") => bucket.flagged += 1,
                _ => bucket.waiting_for_review += 1,
            }
        }
    }

    let by_kind: Vec<ReviewKindSummary> = buckets
        .into_iter()
        .filter(|entry| entry.total > 0)
        .collect();
    let accepted = by_kind.iter().map(|entry| entry.accepted).sum();
    let flagged = by_kind.iter().map(|entry| entry.flagged).sum();
    let waiting_for_review = by_kind.iter().map(|entry| entry.waiting_for_review).sum();
    let not_provided = by_kind.iter().map(|entry| entry.not_provided).sum();

    Ok(ReviewSummary {
        accepted,
        flagged,
        waiting_for_review,
        not_provided,
        by_kind,
    })
}

/// The nearest upcoming date of an open audit engagement visible to `member`, or a report that is
/// past its last day when nothing is upcoming. `None` when the member cannot read engagements, or
/// when no visible open engagement has such a date.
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
                    e.access_starts_on, e.access_ends_on, e.released_at
             FROM audit_engagements e
             WHERE {SCOPE}
               AND e.completed_at IS NULL
               AND e.revoked_at IS NULL
         ),
         candidates AS (
             SELECT e.id AS engagement_id, e.title AS engagement_title, m.kind, m.date, m.priority,
                    NULL::text AS phase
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
             UNION ALL
             -- The plan's phases that are still open: one that ends today or later (planning only
             -- until the engagement is released), and the report, which stays open, also past its
             -- last day, until the engagement is closed. The period's own dates stand for the
             -- observation period.
             SELECT e.id, e.title, 'phase_ends', p.ends_on, 6, p.kind
             FROM open_engagements e
             CROSS JOIN today
             JOIN audit_engagement_phases p
               ON (p.workspace_id, p.engagement_id) = ($1, e.id)
             WHERE p.kind <> 'observation'
               AND (p.kind = 'report'
                    OR (p.ends_on >= today.day AND (p.kind <> 'planning' OR e.released_at IS NULL)))
         )
         SELECT engagement_id, engagement_title, kind, date, phase
         FROM candidates
         CROSS JOIN today
         ORDER BY date < today.day ASC, date ASC, priority ASC, engagement_id ASC
         LIMIT 1"
    );
    sqlx::query_as::<_, NextAuditMilestone>(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(manages_program)
        .bind(reviewer)
        .fetch_optional(connection)
        .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListEngagementsQuery {
    after: Option<String>,
    q: Option<String>,
    state: Option<team::EngagementState>,
    list: Option<EngagementList>,
}

/// The register's two lists: open engagements (every state but completed and access ended) and
/// closed ones (completed, or whose access ended).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EngagementList {
    Open,
    Closed,
}

impl EngagementList {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }

    const fn of(state: team::EngagementState) -> Self {
        match state {
            team::EngagementState::Completed | team::EngagementState::AccessEnded => Self::Closed,
            _ => Self::Open,
        }
    }
}

/// `'closed'` for a completed engagement or one whose access ended, else `'open'`.
fn engagement_list_sql() -> String {
    format!(
        "CASE WHEN ({ENGAGEMENT_STATE_SQL}) IN ('completed', 'access_ended') THEN 'closed' ELSE 'open' END"
    )
}

fn escape_like(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('%');
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

#[utoipa::path(
    get, path = "/api/audit-engagements", operation_id = "listAuditEngagements",
    params(
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page"),
        ("q" = Option<String>, Query, description = "Case-insensitive search across engagement title and auditor firm"),
        ("state" = Option<team::EngagementState>, Query, description = "Filter by engagement lifecycle state"),
        ("list" = inline(Option<EngagementList>), Query, description = "Only open engagements (every state but completed and access ended) or closed ones")
    ),
    responses(
        (status = 200, description = "Engagements visible to the current member", body = AuditEngagementPage),
        (status = 400, description = "Invalid query parameter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Audit engagements unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    params: Result<Query<ListEngagementsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(params) = params.map_err(|_| errors::invalid())?;
    let after = match params.after {
        Some(value) if value.contains('\0') => return Err(errors::invalid()),
        value => value,
    };
    let search_pattern = match params.q {
        Some(raw) => {
            if raw.contains('\0') {
                return Err(errors::invalid());
            }
            let trimmed = raw.trim();
            if trimmed.chars().count() > 200 {
                return Err(errors::invalid());
            }
            (!trimmed.is_empty()).then(|| escape_like(trimmed))
        }
        None => None,
    };
    if let (Some(list), Some(state)) = (params.list, params.state)
        && EngagementList::of(state) != list
    {
        return Err(errors::invalid());
    }
    let search_pattern_for_counts = search_pattern.as_deref();
    let state_filter = params.state.map(team::EngagementState::as_str);
    let list_filter = params.list.map(EngagementList::as_str);
    let assurance = assurance_sql(false);
    let engagement_list = engagement_list_sql();
    let query = format!(
        "SELECT e.*, {PERIOD_STATE_SQL}, {ENGAGEMENT_FIELDS}, {PEOPLE_SQL}, {assurance}
         FROM audit_engagements e WHERE {SCOPE}
         AND ($4::text IS NULL OR e.id > $4)
         AND ($5::text IS NULL OR e.title ILIKE $5 ESCAPE '\\' OR COALESCE(e.auditor_firm, '') ILIKE $5 ESCAPE '\\')
         AND ($6::text IS NULL OR ({ENGAGEMENT_STATE_SQL}) = $6)
         AND ($8::text IS NULL OR ({engagement_list}) = $8)
         ORDER BY e.id LIMIT $7 FOR SHARE OF e"
    );
    let mut engagements = sqlx::query_as::<_, AuditEngagement>(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(after)
        .bind(search_pattern.as_deref())
        .bind(state_filter)
        .bind(PAGE_SIZE as i64 + 1)
        .bind(list_filter)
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
    // A status belongs to one list, so it narrows that list's count and leaves the other one whole.
    let (open, closed) = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
        "SELECT
             count(*) FILTER (WHERE listed.list = 'open' AND ($5::text IS NULL OR $6::text <> 'open' OR listed.state = $5)),
             count(*) FILTER (WHERE listed.list = 'closed' AND ($5::text IS NULL OR $6::text <> 'closed' OR listed.state = $5))
         FROM (
             SELECT ({ENGAGEMENT_STATE_SQL}) AS state, ({engagement_list}) AS list
             FROM audit_engagements e WHERE {SCOPE}
             AND ($4::text IS NULL OR e.title ILIKE $4 ESCAPE '\\' OR COALESCE(e.auditor_firm, '') ILIKE $4 ESCAPE '\\')
         ) listed"
    )))
    .bind(&member.workspace_id)
    .bind(member.is_operator())
    .bind(&member.member_id)
    .bind(search_pattern_for_counts)
    .bind(state_filter)
    .bind(params.state.map(|state| EngagementList::of(state).as_str()))
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    event(&mut tx, &member, "audit_engagement_read", AuditTarget::List).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut engagements);
    Ok(Json(AuditEngagementPage {
        access: member,
        engagements,
        next_after,
        counts: EngagementListCounts { open, closed },
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}", operation_id = "getAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Engagement metadata, selected evidence identifiers and retained Prowler projections", body = AuditEngagementDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 422, description = "The engagement exceeds 300 selections", body = ApiError),
        (status = 500, description = "Engagement or selected statement could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let mut selections = named_selections(
        &mut tx,
        &member,
        &engagement,
        (MAX_ENGAGEMENT_RECORDS + 1) as i64,
    )
    .await?;
    let manual_evidence_selections = manual_evidence::pinned(&mut tx, &engagement).await?;
    let mut prowler_evidence = prowler::named(&mut tx, &engagement).await?;
    let mut applicability_statement =
        applicability_statement::header(&mut tx, &member, &engagement).await?;
    let github_window_sample = github_window_sample::read(&mut tx, &engagement).await?;
    let vendor_ids = vendors::selection::selected(
        &mut tx,
        &member.workspace_id,
        &id,
        (MAX_ENGAGEMENT_RECORDS + 1) as i64,
    )
    .await?;
    let mut document_versions =
        document_versions::selections(&mut tx, &engagement, member.is_reviewer(), false).await?;
    let mut controls = controls::selected(&mut tx, &engagement).await?;
    let mut policies = policies::selected(&mut tx, &engagement, false).await?;
    let policy_rosters = policy_rosters::summaries(&mut tx, &engagement).await?;
    let mut risks = risks::selected(&mut tx, &engagement).await?;
    let governance_records = governance_records::selected_for_engagement(
        &mut tx,
        &engagement.workspace_id,
        &engagement.id,
        MAX_ENGAGEMENT_RECORDS,
    )
    .await?;
    let mut internal_audits =
        governance_records::selected_internal_audits(&mut tx, &engagement).await?;
    let mut management_reviews =
        governance_records::selected_management_reviews(&mut tx, &engagement).await?;
    let mut nonconformities =
        governance_records::selected_nonconformities(&mut tx, &engagement).await?;
    let mut iso27001_soa = iso27001_soa::header(&mut tx, &engagement).await?;
    let risk_snapshots =
        risk_snapshots::selected_headers(&mut tx, &engagement, member.role).await?;
    let responsibilities_shared = responsibilities::shared(&mut tx, &engagement).await?;
    let mut reviewers = team::reviewers(&mut tx, &member, &engagement.id).await?;
    if member.is_operator() {
        team::mark_sign_in_links(
            &mut tx,
            &member.workspace_id,
            state.access.oidc.is_some(),
            &mut reviewers,
        )
        .await?;
    }
    let review_summary =
        review_summary(&mut tx, &engagement, &selections, &document_versions).await?;
    let record_feedback = feedback::record_feedback(&mut tx, &member, &engagement).await?;
    let feedback_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let framework_readiness = if !member.is_reviewer() {
        if let Some(pack) = engagement.framework_pack.as_ref() {
            crate::framework_packs::kept_figures::of_audit(
                &mut tx,
                &member,
                &engagement.id,
                pack.origin,
                &pack.framework,
                &pack.edition,
                window.map(|Extension(w)| w),
                engagement.decided_before(),
            )
            .await?
            .map(|audited| EngagementFrameworkReadiness {
                judged_on: audited.judged_on,
                results_deleted: audited.results_deleted,
                was_active: audited.was_active,
                figure: audited.figure,
            })
        } else {
            None
        }
    } else {
        None
    };
    let mut not_applicable =
        super::types::requirements_not_applicable(&mut tx, &engagement).await?;
    let mut framework_level = super::types::framework_level(&mut tx, &engagement).await?;
    let features_not_in_menu =
        workspace_brand::hidden_area_names(&mut tx, &engagement.workspace_id).await?;
    if selections.len()
        + vendor_ids.len()
        + manual_evidence_selections.len()
        + prowler_evidence.len()
        + usize::from(applicability_statement.is_some())
        + usize::from(github_window_sample.is_some())
        + document_versions.len()
        + controls.len()
        + policies::count(&policies)
        + policy_rosters.len()
        + risks.len()
        + governance_records.len()
        + internal_audits.len()
        + management_reviews.len()
        + nonconformities.len()
        + usize::from(iso27001_soa.is_some())
        + risk_snapshots.len()
        + engagement.scope_entries.as_ref().map_or(0, Vec::len)
        > MAX_ENGAGEMENT_RECORDS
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
    people::as_seen_by(member.role, &mut controls);
    people::as_seen_by(member.role, &mut applicability_statement);
    people::as_seen_by(member.role, &mut prowler_evidence);
    people::as_seen_by(member.role, &mut policies);
    people::as_seen_by(member.role, &mut risks);
    people::as_seen_by(member.role, &mut internal_audits);
    people::as_seen_by(member.role, &mut management_reviews);
    people::as_seen_by(member.role, &mut nonconformities);
    people::as_seen_by(member.role, &mut iso27001_soa);
    people::as_seen_by(member.role, &mut not_applicable.requirements);
    people::as_seen_by(member.role, &mut framework_level);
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
        governance_records,
        internal_audits,
        management_reviews,
        nonconformities,
        controls,
        iso27001_soa,
        responsibilities_shared,
        risk_snapshots,
        framework_readiness,
        requirements_not_applicable: not_applicable.requirements,
        requirements_excluded_in_statement: not_applicable.excluded_in_statement,
        features_not_in_menu,
        framework_level,
        feedback_count,
        has_feedback: feedback_count > 0,
        review_summary,
        record_feedback,
    }))
}

/// One workspace's GDPR review engagements as the GDPR overview counts them: open ones (every
/// state but completed and access ended), closed ones, and the most recent open one.
pub struct GdprReviewCounts {
    pub open: i64,
    pub closed: i64,
    /// `(id, title)` of the open review created last.
    pub latest_open: Option<(String, String)>,
}

pub async fn gdpr_review_counts(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<GdprReviewCounts, sqlx::Error> {
    let engagement_list = engagement_list_sql();
    let query = format!(
        "WITH reviews AS (
             SELECT e.id, e.title, e.created_at, ({engagement_list}) AS list
             FROM audit_engagements e
             WHERE e.workspace_id = $1 AND e.assurance_type = 'gdpr_review'
         )
         SELECT
             (SELECT count(*) FROM reviews WHERE list = 'open') AS open,
             (SELECT count(*) FROM reviews WHERE list = 'closed') AS closed,
             latest.id AS latest_id,
             latest.title AS latest_title
         FROM (SELECT 1) one
         LEFT JOIN LATERAL (
             SELECT id, title FROM reviews WHERE list = 'open' ORDER BY created_at DESC, id DESC LIMIT 1
         ) latest ON true"
    );
    let (open, closed, latest_id, latest_title): (i64, i64, Option<String>, Option<String>) =
        sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
            .bind(workspace_id)
            .fetch_one(connection)
            .await?;
    Ok(GdprReviewCounts {
        open,
        closed,
        latest_open: latest_id.zip(latest_title),
    })
}
