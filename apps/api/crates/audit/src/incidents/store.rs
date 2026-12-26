//! Database queries and transactional mutations for the incidents register (IAN-98).

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{FromRow, PgConnection, Postgres, QueryBuilder, Transaction, types::Json as DbJson};
use std::collections::BTreeMap;

use crate::{
    AppError, ErrorCode,
    access::Member,
    audit_engagement::team_open,
    control_register::TODAY_UTC,
    errors::{self, conflict, invalid, not_found},
    evidence_documents::{names_as_seen_by, require_nameable},
    notices::{self, Change},
    people::{self, PersonRef, owner_json, person_json},
    route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM, OPENS_INCIDENTS},
};

use super::{
    clock::compute_clock_state,
    constants::{
        GDPR_AUTHORITY_DEADLINE_HOURS, PAGE_SIZE, art33_checklist_steps, art34_checklist_steps,
        default_severity_tiers,
    },
    exercise::{ExerciseType, load_exercise, load_intervals, schedule_settings},
    reporting::{
        store::{NEXT_REPORT_SQL, first_due, load_duties, next_report},
        types::{AuthorityReport, ReportingLaw},
    },
    types::{
        Art34ExemptionBasis, BreachAssessment, BreachCiaType, BreachProcessingRole,
        BreachRiskLevel, BreachStatusFilter, CsfFunction, ExerciseFilter, IncidentActivityEvent,
        IncidentBreachSummary, IncidentControlRef, IncidentDetail, IncidentDocumentRef,
        IncidentEngagementPin, IncidentFollowUp, IncidentFollowUpStatus, IncidentKind,
        IncidentRegisterSummary, IncidentRiskRef, IncidentScopeEntry, IncidentSeverity,
        IncidentSort, IncidentState, IncidentSummary, IncidentTimelineEntry,
        IncidentWorkspaceSettings, NotificationDecision, SeverityTierSetting, TimelineEntryKind,
    },
    validation::checked_add_count,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    Operator,
    Reviewer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idempotency {
    New,
    Replay,
}

/// SQL predicate: the engagement of row `source` is open to its audit team and `reviewer` is an
/// active reviewer on it.
fn reviewed_by(source: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagements engagement
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id)
            WHERE (engagement.workspace_id, engagement.id) = ({source}.workspace_id, {source}.engagement_id)
              AND {open} AND reviewer.member_id = {reviewer} AND reviewer.removed_at IS NULL
        )",
        open = team_open!(engagement),
    )
}

/// SQL predicate: incident `alias` is pinned to an open engagement reviewed by `reviewer`.
fn selected_for(alias: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagement_incidents selected
            WHERE (selected.workspace_id, selected.incident_id) = ({alias}.workspace_id, {alias}.id)
              AND {open}
        )",
        open = reviewed_by("selected", reviewer),
    )
}

/// SQL predicate: at least one granting open engagement of `reviewer` redacts restricted fields
/// for incident `alias` (fail-closed: unredacted only if every granting engagement disables
/// redaction).
fn redacted_for(alias: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagement_incidents selected
            WHERE (selected.workspace_id, selected.incident_id) = ({alias}.workspace_id, {alias}.id)
              AND selected.redact_restricted_fields = true
              AND {open}
        )",
        open = reviewed_by("selected", reviewer),
    )
}

pub async fn db_now(conn: &mut PgConnection) -> Result<DateTime<Utc>, AppError> {
    sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp()")
        .fetch_one(conn)
        .await
        .map_err(errors::database_unavailable)
}

pub async fn record_idempotency(
    conn: &mut PgConnection,
    member: &Member,
    operation: &str,
    target_id: &str,
    request_id: &str,
    digest: &[u8; 32],
) -> Result<Idempotency, AppError> {
    let inserted = sqlx::query_scalar::<_, bool>(
        "INSERT INTO incident_mutation_requests
            (workspace_id, actor_member_id, request_id, operation, target_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, actor_member_id, request_id) DO NOTHING
         RETURNING true",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(operation)
    .bind(target_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(errors::database_input)?;

    if inserted.is_some() {
        return Ok(Idempotency::New);
    }

    let (existing_op, existing_target, existing_digest) =
        sqlx::query_as::<_, (String, String, Vec<u8>)>(
            "SELECT operation, target_id, request_digest
             FROM incident_mutation_requests
             WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(request_id)
        .fetch_one(conn)
        .await
        .map_err(errors::database_unavailable)?;

    if existing_op == operation
        && existing_target == target_id
        && existing_digest.as_slice() == digest.as_slice()
    {
        Ok(Idempotency::Replay)
    } else {
        Err(conflict(ErrorCode::RequestIdConflict))
    }
}

pub async fn load_settings(
    conn: &mut PgConnection,
    workspace_id: &str,
) -> Result<IncidentWorkspaceSettings, AppError> {
    let row = sqlx::query_as::<_, (Option<i32>, DbJson<Vec<SeverityTierSetting>>)>(
        "SELECT breach_due_soon_hours, severity_tiers
         FROM incident_workspace_settings
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?;

    let (breach_due_soon_hours, severity_tiers) = match row {
        Some((hours, DbJson(tiers))) if tiers.len() == 4 => (hours, tiers),
        _ => (None, default_severity_tiers()),
    };
    let intervals = load_intervals(&mut *conn, workspace_id).await?;

    Ok(IncidentWorkspaceSettings {
        breach_due_soon_hours,
        severity_tiers,
        art33_checklist: art33_checklist_steps(),
        art34_checklist: art34_checklist_steps(),
        exercise_schedule: schedule_settings(&intervals),
    })
}

pub async fn save_settings(
    conn: &mut PgConnection,
    member: &Member,
    breach_due_soon_hours: Option<i32>,
    tiers: &[SeverityTierSetting],
    exercise_intervals: Option<&BTreeMap<String, i32>>,
) -> Result<IncidentWorkspaceSettings, AppError> {
    let intervals_json = exercise_intervals
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| AppError::internal(ErrorCode::IncidentsUnavailable))?;
    let tiers_json = serde_json::to_value(tiers)
        .map_err(|_| AppError::internal(ErrorCode::IncidentsUnavailable))?;
    sqlx::query(
        "INSERT INTO incident_workspace_settings
            (workspace_id, breach_due_soon_hours, severity_tiers, updated_by_member_id, updated_at,
             exercise_intervals)
         VALUES ($1, $2, $3, $4, statement_timestamp(), COALESCE($5, '{}'::jsonb))
         ON CONFLICT (workspace_id) DO UPDATE SET
            breach_due_soon_hours = EXCLUDED.breach_due_soon_hours,
            severity_tiers = EXCLUDED.severity_tiers,
            exercise_intervals = COALESCE($5, incident_workspace_settings.exercise_intervals),
            updated_by_member_id = EXCLUDED.updated_by_member_id,
            updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(breach_due_soon_hours)
    .bind(tiers_json)
    .bind(&member.member_id)
    .bind(intervals_json)
    .execute(&mut *conn)
    .await
    .map_err(errors::database_input)?;
    load_settings(conn, &member.workspace_id).await
}

pub async fn record_incident_event(
    conn: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    kind: &str,
    incident_id: i64,
    engagement_id: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, kind, incident_id, audit_engagement_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(kind)
    .bind(incident_id)
    .bind(engagement_id)
    .execute(conn)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Verifies an incident exists in the member's workspace and is readable by `reader`.
/// Returns `redacted: bool` (always `false` for operators; for reviewers, `true` unless every
/// granting open engagement disables redaction). For reviewers, also records `audit_incident_read`
/// in `access_events` when `record_read` is true.
pub async fn check_readable(
    conn: &mut PgConnection,
    member: &Member,
    reader: Reader,
    incident_id: i64,
    record_read: bool,
) -> Result<bool, AppError> {
    let (selected, redacted) = sqlx::query_as::<_, (bool, bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT {selected}, {redacted}
         FROM incidents i
         WHERE i.workspace_id = $1 AND i.id = $2",
        selected = selected_for("i", "$3"),
        redacted = redacted_for("i", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if reader == Reader::Reviewer {
        if !selected {
            return Err(not_found());
        }
        if record_read {
            let recorded = sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO access_events
                    (workspace_id, member_id, kind, incident_id, audit_engagement_id, audit_item_id)
                 SELECT selected.workspace_id, $3::text, 'audit_incident_read',
                        selected.incident_id, selected.engagement_id, selected.incident_id::text
                 FROM audit_engagement_incidents selected
                 WHERE (selected.workspace_id, selected.incident_id) = ($1, $2) AND {reviewed}
                 ORDER BY selected.engagement_id",
                reviewed = reviewed_by("selected", "$3"),
            )))
            .bind(&member.workspace_id)
            .bind(incident_id)
            .bind(&member.member_id)
            .execute(&mut *conn)
            .await
            .map_err(errors::database_unavailable)?
            .rows_affected();
            if recorded == 0 {
                return Err(not_found());
            }
        }
        return Ok(redacted);
    }

    Ok(false)
}

/// Generates the next collision-proof per-workspace reference (`INC-0001` or `EX-0001`).
pub async fn next_reference(
    conn: &mut PgConnection,
    workspace_id: &str,
    is_exercise: bool,
) -> Result<String, AppError> {
    let prefix = if is_exercise { "EX" } else { "INC" };
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
            hashtextextended(jsonb_build_array('incident-reference', $1::text, $2::text)::text, 0)
         )",
    )
    .bind(workspace_id)
    .bind(prefix)
    .execute(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?;

    let pattern = format!("^{prefix}-([0-9]+)$");
    let max_num = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT max((substring(reference FROM $2))::bigint)
         FROM incidents
         WHERE workspace_id = $1 AND reference ~ $2",
    )
    .bind(workspace_id)
    .bind(&pattern)
    .fetch_one(conn)
    .await
    .map_err(errors::database_unavailable)?
    .unwrap_or(0);

    let next = checked_add_count(max_num, 1)?;
    Ok(format!("{prefix}-{next:04}"))
}

/// Validates and replaces an incident's linked Program scope entries, controls, risks, and
/// evidence documents, verifying every ID belongs to the member's workspace and that they may open
/// each document they add (`404 not_found` otherwise).
pub async fn replace_links(
    conn: &mut PgConnection,
    member: &Member,
    incident_id: i64,
    scope_ids: &[i64],
    control_ids: &[i64],
    risk_ids: &[i64],
    document_ids: &[i64],
) -> Result<(), AppError> {
    let workspace_id = member.workspace_id.as_str();
    sqlx::query("DELETE FROM incident_scope_entries WHERE workspace_id = $1 AND incident_id = $2")
        .bind(workspace_id)
        .bind(incident_id)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?;
    if !scope_ids.is_empty() {
        let inserted = sqlx::query(
            "INSERT INTO incident_scope_entries (workspace_id, incident_id, scope_entry_id)
             SELECT $1, $2, e.id FROM program_scope_entries e
             WHERE e.workspace_id = $1 AND e.id = ANY($3)",
        )
        .bind(workspace_id)
        .bind(incident_id)
        .bind(scope_ids)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
        if inserted != scope_ids.len() as u64 {
            return Err(not_found());
        }
    }

    sqlx::query("DELETE FROM incident_controls WHERE workspace_id = $1 AND incident_id = $2")
        .bind(workspace_id)
        .bind(incident_id)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?;
    if !control_ids.is_empty() {
        let inserted = sqlx::query(
            "INSERT INTO incident_controls (workspace_id, incident_id, control_id)
             SELECT $1, $2, c.id FROM program_controls c
             WHERE c.workspace_id = $1 AND c.id = ANY($3)",
        )
        .bind(workspace_id)
        .bind(incident_id)
        .bind(control_ids)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
        if inserted != control_ids.len() as u64 {
            return Err(not_found());
        }
    }

    sqlx::query("DELETE FROM incident_risks WHERE workspace_id = $1 AND incident_id = $2")
        .bind(workspace_id)
        .bind(incident_id)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?;
    if !risk_ids.is_empty() {
        let inserted = sqlx::query(
            "INSERT INTO incident_risks (workspace_id, incident_id, risk_id)
             SELECT $1, $2, r.id FROM program_risks r
             WHERE r.workspace_id = $1 AND r.id = ANY($3)",
        )
        .bind(workspace_id)
        .bind(incident_id)
        .bind(risk_ids)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
        if inserted != risk_ids.len() as u64 {
            return Err(not_found());
        }
    }

    let linked: Vec<i64> = sqlx::query_scalar(
        "DELETE FROM incident_documents WHERE workspace_id = $1 AND incident_id = $2
         RETURNING document_id",
    )
    .bind(workspace_id)
    .bind(incident_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(errors::database_input)?;
    for &added in document_ids.iter().filter(|id| !linked.contains(id)) {
        require_nameable(&mut *conn, member, added).await?;
    }
    if !document_ids.is_empty() {
        crate::evidence_retention::engine::lock_lifecycle_shared(
            &mut *conn,
            workspace_id,
            crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments,
        )
        .await
        .map_err(errors::database_unavailable)?;
        let doc_versions: Vec<(i64, bool)> = sqlx::query_as(
            "SELECT v.document_id, v.tombstoned_at IS NULL
             FROM evidence_document_versions v
             WHERE v.workspace_id = $1 AND v.document_id = ANY($2)
             ORDER BY v.document_id ASC, v.version ASC
             FOR SHARE OF v",
        )
        .bind(workspace_id)
        .bind(document_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?;
        let mut doc_has_live = std::collections::BTreeMap::<i64, bool>::new();
        for (doc_id, is_live) in doc_versions {
            let entry = doc_has_live.entry(doc_id).or_insert(false);
            if is_live {
                *entry = true;
            }
        }
        if doc_has_live.values().any(|has_live| !*has_live) {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }

        let inserted = sqlx::query(
            "INSERT INTO incident_documents (workspace_id, incident_id, document_id)
             SELECT $1, $2, d.id FROM evidence_documents d
             WHERE d.workspace_id = $1 AND d.id = ANY($3)",
        )
        .bind(workspace_id)
        .bind(incident_id)
        .bind(document_ids)
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
        if inserted != document_ids.len() as u64 {
            return Err(not_found());
        }
    }

    Ok(())
}

/// Inserts a system-generated immutable timeline entry inside the caller's write transaction.
/// The web app says these English sentences in the reader's language by matching them
/// (`apps/web/src/incidents/timelineText.ts`): change both together, and keep the earlier wording
/// there, because entries already written keep it.
#[allow(clippy::too_many_arguments)]
pub async fn append_system_timeline_entry(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    author_member_id: &str,
    occurred_at: DateTime<Utc>,
    entry_kind: TimelineEntryKind,
    csf_function: Option<CsfFunction>,
    summary: &str,
    body: &str,
    operation: &str,
    request_id: &str,
    digest: &[u8],
) -> Result<(), AppError> {
    let sys_req = format!("sys-{operation}-{request_id}");
    sqlx::query(
        "INSERT INTO incident_timeline_entries
            (workspace_id, incident_id, occurred_at, entry_kind, csf_function, summary, body,
             author_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(workspace_id)
    .bind(incident_id)
    .bind(occurred_at)
    .bind(entry_kind)
    .bind(csf_function)
    .bind(summary)
    .bind(body)
    .bind(author_member_id)
    .bind(sys_req)
    .bind(digest)
    .execute(conn)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[derive(FromRow)]
struct IncidentListRow {
    id: i64,
    reference: String,
    kind: IncidentKind,
    is_exercise: bool,
    title: String,
    description: String,
    severity: IncidentSeverity,
    state: IncidentState,
    csf_function: Option<CsfFunction>,
    detected_at: DateTime<Utc>,
    reported_at: DateTime<Utc>,
    contained_at: Option<DateTime<Utc>>,
    resolved_at: Option<DateTime<Utc>>,
    closed_at: Option<DateTime<Utc>>,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    owner_active: bool,
    reporter_member_id: String,
    #[sqlx(json)]
    reporter: PersonRef,
    affected_systems_count: i64,
    timeline_count: i64,
    open_follow_up_count: i64,
    engagement_count: i64,
    exercise_type: Option<String>,
    exercise_approved: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    has_breach: bool,
    breach_processing_role: Option<BreachProcessingRole>,
    breach_aware_at: Option<DateTime<Utc>>,
    breach_authority_decision: Option<NotificationDecision>,
    breach_data_subjects_decision: Option<NotificationDecision>,
    breach_authority_notified_at: Option<DateTime<Utc>>,
    breach_data_subjects_notified_at: Option<DateTime<Utc>>,
    breach_processor_informed_at: Option<DateTime<Utc>>,
    next_report_law: Option<ReportingLaw>,
    next_report: Option<AuthorityReport>,
    next_report_due_at: Option<DateTime<Utc>>,
    redacted: bool,
}

impl IncidentListRow {
    fn into_summary(self, due_soon_hours: Option<i32>, now: DateTime<Utc>) -> IncidentSummary {
        let breach = if self.kind.involves_personal_data() {
            let processing_role = self.breach_processing_role.unwrap_or_default();
            let authority_decision = self.breach_authority_decision.unwrap_or_default();
            let data_subjects_decision = self.breach_data_subjects_decision.unwrap_or_default();
            let (deadline, clock_state) = compute_clock_state(
                if self.has_breach {
                    self.breach_aware_at
                } else {
                    None
                },
                authority_decision,
                self.breach_authority_notified_at,
                due_soon_hours,
                now,
            );
            Some(IncidentBreachSummary {
                processing_role,
                aware_at: self.breach_aware_at,
                notification_deadline_at: deadline,
                clock_state,
                is_late: clock_state.is_late(),
                authority_notification_decision: authority_decision,
                data_subjects_notification_decision: data_subjects_decision,
                authority_notified_at: self.breach_authority_notified_at,
                data_subjects_notified_at: self.breach_data_subjects_notified_at,
                processor_controller_informed_at: self.breach_processor_informed_at,
                restricted_fields_redacted: self.redacted,
            })
        } else {
            None
        };

        IncidentSummary {
            id: self.id.to_string(),
            reference: self.reference,
            kind: self.kind,
            is_exercise: self.is_exercise,
            title: self.title,
            description: self.description,
            severity: self.severity,
            state: self.state,
            csf_function: self.csf_function,
            detected_at: self.detected_at,
            reported_at: self.reported_at,
            contained_at: self.contained_at,
            resolved_at: self.resolved_at,
            closed_at: self.closed_at,
            owner_member_id: self.owner_member_id,
            owner: self.owner,
            owner_active: self.owner_active,
            reporter_member_id: self.reporter_member_id,
            reporter: self.reporter,
            affected_systems_count: self.affected_systems_count,
            timeline_count: self.timeline_count,
            open_follow_up_count: self.open_follow_up_count,
            engagement_count: self.engagement_count,
            breach,
            next_report: next_report(
                self.next_report_law,
                self.next_report,
                self.next_report_due_at,
                now,
            ),
            exercise_type: self.exercise_type.as_deref().and_then(ExerciseType::parse),
            exercise_approved: self.exercise_approved,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

pub struct ListFilters<'a> {
    pub before: Option<i64>,
    pub sort: IncidentSort,
    /// Rows to skip before the page (a `page` number other than the first).
    pub offset: i64,
    pub page_size: usize,
    pub search: Option<&'a str>,
    pub kinds: Vec<IncidentKind>,
    pub severities: Vec<IncidentSeverity>,
    pub states: Vec<IncidentState>,
    pub exercises: ExerciseFilter,
    pub breach_statuses: Vec<BreachStatusFilter>,
    pub owner: Option<&'a str>,
    pub engagement_id: Option<&'a str>,
}

/// Pushes a SQL predicate matching the breach clock state against `b` (`incident_breach_assessments`).
fn push_clock_state_sql(
    qb: &mut QueryBuilder<Postgres>,
    now: DateTime<Utc>,
    due_soon_hours: Option<i32>,
) {
    qb.push(
        "CASE
            WHEN b.aware_at IS NULL THEN 'unstarted'
            WHEN b.authority_notified_at IS NOT NULL THEN
                CASE WHEN b.authority_notified_at > b.aware_at + interval '72 hours'
                     THEN 'notified_late'
                     ELSE 'notified_on_time' END
            WHEN b.authority_notification_decision = 'not_required' THEN 'not_required'
            WHEN ",
    );
    qb.push_bind(now);
    qb.push(" > b.aware_at + interval '72 hours' THEN 'past_deadline' ");
    if let Some(hours) = due_soon_hours.filter(|&h| (1..=71).contains(&h)) {
        qb.push("WHEN ");
        qb.push_bind(now);
        qb.push(" >= (b.aware_at + interval '72 hours') - make_interval(hours => ");
        qb.push_bind(hours);
        qb.push(") THEN 'due_soon' ");
    }
    qb.push("ELSE 'pending' END");
}

fn push_list_filters<'a>(
    qb: &mut QueryBuilder<Postgres>,
    member: &'a Member,
    reader: Reader,
    filters: &'a ListFilters<'a>,
    now: DateTime<Utc>,
    due_soon_hours: Option<i32>,
) {
    qb.push(" WHERE i.workspace_id = ");
    qb.push_bind(&member.workspace_id);

    if reader == Reader::Reviewer {
        qb.push(" AND EXISTS (SELECT 1 FROM audit_engagement_incidents selected WHERE (selected.workspace_id, selected.incident_id) = (i.workspace_id, i.id) AND EXISTS (SELECT 1 FROM audit_engagements engagement JOIN audit_engagement_reviewers reviewer ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id) WHERE (engagement.workspace_id, engagement.id) = (selected.workspace_id, selected.engagement_id) AND ");
        qb.push(team_open!(engagement));
        qb.push(" AND reviewer.member_id = ");
        qb.push_bind(&member.member_id);
        qb.push(" AND reviewer.removed_at IS NULL))");
    }

    match filters.exercises {
        ExerciseFilter::Exclude => {
            qb.push(" AND i.is_exercise = false");
        }
        ExerciseFilter::Only => {
            qb.push(" AND i.is_exercise = true");
        }
        ExerciseFilter::Include => {}
    }

    if let Some(search) = filters.search {
        // Every reader of an incident sees its description, so search looks there too.
        qb.push(" AND (strpos(lower(i.title), lower(");
        qb.push_bind(search);
        qb.push(")) > 0 OR strpos(lower(i.reference), lower(");
        qb.push_bind(search);
        qb.push(")) > 0 OR strpos(lower(i.description), lower(");
        qb.push_bind(search);
        qb.push(")) > 0)");
    }

    if !filters.kinds.is_empty() {
        let kind_strs: Vec<String> = filters
            .kinds
            .iter()
            .map(|k| k.as_str().to_owned())
            .collect();
        qb.push(" AND i.kind::text = ANY(");
        qb.push_bind(kind_strs);
        qb.push(")");
    }

    if !filters.severities.is_empty() {
        let sev_strs: Vec<String> = filters
            .severities
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();
        qb.push(" AND i.severity::text = ANY(");
        qb.push_bind(sev_strs);
        qb.push(")");
    }

    if !filters.states.is_empty() {
        let state_strs: Vec<String> = filters
            .states
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();
        qb.push(" AND i.state::text = ANY(");
        qb.push_bind(state_strs);
        qb.push(")");
    }

    if let Some(owner) = filters.owner {
        qb.push(" AND i.owner_member_id = ");
        qb.push_bind(owner);
    }

    if let Some(engagement_id) = filters.engagement_id {
        qb.push(" AND EXISTS (SELECT 1 FROM audit_engagement_incidents pin WHERE pin.workspace_id = i.workspace_id AND pin.incident_id = i.id AND pin.engagement_id = ");
        qb.push_bind(engagement_id);
        if reader == Reader::Reviewer {
            qb.push(" AND EXISTS (SELECT 1 FROM audit_engagements engagement JOIN audit_engagement_reviewers reviewer ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id) WHERE (engagement.workspace_id, engagement.id) = (pin.workspace_id, pin.engagement_id) AND ");
            qb.push(team_open!(engagement));
            qb.push(" AND reviewer.member_id = ");
            qb.push_bind(&member.member_id);
            qb.push(" AND reviewer.removed_at IS NULL)");
        }
        qb.push(")");
    }

    if !filters.breach_statuses.is_empty() {
        qb.push(" AND i.kind IN ('personal_data_breach', 'both') AND (");
        for (idx, status) in filters.breach_statuses.iter().enumerate() {
            if idx > 0 {
                qb.push(" OR ");
            }
            match status {
                BreachStatusFilter::OpenBreach => {
                    qb.push("(i.state <> 'closed')");
                }
                BreachStatusFilter::DecisionPending => {
                    qb.push("(b.incident_id IS NULL OR b.authority_notification_decision = 'pending' OR b.data_subjects_notification_decision = 'pending')");
                }
                BreachStatusFilter::DueSoon => {
                    qb.push("(");
                    push_clock_state_sql(qb, now, due_soon_hours);
                    qb.push(" = 'due_soon')");
                }
                BreachStatusFilter::PastDeadline => {
                    qb.push("(");
                    push_clock_state_sql(qb, now, due_soon_hours);
                    qb.push(" = 'past_deadline')");
                }
                BreachStatusFilter::NotifiedOnTime => {
                    qb.push("(");
                    push_clock_state_sql(qb, now, due_soon_hours);
                    qb.push(" = 'notified_on_time')");
                }
                BreachStatusFilter::NotifiedLate => {
                    qb.push("(");
                    push_clock_state_sql(qb, now, due_soon_hours);
                    qb.push(" = 'notified_late')");
                }
                BreachStatusFilter::NotRequired => {
                    qb.push("(");
                    push_clock_state_sql(qb, now, due_soon_hours);
                    qb.push(" = 'not_required')");
                }
            }
        }
        qb.push(")");
    }
}

pub async fn compute_summary(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    reader: Reader,
    now: DateTime<Utc>,
    due_soon_hours: Option<i32>,
) -> Result<IncidentRegisterSummary, AppError> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT
            count(*) FILTER (WHERE NOT i.is_exercise) AS total_incidents,
            count(*) FILTER (WHERE NOT i.is_exercise AND i.state <> 'closed') AS open_incidents,
            count(*) FILTER (WHERE NOT i.is_exercise AND i.state <> 'closed' AND i.severity IN ('critical', 'high')) AS critical_or_high_open,
            count(*) FILTER (WHERE NOT i.is_exercise AND i.state <> 'closed' AND i.kind IN ('personal_data_breach', 'both')) AS open_breaches,
            count(*) FILTER (
                WHERE NOT i.is_exercise
                  AND i.kind IN ('personal_data_breach', 'both')
                  AND (b.incident_id IS NULL OR b.authority_notification_decision = 'pending' OR b.data_subjects_notification_decision = 'pending')
            ) AS breach_decision_pending,
            count(*) FILTER (
                WHERE NOT i.is_exercise
                  AND i.kind IN ('personal_data_breach', 'both')
                  AND (",
    );
    push_clock_state_sql(&mut qb, now, due_soon_hours);
    qb.push(
        ") = 'past_deadline'
            ) AS breaches_past_deadline,
            count(*) FILTER (
                WHERE NOT i.is_exercise
                  AND i.kind IN ('personal_data_breach', 'both')
                  AND (",
    );
    push_clock_state_sql(&mut qb, now, due_soon_hours);
    qb.push(
        ") = 'due_soon'
            ) AS breaches_due_soon,
            count(*) FILTER (WHERE i.is_exercise) AS exercise_count
         FROM incidents i
         LEFT JOIN incident_breach_assessments b
           ON (b.workspace_id, b.incident_id) = (i.workspace_id, i.id)
         WHERE i.workspace_id = ",
    );
    qb.push_bind(&member.workspace_id);
    if reader == Reader::Reviewer {
        qb.push(" AND EXISTS (SELECT 1 FROM audit_engagement_incidents selected WHERE (selected.workspace_id, selected.incident_id) = (i.workspace_id, i.id) AND EXISTS (SELECT 1 FROM audit_engagements engagement JOIN audit_engagement_reviewers reviewer ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id) WHERE (engagement.workspace_id, engagement.id) = (selected.workspace_id, selected.engagement_id) AND ");
        qb.push(team_open!(engagement));
        qb.push(" AND reviewer.member_id = ");
        qb.push_bind(&member.member_id);
        qb.push(" AND reviewer.removed_at IS NULL))");
    }

    let row = qb
        .build_query_as::<(i64, i64, i64, i64, i64, i64, i64, i64)>()
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;

    Ok(IncidentRegisterSummary {
        total_incidents: row.0,
        open_incidents: row.1,
        critical_or_high_open: row.2,
        open_breaches: row.3,
        breach_decision_pending: row.4,
        breaches_past_deadline: row.5,
        breaches_due_soon: row.6,
        exercise_count: row.7,
    })
}

/// SQL predicate: incident `i` is a breach whose 72-hour notification clock still runs (its
/// awareness time is set, the authority is not notified and notification is not ruled out), the
/// clock states `pending`, `due_soon` and `past_deadline` of `compute_clock_state`.
const RUNNING_CLOCK_SQL: &str =
    "(i.kind IN ('personal_data_breach', 'both') AND b.aware_at IS NOT NULL
    AND b.authority_notified_at IS NULL AND b.authority_notification_decision <> 'not_required')";

const SEVERITY_RANK_SQL: &str =
    "CASE i.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END";

impl IncidentSort {
    fn order_sql(self) -> String {
        match self {
            Self::Newest => "i.id DESC".to_owned(),
            Self::SeverityDesc => format!("{SEVERITY_RANK_SQL} DESC, i.id DESC"),
            Self::SeverityAsc => format!("{SEVERITY_RANK_SQL} ASC, i.id DESC"),
            // LEAST passes over a deadline that does not run.
            Self::DeadlineAsc => format!(
                "LEAST(CASE WHEN {RUNNING_CLOCK_SQL}
                            THEN b.aware_at + interval '{GDPR_AUTHORITY_DEADLINE_HOURS} hours' END,
                       next_report.due_at) ASC NULLS LAST, i.id DESC"
            ),
        }
    }
}

/// Up to one page of incidents under `filters`, the count of every match, the cursor of the next
/// page in the default newest order, and whether another page follows.
pub async fn list_incidents(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    reader: Reader,
    filters: &ListFilters<'_>,
    now: DateTime<Utc>,
    due_soon_hours: Option<i32>,
) -> Result<(Vec<IncidentSummary>, i64, Option<String>, bool), AppError> {
    let mut count_qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT count(*) FROM incidents i
         LEFT JOIN incident_breach_assessments b
           ON (b.workspace_id, b.incident_id) = (i.workspace_id, i.id)",
    );
    push_list_filters(&mut count_qb, member, reader, filters, now, due_soon_hours);
    let total = count_qb
        .build_query_scalar::<i64>()
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;

    let owner_sql = owner_json(
        "i.workspace_id",
        "i.owner_member_id",
        &OPENS_INCIDENTS.holder_sql("i.workspace_id", "i.owner_member_id"),
    );
    let reporter_sql = person_json("i.workspace_id", "i.reporter_member_id");
    let owner_active_sql = format!(
        "EXISTS (SELECT 1 FROM workspace_members owner WHERE owner.workspace_id = i.workspace_id AND owner.member_id = i.owner_member_id AND {})",
        ANY_INTERNAL_MEMBER.member_sql("owner")
    );

    let mut list_qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT i.id, i.reference, i.kind, i.is_exercise, i.title, i.description,
                i.severity, i.state, i.csf_function,
                i.detected_at, i.reported_at, i.contained_at, i.resolved_at, i.closed_at,
                i.owner_member_id, {owner_sql} AS owner, {owner_active_sql} AS owner_active,
                i.reporter_member_id, {reporter_sql} AS reporter,
                (SELECT count(*) FROM incident_scope_entries s WHERE (s.workspace_id, s.incident_id) = (i.workspace_id, i.id)) AS affected_systems_count,
                (SELECT count(*) FROM incident_timeline_entries t WHERE (t.workspace_id, t.incident_id) = (i.workspace_id, i.id)) AS timeline_count,
                (SELECT count(*) FROM incident_follow_ups f WHERE (f.workspace_id, f.incident_id) = (i.workspace_id, i.id) AND f.status = 'open') AS open_follow_up_count, "
    ));
    if reader == Reader::Reviewer {
        list_qb.push("(SELECT count(*) FROM audit_engagement_incidents e WHERE (e.workspace_id, e.incident_id) = (i.workspace_id, i.id) AND EXISTS (SELECT 1 FROM audit_engagements engagement JOIN audit_engagement_reviewers reviewer ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id) WHERE (engagement.workspace_id, engagement.id) = (e.workspace_id, e.engagement_id) AND ");
        list_qb.push(team_open!(engagement));
        list_qb.push(" AND reviewer.member_id = ");
        list_qb.push_bind(&member.member_id);
        list_qb.push(" AND reviewer.removed_at IS NULL)) AS engagement_count, ");
    } else {
        list_qb.push("(SELECT count(*) FROM audit_engagement_incidents e WHERE (e.workspace_id, e.incident_id) = (i.workspace_id, i.id)) AS engagement_count, ");
    }
    list_qb.push(
        "(SELECT x.exercise_type FROM incident_exercises x WHERE (x.workspace_id, x.incident_id) = (i.workspace_id, i.id)) AS exercise_type,
         EXISTS (SELECT 1 FROM incident_exercises x WHERE (x.workspace_id, x.incident_id) = (i.workspace_id, i.id) AND x.approved_at IS NOT NULL) AS exercise_approved,
         i.created_at, i.updated_at,
                (b.incident_id IS NOT NULL) AS has_breach,
                b.processing_role AS breach_processing_role,
                b.aware_at AS breach_aware_at,
                b.authority_notification_decision AS breach_authority_decision,
                b.data_subjects_notification_decision AS breach_data_subjects_decision,
                b.authority_notified_at AS breach_authority_notified_at,
                b.data_subjects_notified_at AS breach_data_subjects_notified_at,
                b.processor_controller_informed_at AS breach_processor_informed_at,
                next_report.law AS next_report_law, next_report.report AS next_report,
                next_report.due_at AS next_report_due_at, ",
    );
    if reader == Reader::Reviewer {
        list_qb.push("EXISTS (SELECT 1 FROM audit_engagement_incidents selected WHERE (selected.workspace_id, selected.incident_id) = (i.workspace_id, i.id) AND selected.redact_restricted_fields = true AND EXISTS (SELECT 1 FROM audit_engagements engagement JOIN audit_engagement_reviewers reviewer ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id) WHERE (engagement.workspace_id, engagement.id) = (selected.workspace_id, selected.engagement_id) AND ");
        list_qb.push(team_open!(engagement));
        list_qb.push(" AND reviewer.member_id = ");
        list_qb.push_bind(&member.member_id);
        list_qb.push(" AND reviewer.removed_at IS NULL)) AS redacted ");
    } else {
        list_qb.push("false AS redacted ");
    }
    list_qb.push(
        "FROM incidents i
         LEFT JOIN incident_breach_assessments b
           ON (b.workspace_id, b.incident_id) = (i.workspace_id, i.id) ",
    );
    list_qb.push(NEXT_REPORT_SQL);
    push_list_filters(&mut list_qb, member, reader, filters, now, due_soon_hours);
    if let Some(before) = filters.before {
        list_qb.push(" AND i.id < ");
        list_qb.push_bind(before);
    }
    list_qb.push(" ORDER BY ");
    list_qb.push(filters.sort.order_sql());
    list_qb.push(" LIMIT ");
    list_qb.push_bind((filters.page_size + 1) as i64);
    list_qb.push(" OFFSET ");
    list_qb.push_bind(filters.offset);

    let mut rows = list_qb
        .build_query_as::<IncidentListRow>()
        .fetch_all(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;

    let has_more = rows.len() > filters.page_size;
    if has_more {
        rows.truncate(filters.page_size);
    }
    let next_before = (has_more && filters.sort == IncidentSort::Newest)
        .then(|| rows.last().map(|r| r.id.to_string()))
        .flatten();

    let incidents = rows
        .into_iter()
        .map(|row| row.into_summary(due_soon_hours, now))
        .collect();
    Ok((incidents, total, next_before, has_more))
}

#[derive(FromRow)]
struct IncidentCoreRow {
    id: i64,
    reference: String,
    kind: IncidentKind,
    is_exercise: bool,
    title: String,
    description: String,
    severity: IncidentSeverity,
    state: IncidentState,
    csf_function: Option<CsfFunction>,
    detected_at: DateTime<Utc>,
    reported_at: DateTime<Utc>,
    contained_at: Option<DateTime<Utc>>,
    resolved_at: Option<DateTime<Utc>>,
    closed_at: Option<DateTime<Utc>>,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    owner_active: bool,
    reporter_member_id: String,
    #[sqlx(json)]
    reporter: PersonRef,
    root_cause: Option<String>,
    corrective_actions: Option<String>,
    lessons_learned: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    #[sqlx(json)]
    created_by: PersonRef,
    #[sqlx(json)]
    updated_by: PersonRef,
    timeline_count: i64,
}

#[derive(FromRow)]
struct BreachRow {
    processing_role: BreachProcessingRole,
    aware_at: Option<DateTime<Utc>>,
    breach_types: Vec<String>,
    risk_to_individuals: Option<BreachRiskLevel>,
    data_subject_categories: Vec<String>,
    approximate_data_subjects: Option<i64>,
    personal_data_categories: Vec<String>,
    approximate_records: Option<i64>,
    likely_consequences: Option<String>,
    measures_taken: Option<String>,
    dpo_contact: Option<String>,
    processor_controller_informed_at: Option<DateTime<Utc>>,
    authority_notification_decision: NotificationDecision,
    authority_decision_reasoning: Option<String>,
    #[sqlx(json(nullable))]
    authority_decided_by: Option<PersonRef>,
    authority_decided_at: Option<DateTime<Utc>>,
    authority_notified_at: Option<DateTime<Utc>>,
    authority_notification_ref: Option<String>,
    phased_update_refs: Vec<String>,
    delay_reason: Option<String>,
    data_subjects_notification_decision: NotificationDecision,
    data_subjects_decision_reasoning: Option<String>,
    #[sqlx(json(nullable))]
    data_subjects_decided_by: Option<PersonRef>,
    data_subjects_decided_at: Option<DateTime<Utc>>,
    data_subjects_notified_at: Option<DateTime<Utc>>,
    data_subjects_exemption_basis: Option<Art34ExemptionBasis>,
    art33_checklist: Vec<String>,
    art34_checklist: Vec<String>,
    updated_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct TimelineRow {
    id: i64,
    incident_id: i64,
    occurred_at: DateTime<Utc>,
    entry_kind: TimelineEntryKind,
    csf_function: Option<CsfFunction>,
    summary: String,
    body: String,
    correction_of_entry_id: Option<i64>,
    author_member_id: String,
    #[sqlx(json)]
    author: PersonRef,
    recorded_at: DateTime<Utc>,
    redacted_target_kind: Option<TimelineEntryKind>,
}

impl TimelineRow {
    fn into_entry(self, redact: bool) -> IncidentTimelineEntry {
        let (redacted, summary, body) = match (redact, self.redacted_target_kind) {
            (true, Some(target_kind)) => {
                let summary = match (self.entry_kind, target_kind) {
                    (TimelineEntryKind::BreachAssessment, _) => "Breach assessment entry redacted",
                    (TimelineEntryKind::Notification, _) => "Notification entry redacted",
                    (_, TimelineEntryKind::BreachAssessment) => {
                        "Breach assessment correction redacted"
                    }
                    (_, TimelineEntryKind::Notification) => "Notification correction redacted",
                    _ => "Timeline entry redacted",
                };
                (true, summary.to_owned(), None)
            }
            _ => (false, self.summary, Some(self.body)),
        };
        IncidentTimelineEntry {
            id: self.id.to_string(),
            incident_id: self.incident_id.to_string(),
            occurred_at: self.occurred_at,
            entry_kind: self.entry_kind,
            csf_function: self.csf_function,
            summary,
            body,
            redacted,
            correction_of_entry_id: self.correction_of_entry_id.map(|id| id.to_string()),
            author_member_id: self.author_member_id,
            author: self.author,
            recorded_at: self.recorded_at,
        }
    }
}

#[derive(FromRow)]
struct FollowUpRow {
    id: i64,
    incident_id: i64,
    incident_reference: String,
    incident_title: String,
    title: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    owner_active: bool,
    due_on: Option<NaiveDate>,
    overdue: bool,
    status: IncidentFollowUpStatus,
    completed_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    completed_by: Option<PersonRef>,
    completion_note: Option<String>,
    created_at: DateTime<Utc>,
    #[sqlx(json)]
    created_by: PersonRef,
}

impl From<FollowUpRow> for IncidentFollowUp {
    fn from(r: FollowUpRow) -> Self {
        Self {
            id: r.id.to_string(),
            incident_id: r.incident_id.to_string(),
            incident_reference: r.incident_reference,
            incident_title: r.incident_title,
            title: r.title,
            owner_member_id: r.owner_member_id,
            owner: r.owner,
            owner_active: r.owner_active,
            due_on: r.due_on,
            overdue: r.overdue,
            status: r.status,
            completed_at: r.completed_at,
            completed_by: r.completed_by,
            completion_note: r.completion_note,
            created_at: r.created_at,
            created_by: r.created_by,
        }
    }
}

#[derive(FromRow)]
struct EngagementPinRow {
    engagement_id: String,
    title: String,
    redact_restricted_fields: bool,
    pinned_at: DateTime<Utc>,
    #[sqlx(json)]
    pinned_by: PersonRef,
}

pub async fn load_timeline_page(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    before: Option<i64>,
    redact: bool,
) -> Result<(Vec<IncidentTimelineEntry>, Option<String>), AppError> {
    let author_sql = person_json("t.workspace_id", "t.author_member_id");
    let mut rows = sqlx::query_as::<_, TimelineRow>(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE page AS (
             SELECT t.id, t.workspace_id, t.incident_id, t.occurred_at, t.entry_kind,
                    t.csf_function, t.summary, t.body, t.correction_of_entry_id,
                    t.author_member_id, t.recorded_at
             FROM incident_timeline_entries t
             WHERE t.workspace_id = $1 AND t.incident_id = $2
               AND ($3::bigint IS NULL OR t.id < $3)
             ORDER BY t.id DESC
             LIMIT $4
         ),
         chain AS (
             SELECT p.id AS root_id,
                    p.id AS current_id,
                    p.entry_kind AS current_kind,
                    p.correction_of_entry_id AS parent_id,
                    0 AS depth,
                    ARRAY[p.id] AS visited
             FROM page p
             UNION ALL
             SELECT c.root_id,
                    parent.id AS current_id,
                    parent.entry_kind AS current_kind,
                    parent.correction_of_entry_id AS parent_id,
                    c.depth + 1 AS depth,
                    c.visited || parent.id AS visited
             FROM chain c
             JOIN incident_timeline_entries parent
               ON parent.workspace_id = $1
              AND parent.incident_id = $2
              AND parent.id = c.parent_id
             WHERE c.parent_id IS NOT NULL
               AND c.current_kind NOT IN ('breach_assessment', 'notification')
               AND NOT (parent.id = ANY(c.visited))
         ),
         redacted_targets AS (
             SELECT DISTINCT ON (root_id) root_id, current_kind AS redacted_target_kind
             FROM chain
             WHERE current_kind IN ('breach_assessment', 'notification')
             ORDER BY root_id, depth ASC
         )
         SELECT t.id, t.incident_id, t.occurred_at, t.entry_kind, t.csf_function,
                t.summary, t.body, t.correction_of_entry_id, t.author_member_id,
                {author_sql} AS author, t.recorded_at,
                rt.redacted_target_kind
         FROM page t
         LEFT JOIN redacted_targets rt ON rt.root_id = t.id
         ORDER BY t.id DESC"
    )))
    .bind(workspace_id)
    .bind(incident_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(conn)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|r| r.id.to_string())
    } else {
        None
    };

    let entries = rows.into_iter().map(|r| r.into_entry(redact)).collect();
    Ok((entries, next_before))
}

pub async fn load_timeline_entry(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    entry_id: i64,
    redact: bool,
) -> Result<IncidentTimelineEntry, AppError> {
    let author_sql = person_json("t.workspace_id", "t.author_member_id");
    let row = sqlx::query_as::<_, TimelineRow>(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE page AS (
             SELECT t.id, t.workspace_id, t.incident_id, t.occurred_at, t.entry_kind,
                    t.csf_function, t.summary, t.body, t.correction_of_entry_id,
                    t.author_member_id, t.recorded_at
             FROM incident_timeline_entries t
             WHERE t.workspace_id = $1 AND t.incident_id = $2 AND t.id = $3
         ),
         chain AS (
             SELECT p.id AS root_id,
                    p.id AS current_id,
                    p.entry_kind AS current_kind,
                    p.correction_of_entry_id AS parent_id,
                    0 AS depth,
                    ARRAY[p.id] AS visited
             FROM page p
             UNION ALL
             SELECT c.root_id,
                    parent.id AS current_id,
                    parent.entry_kind AS current_kind,
                    parent.correction_of_entry_id AS parent_id,
                    c.depth + 1 AS depth,
                    c.visited || parent.id AS visited
             FROM chain c
             JOIN incident_timeline_entries parent
               ON parent.workspace_id = $1
              AND parent.incident_id = $2
              AND parent.id = c.parent_id
             WHERE c.parent_id IS NOT NULL
               AND c.current_kind NOT IN ('breach_assessment', 'notification')
               AND NOT (parent.id = ANY(c.visited))
         ),
         redacted_targets AS (
             SELECT DISTINCT ON (root_id) root_id, current_kind AS redacted_target_kind
             FROM chain
             WHERE current_kind IN ('breach_assessment', 'notification')
             ORDER BY root_id, depth ASC
         )
         SELECT t.id, t.incident_id, t.occurred_at, t.entry_kind, t.csf_function,
                t.summary, t.body, t.correction_of_entry_id, t.author_member_id,
                {author_sql} AS author, t.recorded_at,
                rt.redacted_target_kind
         FROM page t
         LEFT JOIN redacted_targets rt ON rt.root_id = t.id"
    )))
    .bind(workspace_id)
    .bind(incident_id)
    .bind(entry_id)
    .fetch_optional(conn)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(row.into_entry(redact))
}

pub async fn load_incident_detail(
    conn: &mut PgConnection,
    member: &Member,
    reader: Reader,
    incident_id: i64,
    redact: bool,
    due_soon_hours: Option<i32>,
    now: DateTime<Utc>,
) -> Result<IncidentDetail, AppError> {
    let mut incident = read_incident_detail(
        conn,
        member,
        reader,
        incident_id,
        redact,
        due_soon_hours,
        now,
    )
    .await?;
    names_as_seen_by(member, [&mut incident]);
    Ok(incident)
}

/// [`load_incident_detail`] with every linked document named, for a package that carries them.
async fn read_incident_detail(
    conn: &mut PgConnection,
    member: &Member,
    reader: Reader,
    incident_id: i64,
    redact: bool,
    due_soon_hours: Option<i32>,
    now: DateTime<Utc>,
) -> Result<IncidentDetail, AppError> {
    let owner_sql = owner_json(
        "i.workspace_id",
        "i.owner_member_id",
        &OPENS_INCIDENTS.holder_sql("i.workspace_id", "i.owner_member_id"),
    );
    let reporter_sql = person_json("i.workspace_id", "i.reporter_member_id");
    let created_by_sql = person_json("i.workspace_id", "i.created_by_member_id");
    let updated_by_sql = person_json("i.workspace_id", "i.updated_by_member_id");
    let owner_active_sql = format!(
        "EXISTS (SELECT 1 FROM workspace_members owner WHERE owner.workspace_id = i.workspace_id AND owner.member_id = i.owner_member_id AND {})",
        ANY_INTERNAL_MEMBER.member_sql("owner")
    );

    let core = sqlx::query_as::<_, IncidentCoreRow>(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, i.reference, i.kind, i.is_exercise, i.title, i.description,
                i.severity, i.state, i.csf_function,
                i.detected_at, i.reported_at, i.contained_at, i.resolved_at, i.closed_at,
                i.owner_member_id, {owner_sql} AS owner, {owner_active_sql} AS owner_active,
                i.reporter_member_id, {reporter_sql} AS reporter,
                i.root_cause, i.corrective_actions, i.lessons_learned,
                i.created_at, i.updated_at,
                {created_by_sql} AS created_by, {updated_by_sql} AS updated_by,
                (SELECT count(*) FROM incident_timeline_entries t WHERE (t.workspace_id, t.incident_id) = (i.workspace_id, i.id)) AS timeline_count
         FROM incidents i
         WHERE i.workspace_id = $1 AND i.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let affected_systems = sqlx::query_as::<_, (String, String, String)>(
        "SELECT entry.id::text, entry.kind::text, entry.name
         FROM incident_scope_entries link
         JOIN program_scope_current_entries entry
           ON (entry.workspace_id, entry.id) = (link.workspace_id, link.scope_entry_id)
         WHERE link.workspace_id = $1 AND link.incident_id = $2
         ORDER BY entry.id",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(id, kind, name)| IncidentScopeEntry { id, kind, name })
    .collect::<Vec<_>>();

    let linked_controls = sqlx::query_as::<_, (String, String)>(
        "SELECT c.id::text,
                COALESCE(
                    (SELECT r.definition->>'title' FROM program_control_revisions r
                     WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
                     ORDER BY r.revision DESC LIMIT 1),
                    c.title
                ) AS title
         FROM incident_controls link
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
         WHERE link.workspace_id = $1 AND link.incident_id = $2
         ORDER BY c.id",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(id, title)| IncidentControlRef { id, title })
    .collect::<Vec<_>>();

    let linked_risks = if reader == Reader::Reviewer {
        sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(format!(
            "SELECT r.id::text,
                    COALESCE(
                        (SELECT s.title FROM program_risk_snapshots s
                         WHERE (s.workspace_id, s.risk_id) = (r.workspace_id, r.id)
                         ORDER BY s.revision DESC LIMIT 1),
                        r.title
                    ) AS title
             FROM incident_risks link
             JOIN program_risks r
               ON (r.workspace_id, r.id) = (link.workspace_id, link.risk_id)
             WHERE link.workspace_id = $1 AND link.incident_id = $2
               AND EXISTS (
                   SELECT 1 FROM audit_engagement_risks pinned
                   WHERE (pinned.workspace_id, pinned.risk_id) = (r.workspace_id, r.id)
                     AND {reviewed}
               )
             ORDER BY r.id",
            reviewed = reviewed_by("pinned", "$3"),
        )))
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&member.member_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        sqlx::query_as::<_, (String, String)>(
            "SELECT r.id::text,
                    COALESCE(
                        (SELECT s.title FROM program_risk_snapshots s
                         WHERE (s.workspace_id, s.risk_id) = (r.workspace_id, r.id)
                         ORDER BY s.revision DESC LIMIT 1),
                        r.title
                    ) AS title
             FROM incident_risks link
             JOIN program_risks r
               ON (r.workspace_id, r.id) = (link.workspace_id, link.risk_id)
             WHERE link.workspace_id = $1 AND link.incident_id = $2
             ORDER BY r.id",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?
    }
    .into_iter()
    .map(|(id, title)| IncidentRiskRef { id, title })
    .collect::<Vec<_>>();

    let linked_documents = if reader == Reader::Reviewer {
        sqlx::query_as::<_, (String, String, crate::evidence_documents::Classification)>(
            sqlx::AssertSqlSafe(format!(
                "SELECT d.id::text, d.title, d.classification
             FROM incident_documents link
             JOIN evidence_documents d
               ON (d.workspace_id, d.id) = (link.workspace_id, link.document_id)
             WHERE link.workspace_id = $1 AND link.incident_id = $2
               AND EXISTS (
                   SELECT 1 FROM audit_engagement_document_versions pinned
                   JOIN audit_engagements engagement
                     ON (engagement.workspace_id, engagement.id)
                      = (pinned.workspace_id, pinned.engagement_id)
                   JOIN audit_engagement_reviewers reviewer
                     ON (reviewer.workspace_id, reviewer.engagement_id)
                      = (engagement.workspace_id, engagement.id)
                   WHERE (pinned.workspace_id, pinned.document_id) = (d.workspace_id, d.id)
                     AND pinned.withdrawn_at IS NULL
                     AND {open}
                     AND reviewer.member_id = $3
                     AND reviewer.removed_at IS NULL
                     AND (
                         NOT ('document_versions' = ANY(engagement.restricted_export_classes)
                              OR pinned.redaction_id IS NOT NULL)
                         OR EXISTS (
                             SELECT 1 FROM evidence_redactions red
                             WHERE red.workspace_id = pinned.workspace_id
                               AND red.target_kind = 'document_version'
                               AND red.document_id = pinned.document_id
                               AND red.document_version = pinned.document_version
                               AND red.tombstoned_at IS NULL
                               AND (pinned.redaction_id IS NULL OR red.id = pinned.redaction_id)
                         )
                     )
               )
             ORDER BY d.id",
                open = team_open!(engagement),
            )),
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&member.member_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        sqlx::query_as::<_, (String, String, crate::evidence_documents::Classification)>(
            "SELECT d.id::text, d.title, d.classification
             FROM incident_documents link
             JOIN evidence_documents d
               ON (d.workspace_id, d.id) = (link.workspace_id, link.document_id)
             WHERE link.workspace_id = $1 AND link.incident_id = $2
             ORDER BY d.id",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?
    }
    .into_iter()
    .map(|(id, title, classification)| IncidentDocumentRef {
        id,
        title: Some(title),
        classification,
    })
    .collect::<Vec<_>>();

    let fu_owner_sql = person_json("f.workspace_id", "f.owner_member_id");
    let fu_completed_by_sql = person_json("f.workspace_id", "f.completed_by_member_id");
    let fu_created_by_sql = person_json("f.workspace_id", "f.created_by_member_id");
    let fu_owner_active_sql = format!(
        "EXISTS (SELECT 1 FROM workspace_members owner WHERE owner.workspace_id = f.workspace_id AND owner.member_id = f.owner_member_id AND {})",
        ANY_INTERNAL_MEMBER.member_sql("owner")
    );
    let follow_up_items = sqlx::query_as::<_, FollowUpRow>(sqlx::AssertSqlSafe(format!(
        "SELECT f.id, f.incident_id, i.reference AS incident_reference, i.title AS incident_title,
                f.title, f.owner_member_id, {fu_owner_sql} AS owner,
                {fu_owner_active_sql} AS owner_active, f.due_on,
                COALESCE(f.status = 'open' AND f.due_on < {TODAY_UTC}, false) AS overdue,
                f.status, f.completed_at, {fu_completed_by_sql} AS completed_by,
                f.completion_note, f.created_at, {fu_created_by_sql} AS created_by
         FROM incident_follow_ups f
         JOIN incidents i ON (i.workspace_id, i.id) = (f.workspace_id, f.incident_id)
         WHERE f.workspace_id = $1 AND f.incident_id = $2
         ORDER BY f.id ASC"
    )))
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(IncidentFollowUp::from)
    .collect::<Vec<_>>();

    let open_follow_up_count = follow_up_items
        .iter()
        .filter(|item| item.status == IncidentFollowUpStatus::Open)
        .count() as i64;

    let pinned_by_sql = person_json("pin.workspace_id", "pin.pinned_by_member_id");
    let engagements = if reader == Reader::Reviewer {
        sqlx::query_as::<_, EngagementPinRow>(sqlx::AssertSqlSafe(format!(
            "SELECT pin.engagement_id, e.title, pin.redact_restricted_fields,
                    pin.pinned_at, {pinned_by_sql} AS pinned_by
             FROM audit_engagement_incidents pin
             JOIN audit_engagements e
               ON (e.workspace_id, e.id) = (pin.workspace_id, pin.engagement_id)
             WHERE pin.workspace_id = $1 AND pin.incident_id = $2
               AND {reviewed}
             ORDER BY pin.pinned_at DESC, pin.engagement_id",
            reviewed = reviewed_by("pin", "$3"),
        )))
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&member.member_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        sqlx::query_as::<_, EngagementPinRow>(sqlx::AssertSqlSafe(format!(
            "SELECT pin.engagement_id, e.title, pin.redact_restricted_fields,
                    pin.pinned_at, {pinned_by_sql} AS pinned_by
             FROM audit_engagement_incidents pin
             JOIN audit_engagements e
               ON (e.workspace_id, e.id) = (pin.workspace_id, pin.engagement_id)
             WHERE pin.workspace_id = $1 AND pin.incident_id = $2
             ORDER BY pin.pinned_at DESC, pin.engagement_id"
        )))
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?
    }
    .into_iter()
    .map(|row| IncidentEngagementPin {
        engagement_id: row.engagement_id,
        title: row.title,
        redact_restricted_fields: row.redact_restricted_fields,
        pinned_at: row.pinned_at,
        pinned_by: row.pinned_by,
    })
    .collect::<Vec<_>>();

    let (breach_summary, breach_assessment) = if core.kind.involves_personal_data() {
        let auth_by_sql = person_json("b.workspace_id", "b.authority_decided_by_member_id");
        let ds_by_sql = person_json("b.workspace_id", "b.data_subjects_decided_by_member_id");
        let row = sqlx::query_as::<_, BreachRow>(sqlx::AssertSqlSafe(format!(
            "SELECT b.processing_role, b.aware_at, b.breach_types, b.risk_to_individuals,
                    b.data_subject_categories, b.approximate_data_subjects,
                    b.personal_data_categories, b.approximate_records,
                    b.likely_consequences, b.measures_taken, b.dpo_contact,
                    b.processor_controller_informed_at,
                    b.authority_notification_decision, b.authority_decision_reasoning,
                    {auth_by_sql} AS authority_decided_by, b.authority_decided_at,
                    b.authority_notified_at, b.authority_notification_ref,
                    b.phased_update_refs, b.delay_reason,
                    b.data_subjects_notification_decision, b.data_subjects_decision_reasoning,
                    {ds_by_sql} AS data_subjects_decided_by, b.data_subjects_decided_at,
                    b.data_subjects_notified_at, b.data_subjects_exemption_basis,
                    b.art33_checklist, b.art34_checklist, b.updated_at
             FROM incident_breach_assessments b
             WHERE b.workspace_id = $1 AND b.incident_id = $2"
        )))
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?;

        let assessment = match row {
            Some(b) => {
                let (deadline, clock_state) = compute_clock_state(
                    b.aware_at,
                    b.authority_notification_decision,
                    b.authority_notified_at,
                    due_soon_hours,
                    now,
                );
                let breach_types = b
                    .breach_types
                    .iter()
                    .filter_map(|s| BreachCiaType::parse(s))
                    .collect();
                let mut assessment = BreachAssessment {
                    processing_role: b.processing_role,
                    aware_at: b.aware_at,
                    notification_deadline_at: deadline,
                    clock_state,
                    is_late: clock_state.is_late(),
                    breach_types,
                    risk_to_individuals: b.risk_to_individuals,
                    data_subject_categories: b.data_subject_categories,
                    approximate_data_subjects: b.approximate_data_subjects,
                    personal_data_categories: b.personal_data_categories,
                    approximate_records: b.approximate_records,
                    likely_consequences: b.likely_consequences,
                    measures_taken: b.measures_taken,
                    dpo_contact: b.dpo_contact,
                    processor_controller_informed_at: b.processor_controller_informed_at,
                    authority_notification_decision: b.authority_notification_decision,
                    authority_decision_reasoning: b.authority_decision_reasoning,
                    authority_decided_by: b.authority_decided_by,
                    authority_decided_at: b.authority_decided_at,
                    authority_notified_at: b.authority_notified_at,
                    authority_notification_ref: b.authority_notification_ref,
                    phased_update_refs: b.phased_update_refs,
                    delay_reason: b.delay_reason,
                    data_subjects_notification_decision: b.data_subjects_notification_decision,
                    data_subjects_decision_reasoning: b.data_subjects_decision_reasoning,
                    data_subjects_decided_by: b.data_subjects_decided_by,
                    data_subjects_decided_at: b.data_subjects_decided_at,
                    data_subjects_notified_at: b.data_subjects_notified_at,
                    data_subjects_exemption_basis: b.data_subjects_exemption_basis,
                    art33_checklist: b.art33_checklist,
                    art34_checklist: b.art34_checklist,
                    restricted_fields_redacted: redact,
                    updated_at: Some(b.updated_at),
                };
                if redact {
                    redact_breach_assessment(&mut assessment);
                }
                assessment
            }
            None => {
                let (deadline, clock_state) = compute_clock_state(
                    None,
                    NotificationDecision::Pending,
                    None,
                    due_soon_hours,
                    now,
                );
                BreachAssessment {
                    processing_role: BreachProcessingRole::Controller,
                    aware_at: None,
                    notification_deadline_at: deadline,
                    clock_state,
                    is_late: clock_state.is_late(),
                    breach_types: Vec::new(),
                    risk_to_individuals: None,
                    data_subject_categories: Vec::new(),
                    approximate_data_subjects: None,
                    personal_data_categories: Vec::new(),
                    approximate_records: None,
                    likely_consequences: None,
                    measures_taken: None,
                    dpo_contact: None,
                    processor_controller_informed_at: None,
                    authority_notification_decision: NotificationDecision::Pending,
                    authority_decision_reasoning: None,
                    authority_decided_by: None,
                    authority_decided_at: None,
                    authority_notified_at: None,
                    authority_notification_ref: None,
                    phased_update_refs: Vec::new(),
                    delay_reason: None,
                    data_subjects_notification_decision: NotificationDecision::Pending,
                    data_subjects_decision_reasoning: None,
                    data_subjects_decided_by: None,
                    data_subjects_decided_at: None,
                    data_subjects_notified_at: None,
                    data_subjects_exemption_basis: None,
                    art33_checklist: Vec::new(),
                    art34_checklist: Vec::new(),
                    restricted_fields_redacted: redact,
                    updated_at: None,
                }
            }
        };

        let summary = IncidentBreachSummary {
            processing_role: assessment.processing_role,
            aware_at: assessment.aware_at,
            notification_deadline_at: assessment.notification_deadline_at,
            clock_state: assessment.clock_state,
            is_late: assessment.is_late,
            authority_notification_decision: assessment.authority_notification_decision,
            data_subjects_notification_decision: assessment.data_subjects_notification_decision,
            authority_notified_at: assessment.authority_notified_at,
            data_subjects_notified_at: assessment.data_subjects_notified_at,
            processor_controller_informed_at: assessment.processor_controller_informed_at,
            restricted_fields_redacted: assessment.restricted_fields_redacted,
        };
        (Some(summary), Some(assessment))
    } else {
        (None, None)
    };

    let exercise = if core.is_exercise {
        // A reviewer of a redacted record sees what was rehearsed and its results, not the raw
        // restore output or the description of what was restored, which can name hosts and paths.
        load_exercise(&mut *conn, &member.workspace_id, incident_id)
            .await?
            .map(|mut record| {
                // The business impact analysis is shared with an auditor on its own.
                if reader == Reader::Reviewer {
                    record.process = None;
                }
                if redact {
                    record.restored_summary = None;
                    record.restore_verification_output = None;
                }
                record
            })
    } else {
        None
    };

    let reporting = load_duties(
        &mut *conn,
        &member.workspace_id,
        incident_id,
        !core.is_exercise && core.state != IncidentState::Closed,
        redact,
        now,
    )
    .await?;

    let (timeline, timeline_next_before) =
        load_timeline_page(&mut *conn, &member.workspace_id, incident_id, None, redact).await?;

    let affected_systems_count = affected_systems.len() as i64;
    let engagement_count = engagements.len() as i64;

    Ok(IncidentDetail {
        id: core.id.to_string(),
        reference: core.reference,
        kind: core.kind,
        is_exercise: core.is_exercise,
        title: core.title,
        description: core.description,
        severity: core.severity,
        state: core.state,
        csf_function: core.csf_function,
        detected_at: core.detected_at,
        reported_at: core.reported_at,
        contained_at: core.contained_at,
        resolved_at: core.resolved_at,
        closed_at: core.closed_at,
        owner_member_id: core.owner_member_id,
        owner: core.owner,
        owner_active: core.owner_active,
        reporter_member_id: core.reporter_member_id,
        reporter: core.reporter,
        affected_systems_count,
        timeline_count: core.timeline_count,
        open_follow_up_count,
        engagement_count,
        breach: breach_summary,
        affected_systems,
        linked_controls,
        linked_risks,
        linked_documents,
        root_cause: if redact { None } else { core.root_cause },
        corrective_actions: core.corrective_actions,
        lessons_learned: if redact { None } else { core.lessons_learned },
        follow_up_items,
        engagements,
        breach_assessment,
        next_report: first_due(&reporting),
        reporting,
        exercise,
        timeline,
        timeline_next_before,
        created_at: core.created_at,
        updated_at: core.updated_at,
        created_by: core.created_by,
        updated_by: core.updated_by,
    })
}

/// Reads incident `incident_id` for a handoff package of engagement `engagement_id`, with its whole
/// timeline. The caller has checked that the engagement selects it. Restricted fields are left out
/// when the selection says so, and for a reviewer also when another engagement of theirs says so.
/// Risks, documents and engagements stay to be narrowed to what the package carries.
pub async fn for_handoff(
    conn: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    incident_id: i64,
) -> Result<IncidentDetail, AppError> {
    let selection_redacts = sqlx::query_scalar::<_, bool>(
        "SELECT redact_restricted_fields FROM audit_engagement_incidents
         WHERE (workspace_id, engagement_id, incident_id) = ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(incident_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let redact = selection_redacts
        || (member.is_reviewer()
            && check_readable(conn, member, Reader::Reviewer, incident_id, false).await?);
    let now = db_now(conn).await?;
    let mut incident = read_incident_detail(
        conn,
        member,
        Reader::Operator,
        incident_id,
        redact,
        None,
        now,
    )
    .await?;
    while let Some(before) = incident.timeline_next_before.take() {
        let (page, next) = load_timeline_page(
            conn,
            &member.workspace_id,
            incident_id,
            Some(crate::validation::positive_id(&before)?),
            redact,
        )
        .await?;
        incident.timeline.extend(page);
        incident.timeline_next_before = next;
    }
    people::as_seen_by(crate::access::Role::Reviewer, [&mut incident]);
    Ok(incident)
}

/// Clears all restricted breach fields before sending a response to an external reviewer when
/// engagement redaction is active.
fn redact_breach_assessment(assessment: &mut BreachAssessment) {
    assessment.data_subject_categories.clear();
    assessment.approximate_data_subjects = None;
    assessment.personal_data_categories.clear();
    assessment.approximate_records = None;
    assessment.likely_consequences = None;
    assessment.measures_taken = None;
    assessment.dpo_contact = None;
    assessment.authority_decision_reasoning = None;
    assessment.authority_notification_ref = None;
    assessment.phased_update_refs.clear();
    assessment.delay_reason = None;
    assessment.data_subjects_decision_reasoning = None;
    assessment.restricted_fields_redacted = true;
}

pub async fn list_follow_ups(
    conn: &mut PgConnection,
    workspace_id: &str,
    (before, offset): (Option<i64>, i64),
    owner: Option<&str>,
    status: Option<IncidentFollowUpStatus>,
    incident_id: Option<i64>,
) -> Result<(Vec<IncidentFollowUp>, i64, Option<String>), AppError> {
    let status_str = status.map(IncidentFollowUpStatus::as_str);
    let total = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM incident_follow_ups f
         WHERE f.workspace_id = $1
           AND ($2::text IS NULL OR f.owner_member_id = $2)
           AND ($3::text IS NULL OR f.status::text = $3)
           AND ($4::bigint IS NULL OR f.incident_id = $4)",
    )
    .bind(workspace_id)
    .bind(owner)
    .bind(status_str)
    .bind(incident_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?;

    let fu_owner_sql = person_json("f.workspace_id", "f.owner_member_id");
    let fu_completed_by_sql = person_json("f.workspace_id", "f.completed_by_member_id");
    let fu_created_by_sql = person_json("f.workspace_id", "f.created_by_member_id");
    let fu_owner_active_sql = format!(
        "EXISTS (SELECT 1 FROM workspace_members owner WHERE owner.workspace_id = f.workspace_id AND owner.member_id = f.owner_member_id AND {})",
        ANY_INTERNAL_MEMBER.member_sql("owner")
    );
    let mut rows = sqlx::query_as::<_, FollowUpRow>(sqlx::AssertSqlSafe(format!(
        "SELECT f.id, f.incident_id, i.reference AS incident_reference, i.title AS incident_title,
                f.title, f.owner_member_id, {fu_owner_sql} AS owner,
                {fu_owner_active_sql} AS owner_active, f.due_on,
                COALESCE(f.status = 'open' AND f.due_on < {TODAY_UTC}, false) AS overdue,
                f.status, f.completed_at, {fu_completed_by_sql} AS completed_by,
                f.completion_note, f.created_at, {fu_created_by_sql} AS created_by
         FROM incident_follow_ups f
         JOIN incidents i ON (i.workspace_id, i.id) = (f.workspace_id, f.incident_id)
         WHERE f.workspace_id = $1
           AND ($2::text IS NULL OR f.owner_member_id = $2)
           AND ($3::text IS NULL OR f.status::text = $3)
           AND ($4::bigint IS NULL OR f.incident_id = $4)
           AND ($5::bigint IS NULL OR f.id < $5)
         ORDER BY f.id DESC
         LIMIT $6 OFFSET $7"
    )))
    .bind(workspace_id)
    .bind(owner)
    .bind(status_str)
    .bind(incident_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|r| r.id.to_string())
    } else {
        None
    };

    let follow_ups = rows.into_iter().map(IncidentFollowUp::from).collect();
    Ok((follow_ups, total, next_before))
}

pub async fn load_follow_up(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    follow_up_id: i64,
) -> Result<IncidentFollowUp, AppError> {
    let fu_owner_sql = person_json("f.workspace_id", "f.owner_member_id");
    let fu_completed_by_sql = person_json("f.workspace_id", "f.completed_by_member_id");
    let fu_created_by_sql = person_json("f.workspace_id", "f.created_by_member_id");
    let fu_owner_active_sql = format!(
        "EXISTS (SELECT 1 FROM workspace_members owner WHERE owner.workspace_id = f.workspace_id AND owner.member_id = f.owner_member_id AND {})",
        ANY_INTERNAL_MEMBER.member_sql("owner")
    );
    let row = sqlx::query_as::<_, FollowUpRow>(sqlx::AssertSqlSafe(format!(
        "SELECT f.id, f.incident_id, i.reference AS incident_reference, i.title AS incident_title,
                f.title, f.owner_member_id, {fu_owner_sql} AS owner,
                {fu_owner_active_sql} AS owner_active, f.due_on,
                COALESCE(f.status = 'open' AND f.due_on < {TODAY_UTC}, false) AS overdue,
                f.status, f.completed_at, {fu_completed_by_sql} AS completed_by,
                f.completion_note, f.created_at, {fu_created_by_sql} AS created_by
         FROM incident_follow_ups f
         JOIN incidents i ON (i.workspace_id, i.id) = (f.workspace_id, f.incident_id)
         WHERE f.workspace_id = $1 AND f.incident_id = $2 AND f.id = $3"
    )))
    .bind(workspace_id)
    .bind(incident_id)
    .bind(follow_up_id)
    .fetch_optional(conn)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(IncidentFollowUp::from(row))
}

#[derive(FromRow)]
struct ActivityRow {
    id: i64,
    kind: String,
    recorded_at: DateTime<Utc>,
    member_id: String,
    #[sqlx(json)]
    member: PersonRef,
    audit_engagement_id: Option<String>,
    audit_engagement_title: Option<String>,
}

pub async fn list_activity(
    conn: &mut PgConnection,
    member: &Member,
    reader: Reader,
    incident_id: i64,
    before: Option<i64>,
) -> Result<(Vec<IncidentActivityEvent>, Option<String>), AppError> {
    let member_sql = person_json("a.workspace_id", "a.member_id");
    let reviewer_filter = if reader == Reader::Reviewer {
        format!(
            "AND (a.audit_engagement_id IS NULL OR EXISTS (
                SELECT 1 FROM audit_engagements engagement
                JOIN audit_engagement_reviewers r
                  ON (r.workspace_id, r.engagement_id) = (engagement.workspace_id, engagement.id)
                WHERE (engagement.workspace_id, engagement.id) = (a.workspace_id, a.audit_engagement_id)
                  AND {open} AND r.member_id = $5 AND r.removed_at IS NULL
            ))",
            open = team_open!(engagement),
        )
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT a.id, a.kind, a.occurred_at AS recorded_at, a.member_id, {member_sql} AS member,
                a.audit_engagement_id, e.title AS audit_engagement_title
         FROM access_events a
         LEFT JOIN audit_engagements e
           ON (e.workspace_id, e.id) = (a.workspace_id, a.audit_engagement_id)
         WHERE a.workspace_id = $1 AND a.incident_id = $2
           AND ($3::bigint IS NULL OR a.id < $3)
           {reviewer_filter}
         ORDER BY a.id DESC
         LIMIT $4"
    );
    let query = sqlx::query_as::<_, ActivityRow>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64);
    let mut rows = if reader == Reader::Reviewer {
        query.bind(&member.member_id).fetch_all(conn).await
    } else {
        query.fetch_all(conn).await
    }
    .map_err(errors::database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|r| r.id.to_string())
    } else {
        None
    };

    let events = rows
        .into_iter()
        .map(|row| IncidentActivityEvent {
            id: row.id.to_string(),
            kind: row.kind,
            recorded_at: row.recorded_at,
            member_id: row.member_id,
            member: row.member,
            audit_engagement_id: row.audit_engagement_id,
            audit_engagement_title: row.audit_engagement_title,
        })
        .collect();
    Ok((events, next_before))
}

/// Helper for parsing a single optional `IncidentFollowUpStatus` query parameter.
pub fn parse_follow_up_status(
    raw: Option<&str>,
) -> Result<Option<IncidentFollowUpStatus>, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("open") => Ok(Some(IncidentFollowUpStatus::Open)),
        Some("completed") => Ok(Some(IncidentFollowUpStatus::Completed)),
        Some(_) => Err(invalid()),
    }
}

/// Who owns the incident now.
pub async fn owner_of(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<String, AppError> {
    sqlx::query_scalar("SELECT owner_member_id FROM incidents WHERE workspace_id = $1 AND id = $2")
        .bind(workspace)
        .bind(id)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Writes on the timeline that somebody else answers for the incident now, and tells them. An exercise is approved by
/// someone other than its owner, so its record shows when it was handed over and by whom.
pub async fn owner_changed(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    previous: &str,
    now: DateTime<Utc>,
    request_id: &str,
    digest: &[u8],
) -> Result<(), AppError> {
    if owner_of(connection, &member.workspace_id, id).await? == previous {
        return Ok(());
    }
    append_system_timeline_entry(
        connection,
        &member.workspace_id,
        id,
        &member.member_id,
        now,
        TimelineEntryKind::Note,
        None,
        "Owner changed",
        if previous == member.member_id {
            "The previous owner handed it over."
        } else {
            "Someone other than the previous owner changed it."
        },
        "owner",
        request_id,
        digest,
    )
    .await?;
    tell_owner(connection, member, id, Some(previous)).await
}

/// Tells the member who became the owner of the incident, unless `previous` names them already.
pub async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    previous: Option<&str>,
) -> Result<(), AppError> {
    let (title, owner): (String, String) = sqlx::query_as(
        "SELECT title, owner_member_id FROM incidents WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if previous == Some(owner.as_str()) {
        return Ok(());
    }
    notices::became_owner(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "incident",
            id: &id.to_string(),
            title: &title,
            link: &format!("/incidents/{id}"),
        },
        &owner,
        MANAGE_PROGRAM,
    )
    .await
    .map_err(errors::database_unavailable)
}
