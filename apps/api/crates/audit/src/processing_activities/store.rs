//! PostgreSQL queries and transactional mutations for processing activities, revisions, reviews,
//! DPIA screening & records, saved deterministic exports, and engagement export selections.

use axum::http::StatusCode;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json as DbJson};

use super::{
    DPIA_APPROVERS,
    approvals::{self, ApprovalKind},
    assessments,
    export::{AsOfCutoff, ExportActivityRow, RenderedExport, render_export},
    normalize_ids, normalize_string_list, optional_text, payload_digest, required_name,
    types::{
        ChangeActivityOwner, ChangeActivityReviewInterval, ChangeActivityStatus,
        CreateProcessingActivity, CreateProcessingActivityExport, DpiaRecord, DpiaScreening,
        DpiaScreeningAnswers, DpiaScreeningOutcome, DpiaStatus, EngagementProcessingExport,
        LinkedControlRef, LinkedScopeRef, LinkedVendorRef, ListActivitiesQuery, ProcessingActivity,
        ProcessingActivityChange, ProcessingActivityExportSummary, ProcessingActivityRole,
        ProcessingActivityStatus, ProcessingActivityStatusFilter, ProcessingExportFormat,
        ProcessingLegalBasis, ProcessingRegisterSummary, ProcessingReviewState,
        RecordActivityReview, RecordDpia, RecordDpiaScreening, ReviseProcessingActivity,
    },
    validate_review_interval,
};
use crate::{
    AppError, ErrorCode,
    access::{self, Member, Role},
    audit_engagement::team_open,
    control_register::{PAGE_SIZE, TODAY_UTC, policies::CONTENT_MAX},
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found, unprocessable},
    limits::{TEXT_MAX, TITLE_MAX},
    people::{self, PersonRef, person_json, profile_display_name_sql},
    route_guard, valid_id,
    validation::{page_start, positive_id, text},
};
use open_compliance_core::csv_export::CsvSeparator;

/// Scope predicate shared with `audit_engagement.rs`: operators see every workspace engagement;
/// reviewers see only open, released, non-revoked, non-completed engagements in their access
/// window where they are an active reviewer.
const ENGAGEMENT_SCOPE: &str = concat!(
    "e.workspace_id = $1 AND ($2 OR (",
    team_open!(e),
    " AND EXISTS (
    SELECT 1 FROM audit_engagement_reviewers r
    WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id AND r.member_id = $3
      AND r.removed_at IS NULL
)))"
);

/// Normalized field set stored in a processing activity revision row and its link tables.
#[derive(Clone, Serialize)]
struct NormalizedRevision {
    name: String,
    purpose: String,
    processing_role: ProcessingActivityRole,
    status: ProcessingActivityStatus,
    legal_basis: Option<ProcessingLegalBasis>,
    legal_basis_notes: Option<String>,
    controller_details: Option<String>,
    categories_of_data_subjects: Vec<String>,
    categories_of_personal_data: Vec<String>,
    special_categories: bool,
    large_scale: bool,
    recipients: Vec<String>,
    third_country_transfers: Option<String>,
    transfer_safeguard: Option<String>,
    retention_period: Option<String>,
    owner_member_id: String,
    review_interval_days: i32,
    last_reviewed_on: Option<NaiveDate>,
    last_reviewed_at: Option<DateTime<Utc>>,
    review_note: Option<String>,
    vendor_ids: Vec<i64>,
    control_ids: Vec<i64>,
    scope_ids: Vec<i64>,
}

/// Internal row representing an activity's current head revision before creating revision N+1.
#[derive(FromRow)]
struct CurrentHeadRow {
    revision: i32,
    name: String,
    purpose: String,
    #[sqlx(rename = "role")]
    processing_role: ProcessingActivityRole,
    status: ProcessingActivityStatus,
    legal_basis: Option<ProcessingLegalBasis>,
    legal_basis_notes: Option<String>,
    controller_details: Option<String>,
    categories_of_data_subjects: Vec<String>,
    categories_of_personal_data: Vec<String>,
    special_categories: bool,
    large_scale: bool,
    recipients: Vec<String>,
    third_country_transfers: Option<String>,
    transfer_safeguard: Option<String>,
    retention_period: Option<String>,
    owner_member_id: String,
    review_interval_days: i32,
    last_reviewed_on: Option<NaiveDate>,
    last_reviewed_at: Option<DateTime<Utc>>,
    review_note: Option<String>,
    revised_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ExportSourceRow {
    id: String,
    revision: i32,
    name: String,
    purpose: String,
    #[sqlx(rename = "role")]
    processing_role: ProcessingActivityRole,
    legal_basis: Option<ProcessingLegalBasis>,
    legal_basis_notes: Option<String>,
    controller_details: Option<String>,
    categories_of_data_subjects: Vec<String>,
    categories_of_personal_data: Vec<String>,
    special_categories: bool,
    large_scale: bool,
    recipients: Vec<String>,
    #[sqlx(json)]
    processors: Vec<LinkedVendorRef>,
    third_country_transfers: Option<String>,
    transfer_safeguard: Option<String>,
    retention_period: Option<String>,
    #[sqlx(json)]
    security_measures: Vec<LinkedControlRef>,
    #[sqlx(json)]
    systems: Vec<LinkedScopeRef>,
    owner_member_id: String,
    owner_display_name: String,
    review_interval_days: i32,
    last_reviewed_on: Option<NaiveDate>,
    #[sqlx(try_from = "String")]
    dpia_status: DpiaStatus,
    revised_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct EngagementExportRow {
    engagement_id: String,
    export_id: String,
    #[sqlx(rename = "role")]
    processing_role: ProcessingActivityRole,
    article: String,
    format: ProcessingExportFormat,
    as_of: Option<String>,
    state_revised_at: Option<DateTime<Utc>>,
    activity_count: i32,
    content_digest: String,
    byte_size: i64,
    created_by_member_id: String,
    #[sqlx(json)]
    created_by: PersonRef,
    created_at: DateTime<Utc>,
    selected_by_member_id: String,
    #[sqlx(json)]
    selected_by: PersonRef,
    selected_at: DateTime<Utc>,
}

impl From<EngagementExportRow> for EngagementProcessingExport {
    fn from(row: EngagementExportRow) -> Self {
        Self {
            engagement_id: row.engagement_id,
            export: ProcessingActivityExportSummary {
                id: row.export_id,
                processing_role: row.processing_role,
                article: row.article,
                format: row.format,
                as_of: row.as_of,
                state_revised_at: row.state_revised_at,
                activity_count: row.activity_count,
                content_digest: row.content_digest,
                byte_size: row.byte_size,
                created_by_member_id: row.created_by_member_id,
                created_by: row.created_by,
                created_at: row.created_at,
            },
            selected_by_member_id: row.selected_by_member_id,
            selected_by: row.selected_by,
            selected_at: row.selected_at,
        }
    }
}

/// SQL expression computing `next_review_due_on` for revision alias `r` and activity alias `a`.
const NEXT_REVIEW_DUE_SQL: &str = "CASE WHEN r.status = 'retired' THEN NULL
     ELSE (COALESCE(r.last_reviewed_on, (a.created_at AT TIME ZONE 'UTC')::date) + r.review_interval_days)
END";

/// SQL expression computing `review_state` with due-soon window placeholder `due_param`.
fn review_state_sql(due_param: &str) -> String {
    format!(
        "CASE WHEN r.status = 'retired' THEN 'not_scheduled'
              WHEN ({NEXT_REVIEW_DUE_SQL}) < {TODAY_UTC} THEN 'overdue'
              WHEN {due_param}::int IS NOT NULL AND ({NEXT_REVIEW_DUE_SQL}) <= {TODAY_UTC} + {due_param}::int THEN 'due_soon'
              ELSE 'upcoming'
         END"
    )
}

/// SQL expression computing `dpia_status` given latest screening `ls` and latest DPIA `ld`.
/// Only an approved DPIA (`approved` or `approved_with_measures`) clears `required` to `completed`.
const DPIA_STATUS_SQL: &str = "CASE
    WHEN ls.id IS NULL THEN 'unscreened'
    WHEN ls.outcome = 'not_required'
         AND r.special_categories AND r.large_scale
         AND (ls.reason IS NULL OR ls.approver_member_id IS NULL) THEN 'unscreened'
    WHEN ls.outcome = 'not_required' THEN 'not_required'
    WHEN ld.id IS NOT NULL AND ld.decision IN ('approved', 'approved_with_measures') THEN 'completed'
    ELSE 'required'
END";

/// SQL expression computing `dpia_screening_stale`.
const DPIA_STALE_SQL: &str = "(ls.id IS NOT NULL
    AND ls.outcome = 'not_required'
    AND r.special_categories AND r.large_scale
    AND (ls.reason IS NULL OR ls.approver_member_id IS NULL))";

/// Lateral joins for latest DPIA screening in effect (`ls`; one that waits for its approver changes nothing yet) and latest signed DPIA record for that screening (`ld`).
const DPIA_JOINS_SQL: &str = "LEFT JOIN LATERAL (
    SELECT s.id, s.outcome, s.reason, s.approver_member_id
    FROM processing_activity_dpia_screenings s
    WHERE (s.workspace_id, s.activity_id) = (a.workspace_id, a.id) AND NOT s.awaiting_approval
    ORDER BY s.id DESC LIMIT 1
) ls ON TRUE
LEFT JOIN LATERAL (
    SELECT d.id, d.decision
    FROM processing_activity_dpias d
    WHERE (d.workspace_id, d.activity_id) = (a.workspace_id, a.id)
      AND d.screening_id = ls.id
      AND d.decision IS NOT NULL
    ORDER BY d.version DESC LIMIT 1
) ld ON TRUE";

/// Full SELECT field list for `ProcessingActivity` over `processing_activities a`,
/// `processing_activity_revisions r`, and [`DPIA_JOINS_SQL`].
fn activity_select_fields(due_param: &str) -> String {
    let review_state = review_state_sql(due_param);
    format!(
        "r.activity_id::text AS id, r.revision, r.change, r.name, r.purpose, r.role, r.status,
         r.legal_basis, r.legal_basis_notes, r.controller_details,
         r.categories_of_data_subjects, r.categories_of_personal_data,
         r.special_categories, r.large_scale, r.recipients,
         COALESCE((
             SELECT jsonb_agg(jsonb_build_object('id', v.vendor_id::text, 'name', v.name, 'country', v.country)
                              ORDER BY v.vendor_id)
             FROM processing_activity_revision_vendors link
             JOIN vendor_current v ON (v.workspace_id, v.vendor_id) = (link.workspace_id, link.vendor_id)
             WHERE (link.workspace_id, link.activity_id, link.revision) = (r.workspace_id, r.activity_id, r.revision)
         ), '[]'::jsonb) AS processors,
         r.third_country_transfers, r.transfer_safeguard, r.retention_period,
         COALESCE((
             SELECT jsonb_agg(jsonb_build_object('id', c.id::text, 'title', COALESCE(cr.definition->>'title', c.title))
                              ORDER BY c.id)
             FROM processing_activity_revision_controls link
             JOIN program_controls c ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
             LEFT JOIN LATERAL (
                 SELECT definition FROM program_control_revisions
                 WHERE (workspace_id, control_id) = (c.workspace_id, c.id)
                 ORDER BY revision DESC LIMIT 1
             ) cr ON TRUE
             WHERE (link.workspace_id, link.activity_id, link.revision) = (r.workspace_id, r.activity_id, r.revision)
         ), '[]'::jsonb) AS security_measures,
         COALESCE((
             SELECT jsonb_agg(jsonb_build_object('id', s.id::text, 'kind', s.kind::text, 'name', s.name)
                              ORDER BY s.id)
             FROM processing_activity_revision_scope_entries link
             JOIN program_scope_current_entries s ON (s.workspace_id, s.id) = (link.workspace_id, link.scope_entry_id)
             WHERE (link.workspace_id, link.activity_id, link.revision) = (r.workspace_id, r.activity_id, r.revision)
         ), '[]'::jsonb) AS systems,
         r.owner_member_id,
         EXISTS (
             SELECT 1 FROM workspace_members owner
             WHERE owner.workspace_id = r.workspace_id AND owner.member_id = r.owner_member_id
               AND owner.role = 'operator'
         ) AS owner_active,
         {owner} AS owner,
         r.review_interval_days, r.last_reviewed_on, r.last_reviewed_at, r.review_note,
         ({NEXT_REVIEW_DUE_SQL}) AS next_review_due_on,
         ({review_state}) AS review_state,
         (r.status = 'active' AND ({NEXT_REVIEW_DUE_SQL}) < {TODAY_UTC}) AS overdue,
         ({DPIA_STATUS_SQL}) AS dpia_status,
         ({DPIA_STALE_SQL}) AS dpia_screening_stale,
         a.created_by_member_id, {created_by} AS created_by, a.created_at,
         r.revised_by_member_id, {revised_by} AS revised_by, r.revised_at",
        owner = person_json("r.workspace_id", "r.owner_member_id"),
        created_by = person_json("a.workspace_id", "a.created_by_member_id"),
        revised_by = person_json("r.workspace_id", "r.revised_by_member_id"),
    )
}

fn screening_select_fields() -> String {
    format!(
        "s.id::text AS id, s.activity_id::text AS activity_id, s.activity_revision,
         s.answers, s.outcome, s.reason, s.approver_member_id,
         {approver} AS approver, s.single_operator,
         s.awaiting_approval,
         {submitted_by} AS submitted_by, s.submitted_at, s.screened_by_member_id, {screened_by} AS screened_by, s.screened_at",
        approver = person_json("s.workspace_id", "s.approver_member_id"),
        submitted_by = person_json("s.workspace_id", "s.submitted_by_member_id"),
        screened_by = person_json("s.workspace_id", "s.screened_by_member_id"),
    )
}

/// The approver of a decision, or the one a waiting version names.
const DPIA_APPROVER: &str = "COALESCE(d.approver_member_id, d.assessment->>'approverId')";

fn dpia_select_fields() -> String {
    format!(
        "d.id::text AS id, d.activity_id::text AS activity_id, d.version,
         d.screening_id::text AS screening_id, d.description, d.necessity_and_proportionality,
         COALESCE((
             SELECT jsonb_agg(jsonb_build_object('id', r.id::text, 'title', snap.title) ORDER BY r.id)
             FROM processing_activity_dpia_risks link
             JOIN program_risks r ON (r.workspace_id, r.id) = (link.workspace_id, link.risk_id)
             JOIN LATERAL (
                 SELECT title FROM program_risk_snapshots
                 WHERE (workspace_id, risk_id) = (r.workspace_id, r.id)
                 ORDER BY revision DESC LIMIT 1
             ) snap ON TRUE
             WHERE (link.workspace_id, link.dpia_id) = (d.workspace_id, d.id)
         ), '[]'::jsonb) AS risks,
         d.measures, d.residual_risk, d.dpo_advice,
         COALESCE(d.decision, (d.assessment->>'outcome')::dpia_decision) AS decision,
         {DPIA_APPROVER} AS approver_member_id,
         {approver} AS approver, d.single_operator,
         d.awaiting_approval,
         {submitted_by} AS submitted_by, d.submitted_at, d.decided_at, d.recorded_by_member_id,
         {recorded_by} AS recorded_by, d.recorded_at",
        approver = person_json("d.workspace_id", DPIA_APPROVER),
        submitted_by = person_json("d.workspace_id", "d.submitted_by_member_id"),
        recorded_by = person_json("d.workspace_id", "d.recorded_by_member_id"),
    )
}

fn export_summary_fields() -> String {
    format!(
        "e.id::text AS id, e.role,
         CASE WHEN e.role = 'controller' THEN 'GDPR Art. 30(1)' ELSE 'GDPR Art. 30(2)' END AS article,
         e.format, e.as_of, e.state_revised_at, e.activity_count, e.content_digest,
         octet_length(e.content_bytes)::bigint AS byte_size,
         e.created_by_member_id, {created_by} AS created_by, e.created_at",
        created_by = person_json("e.workspace_id", "e.created_by_member_id"),
    )
}

pub(super) async fn record_event(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    kind: &str,
    engagement_id: Option<&str>,
    item_id: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(kind)
    .bind(engagement_id)
    .bind(item_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

fn valid_calendar_day(day: NaiveDate) -> Result<NaiveDate, AppError> {
    if (1..=9999).contains(&day.year()) {
        Ok(day)
    } else {
        Err(invalid())
    }
}

pub(super) async fn require_linked_records(
    connection: &mut PgConnection,
    workspace_id: &str,
    owner_member_id: &str,
    vendor_ids: &[i64],
    control_ids: &[i64],
    scope_ids: &[i64],
) -> Result<(), AppError> {
    access::require_workspace_role(connection, workspace_id, owner_member_id, Role::Operator)
        .await?;
    if !vendor_ids.is_empty() {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (
                 SELECT 1 FROM vendors WHERE workspace_id = $1 AND id = ANY($2) FOR SHARE
             ) found",
        )
        .bind(workspace_id)
        .bind(vendor_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != vendor_ids.len() as i64 {
            return Err(not_found());
        }
    }
    if !control_ids.is_empty() {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (
                 SELECT 1 FROM program_controls WHERE workspace_id = $1 AND id = ANY($2) FOR SHARE
             ) found",
        )
        .bind(workspace_id)
        .bind(control_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != control_ids.len() as i64 {
            return Err(not_found());
        }
    }
    if !scope_ids.is_empty() {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (
                 SELECT 1 FROM program_scope_entries WHERE workspace_id = $1 AND id = ANY($2) FOR SHARE
             ) found",
        )
        .bind(workspace_id)
        .bind(scope_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if count != scope_ids.len() as i64 {
            return Err(not_found());
        }
    }
    Ok(())
}

pub(super) async fn require_risks(
    connection: &mut PgConnection,
    workspace_id: &str,
    risk_ids: &[i64],
) -> Result<(), AppError> {
    if risk_ids.is_empty() {
        return Ok(());
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (
             SELECT 1 FROM program_risks WHERE workspace_id = $1 AND id = ANY($2) FOR SHARE
         ) found",
    )
    .bind(workspace_id)
    .bind(risk_ids)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if count != risk_ids.len() as i64 {
        return Err(not_found());
    }
    Ok(())
}

pub(super) async fn lock_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    for_update: bool,
) -> Result<(), AppError> {
    let lock = if for_update {
        "FOR UPDATE"
    } else {
        "FOR SHARE"
    };
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT true FROM processing_activities WHERE workspace_id = $1 AND id = $2 {lock}"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn load_current_head(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
) -> Result<(CurrentHeadRow, Vec<i64>, Vec<i64>, Vec<i64>), AppError> {
    let head = sqlx::query_as::<_, CurrentHeadRow>(
        "SELECT revision, name, purpose, role, status, legal_basis, legal_basis_notes,
                controller_details, categories_of_data_subjects, categories_of_personal_data,
                special_categories, large_scale, recipients, third_country_transfers,
                transfer_safeguard, retention_period, owner_member_id, review_interval_days,
                last_reviewed_on, last_reviewed_at, review_note, revised_at
         FROM processing_activity_revisions
         WHERE workspace_id = $1 AND activity_id = $2
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(workspace_id)
    .bind(activity_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let vendor_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT vendor_id FROM processing_activity_revision_vendors
         WHERE workspace_id = $1 AND activity_id = $2 AND revision = $3 ORDER BY vendor_id",
    )
    .bind(workspace_id)
    .bind(activity_id)
    .bind(head.revision)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let control_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT control_id FROM processing_activity_revision_controls
         WHERE workspace_id = $1 AND activity_id = $2 AND revision = $3 ORDER BY control_id",
    )
    .bind(workspace_id)
    .bind(activity_id)
    .bind(head.revision)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let scope_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT scope_entry_id FROM processing_activity_revision_scope_entries
         WHERE workspace_id = $1 AND activity_id = $2 AND revision = $3 ORDER BY scope_entry_id",
    )
    .bind(workspace_id)
    .bind(activity_id)
    .bind(head.revision)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((head, vendor_ids, control_ids, scope_ids))
}

#[allow(clippy::too_many_arguments)]
async fn insert_revision(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    revision: i32,
    change: ProcessingActivityChange,
    data: &NormalizedRevision,
    revised_by: &str,
    request_id: &str,
    digest: &[u8; 32],
    previous_revised_at: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO processing_activity_revisions (
             workspace_id, activity_id, revision, change, name, purpose, role, status,
             legal_basis, legal_basis_notes, controller_details,
             categories_of_data_subjects, categories_of_personal_data,
             special_categories, large_scale, recipients,
             third_country_transfers, transfer_safeguard, retention_period,
             owner_member_id, review_interval_days, last_reviewed_on, last_reviewed_at, review_note,
             revised_by_member_id, revised_at, request_id, request_digest
         ) VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8,
             $9, $10, $11,
             $12, $13,
             $14, $15, $16,
             $17, $18, $19,
             $20, $21, $22, $23, $24,
             $25,
             CASE WHEN $28::timestamptz IS NULL THEN statement_timestamp()
                  ELSE GREATEST(statement_timestamp(), $28 + interval '1 microsecond') END,
             $26, $27
         )",
    )
    .bind(workspace_id)
    .bind(activity_id)
    .bind(revision)
    .bind(change)
    .bind(&data.name)
    .bind(&data.purpose)
    .bind(data.processing_role)
    .bind(data.status)
    .bind(data.legal_basis)
    .bind(&data.legal_basis_notes)
    .bind(&data.controller_details)
    .bind(&data.categories_of_data_subjects)
    .bind(&data.categories_of_personal_data)
    .bind(data.special_categories)
    .bind(data.large_scale)
    .bind(&data.recipients)
    .bind(&data.third_country_transfers)
    .bind(&data.transfer_safeguard)
    .bind(&data.retention_period)
    .bind(&data.owner_member_id)
    .bind(data.review_interval_days)
    .bind(data.last_reviewed_on)
    .bind(data.last_reviewed_at)
    .bind(&data.review_note)
    .bind(revised_by)
    .bind(request_id)
    .bind(digest.as_slice())
    .bind(previous_revised_at)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if !data.vendor_ids.is_empty() {
        sqlx::query(
            "INSERT INTO processing_activity_revision_vendors (workspace_id, activity_id, revision, vendor_id)
             SELECT $1, $2, $3, vendor_id FROM unnest($4::bigint[]) vendor_id",
        )
        .bind(workspace_id)
        .bind(activity_id)
        .bind(revision)
        .bind(&data.vendor_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    if !data.control_ids.is_empty() {
        sqlx::query(
            "INSERT INTO processing_activity_revision_controls (workspace_id, activity_id, revision, control_id)
             SELECT $1, $2, $3, control_id FROM unnest($4::bigint[]) control_id",
        )
        .bind(workspace_id)
        .bind(activity_id)
        .bind(revision)
        .bind(&data.control_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    if !data.scope_ids.is_empty() {
        sqlx::query(
            "INSERT INTO processing_activity_revision_scope_entries (workspace_id, activity_id, revision, scope_entry_id)
             SELECT $1, $2, $3, scope_id FROM unnest($4::bigint[]) scope_id",
        )
        .bind(workspace_id)
        .bind(activity_id)
        .bind(revision)
        .bind(&data.scope_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

/// Reads a specific revision (or latest when `revision` is `None`) of an activity in the workspace.
pub async fn read_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    revision: Option<i32>,
    due_soon_days: Option<i32>,
) -> Result<ProcessingActivity, AppError> {
    let fields = activity_select_fields("$4");
    sqlx::query_as::<_, ProcessingActivity>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activities a
         JOIN processing_activity_revisions r
           ON (r.workspace_id, r.activity_id) = (a.workspace_id, a.id)
         {DPIA_JOINS_SQL}
         WHERE a.workspace_id = $1 AND a.id = $2
           AND ($3::int IS NULL OR r.revision = $3)
         ORDER BY r.revision DESC LIMIT 1"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .bind(revision)
    .bind(due_soon_days)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// Computes the workspace summary over all active processing activities (serves IAN-95 readiness).
pub async fn register_summary(
    connection: &mut PgConnection,
    workspace_id: &str,
    due_soon_days: Option<i32>,
) -> Result<ProcessingRegisterSummary, AppError> {
    let review_state = review_state_sql("$2");
    sqlx::query_as::<_, ProcessingRegisterSummary>(sqlx::AssertSqlSafe(format!(
        "WITH active_rows AS (
             SELECT r.role, r.legal_basis, r.retention_period, r.last_reviewed_on,
                    ({review_state}) AS review_state,
                    ({DPIA_STATUS_SQL}) AS dpia_status
             FROM processing_activities a
             JOIN processing_activity_current r
               ON (r.workspace_id, r.activity_id) = (a.workspace_id, a.id)
             {DPIA_JOINS_SQL}
             WHERE a.workspace_id = $1 AND r.status = 'active'
         )
         SELECT
             count(*) AS total_active,
             count(*) FILTER (WHERE role = 'controller') AS controller_count,
             count(*) FILTER (WHERE role = 'processor') AS processor_count,
             count(*) FILTER (WHERE role = 'controller' AND legal_basis IS NULL) AS without_legal_basis,
             count(*) FILTER (WHERE role = 'controller' AND retention_period IS NULL) AS without_retention,
             count(*) FILTER (WHERE review_state = 'overdue') AS overdue_review,
             count(*) FILTER (WHERE review_state = 'due_soon') AS due_soon_review,
             count(*) FILTER (WHERE last_reviewed_on IS NULL) AS never_reviewed,
             count(*) FILTER (WHERE dpia_status = 'required') AS dpia_required_pending,
             count(*) FILTER (WHERE dpia_status = 'completed') AS dpia_completed,
             (count(*) > 0
              AND count(*) FILTER (WHERE review_state = 'overdue') = 0
              AND count(*) FILTER (WHERE last_reviewed_on IS NULL) = 0)
                 AS all_active_reviewed_within_interval
         FROM active_rows"
    )))
    .bind(workspace_id)
    .bind(due_soon_days)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Lists processing activities with filtering, search, cursor paging, and summary counts.
pub async fn list_activities(
    connection: &mut PgConnection,
    workspace_id: &str,
    query: &ListActivitiesQuery,
    due_soon_days: Option<i32>,
) -> Result<
    (
        ProcessingRegisterSummary,
        Vec<ProcessingActivity>,
        Option<String>,
    ),
    AppError,
> {
    let (before, offset) = page_start(query.before.as_deref(), query.page.as_deref())?;
    let summary = register_summary(&mut *connection, workspace_id, due_soon_days).await?;
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.chars().count() > TITLE_MAX || value.contains('\0')) {
        return Err(invalid());
    }
    let status_filter = query.status.unwrap_or_default();
    let status_val = match status_filter {
        ProcessingActivityStatusFilter::Active => Some(ProcessingActivityStatus::Active),
        ProcessingActivityStatusFilter::Retired => Some(ProcessingActivityStatus::Retired),
        ProcessingActivityStatusFilter::All => None,
    };
    let fields = activity_select_fields("$2");
    let review_state = review_state_sql("$2");
    let mut rows = sqlx::query_as::<_, ProcessingActivity>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activities a
         JOIN processing_activity_current r
           ON (r.workspace_id, r.activity_id) = (a.workspace_id, a.id)
         {DPIA_JOINS_SQL}
         WHERE a.workspace_id = $1
           AND ($3::bigint IS NULL OR a.id < $3)
           AND ($4::processing_activity_role IS NULL OR r.role = $4)
           AND ($5::processing_activity_status IS NULL OR r.status = $5)
           AND ($6::text IS NULL OR ({review_state}) = $6)
           AND ($7::text IS NULL OR ({DPIA_STATUS_SQL}) = $7)
           AND ($8::boolean IS NOT TRUE OR (r.role = 'controller' AND r.legal_basis IS NULL))
           AND ($9::boolean IS NOT TRUE OR (r.role = 'controller' AND r.retention_period IS NULL))
           AND ($10::text IS NULL
                OR strpos(lower(r.name), lower($10)) > 0
                OR strpos(lower(r.purpose), lower($10)) > 0
                OR (r.controller_details IS NOT NULL AND strpos(lower(r.controller_details), lower($10)) > 0))
         ORDER BY a.id DESC LIMIT $11 OFFSET $12"
    )))
    .bind(workspace_id)
    .bind(due_soon_days)
    .bind(before)
    .bind(query.processing_role)
    .bind(status_val)
    .bind(query.review_state.map(ProcessingReviewState::as_str))
    .bind(query.dpia_status.map(DpiaStatus::as_str))
    .bind(query.missing_legal_basis)
    .bind(query.missing_retention)
    .bind(search)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(offset)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };
    Ok((summary, rows, next_before))
}

/// Creates a processing activity (revision 1), idempotent per `(workspace, member, requestId)`.
pub async fn create_activity(
    connection: &mut PgConnection,
    member: &Member,
    input: &CreateProcessingActivity,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let name = required_name(&input.name, TITLE_MAX)?;
    let purpose = text(&input.purpose, TEXT_MAX)?;
    let legal_basis_notes = optional_text(input.legal_basis_notes.as_deref(), TEXT_MAX)?;
    let controller_details = optional_text(input.controller_details.as_deref(), TEXT_MAX)?;
    let categories_of_data_subjects = normalize_string_list(&input.categories_of_data_subjects)?;
    let categories_of_personal_data = normalize_string_list(&input.categories_of_personal_data)?;
    let recipients = normalize_string_list(&input.recipients)?;
    let third_country_transfers =
        optional_text(input.third_country_transfers.as_deref(), TEXT_MAX)?;
    let transfer_safeguard = optional_text(input.transfer_safeguard.as_deref(), TEXT_MAX)?;
    if transfer_safeguard.is_some() && third_country_transfers.is_none() {
        return Err(invalid_code(ErrorCode::TransferSafeguardRequiresTransfers));
    }
    let retention_period = optional_text(input.retention_period.as_deref(), TEXT_MAX)?;
    let vendor_ids = normalize_ids(&input.processor_vendor_ids)?;
    let control_ids = normalize_ids(&input.security_control_ids)?;
    let scope_ids = normalize_ids(&input.system_scope_entry_ids)?;
    let review_interval_days = validate_review_interval(input.review_interval_days)?;
    let today = today_utc(&mut *connection).await?;
    let last_reviewed_on = match input.last_reviewed_on {
        Some(day) => {
            let day = valid_calendar_day(day)?;
            if day > today {
                return Err(invalid_code(ErrorCode::ReviewedOnInFuture));
            }
            Some(day)
        }
        None => None,
    };

    let normalized = NormalizedRevision {
        name,
        purpose,
        processing_role: input.processing_role,
        status: ProcessingActivityStatus::Active,
        legal_basis: input.legal_basis,
        legal_basis_notes,
        controller_details,
        categories_of_data_subjects,
        categories_of_personal_data,
        special_categories: input.special_categories,
        large_scale: input.large_scale,
        recipients,
        third_country_transfers,
        transfer_safeguard,
        retention_period,
        owner_member_id: input.owner_member_id.clone(),
        review_interval_days,
        last_reviewed_on,
        last_reviewed_at: None,
        review_note: None,
        vendor_ids,
        control_ids,
        scope_ids,
    };
    let digest = payload_digest(&normalized)?;

    if let Some((existing_id, stored_digest)) = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT a.id, r.request_digest
         FROM processing_activities a
         JOIN processing_activity_revisions r
           ON (r.workspace_id, r.activity_id, r.revision) = (a.workspace_id, a.id, 1)
         WHERE a.workspace_id = $1 AND a.created_by_member_id = $2 AND a.request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let activity = read_activity(
            &mut *connection,
            &member.workspace_id,
            existing_id,
            Some(1),
            due_soon_days,
        )
        .await?;
        return Ok((StatusCode::OK, activity));
    }

    require_linked_records(
        &mut *connection,
        &member.workspace_id,
        &normalized.owner_member_id,
        &normalized.vendor_ids,
        &normalized.control_ids,
        &normalized.scope_ids,
    )
    .await?;

    let created_id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO processing_activities (workspace_id, created_by_member_id, request_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let Some(activity_id) = created_id else {
        let (existing_id, stored_digest) = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT a.id, r.request_digest
             FROM processing_activities a
             JOIN processing_activity_revisions r
               ON (r.workspace_id, r.activity_id, r.revision) = (a.workspace_id, a.id, 1)
             WHERE a.workspace_id = $1 AND a.created_by_member_id = $2 AND a.request_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let activity = read_activity(
            &mut *connection,
            &member.workspace_id,
            existing_id,
            Some(1),
            due_soon_days,
        )
        .await?;
        return Ok((StatusCode::OK, activity));
    };

    insert_revision(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        1,
        ProcessingActivityChange::Created,
        &normalized,
        &member.member_id,
        &input.request_id,
        &digest,
        None,
    )
    .await?;

    let item_id = activity_id.to_string();
    record_event(
        &mut *connection,
        &member.workspace_id,
        &member.member_id,
        "processing_activity_created",
        None,
        Some(&item_id),
    )
    .await?;

    let activity = read_activity(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        Some(1),
        due_soon_days,
    )
    .await?;
    Ok((StatusCode::CREATED, activity))
}

/// Lists append-only revisions of an activity, newest first.
pub async fn list_revisions(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    before: Option<i32>,
    due_soon_days: Option<i32>,
) -> Result<(Vec<ProcessingActivity>, Option<String>), AppError> {
    lock_activity(&mut *connection, workspace_id, activity_id, false).await?;
    let fields = activity_select_fields("$4");
    let mut rows = sqlx::query_as::<_, ProcessingActivity>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activities a
         JOIN processing_activity_revisions r
           ON (r.workspace_id, r.activity_id) = (a.workspace_id, a.id)
         {DPIA_JOINS_SQL}
         WHERE a.workspace_id = $1 AND a.id = $2
           AND ($3::int IS NULL OR r.revision < $3)
         ORDER BY r.revision DESC LIMIT $5"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .bind(before)
    .bind(due_soon_days)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.revision.to_string())
    } else {
        None
    };
    Ok((rows, next_before))
}

/// Shared optimistic-concurrency revision appender used by full edit and single-fact actions.
#[allow(clippy::too_many_arguments)]
async fn append_next_revision(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    expected_revision: i32,
    request_id: &str,
    change: ProcessingActivityChange,
    next: &NormalizedRevision,
    digest: &[u8; 32],
    previous_revised_at: DateTime<Utc>,
    event_kind: &str,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    let revision = expected_revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    insert_revision(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        revision,
        change,
        next,
        &member.member_id,
        request_id,
        digest,
        Some(previous_revised_at),
    )
    .await?;

    let item_id = activity_id.to_string();
    record_event(
        &mut *connection,
        &member.workspace_id,
        &member.member_id,
        event_kind,
        None,
        Some(&item_id),
    )
    .await?;

    let saved = read_activity(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        Some(revision),
        due_soon_days,
    )
    .await?;
    Ok((StatusCode::CREATED, saved))
}

/// Checks if a revision write request ID was already saved by `member` on `activity_id`.
async fn replayed_revision(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    expected_revision: i32,
    request_id: &str,
    digest: &[u8; 32],
    due_soon_days: Option<i32>,
) -> Result<Option<ProcessingActivity>, AppError> {
    let existing = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision, request_digest
         FROM processing_activity_revisions
         WHERE workspace_id = $1 AND activity_id = $2
           AND revised_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((saved_rev, stored_digest)) = existing else {
        return Ok(None);
    };
    if saved_rev - 1 != expected_revision || stored_digest.as_slice() != digest.as_slice() {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    let activity = read_activity(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        Some(saved_rev),
        due_soon_days,
    )
    .await?;
    Ok(Some(activity))
}

/// Appends a full edit revision, enforcing optimistic concurrency (`expectedRevision`).
pub async fn revise_activity(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &ReviseProcessingActivity,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    if input.expected_revision < 1 || !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let name = required_name(&input.name, TITLE_MAX)?;
    let purpose = text(&input.purpose, TEXT_MAX)?;
    let legal_basis_notes = optional_text(input.legal_basis_notes.as_deref(), TEXT_MAX)?;
    let controller_details = optional_text(input.controller_details.as_deref(), TEXT_MAX)?;
    let categories_of_data_subjects = normalize_string_list(&input.categories_of_data_subjects)?;
    let categories_of_personal_data = normalize_string_list(&input.categories_of_personal_data)?;
    let recipients = normalize_string_list(&input.recipients)?;
    let third_country_transfers =
        optional_text(input.third_country_transfers.as_deref(), TEXT_MAX)?;
    let transfer_safeguard = optional_text(input.transfer_safeguard.as_deref(), TEXT_MAX)?;
    if transfer_safeguard.is_some() && third_country_transfers.is_none() {
        return Err(invalid_code(ErrorCode::TransferSafeguardRequiresTransfers));
    }
    let retention_period = optional_text(input.retention_period.as_deref(), TEXT_MAX)?;
    let vendor_ids = normalize_ids(&input.processor_vendor_ids)?;
    let control_ids = normalize_ids(&input.security_control_ids)?;
    let scope_ids = normalize_ids(&input.system_scope_entry_ids)?;
    let review_interval_days = validate_review_interval(input.review_interval_days)?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;
    let (head, _, _, _) =
        load_current_head(&mut *connection, &member.workspace_id, activity_id).await?;
    let next_status = input.status.unwrap_or(head.status);

    let normalized = NormalizedRevision {
        name,
        purpose,
        processing_role: input.processing_role,
        status: next_status,
        legal_basis: input.legal_basis,
        legal_basis_notes,
        controller_details,
        categories_of_data_subjects,
        categories_of_personal_data,
        special_categories: input.special_categories,
        large_scale: input.large_scale,
        recipients,
        third_country_transfers,
        transfer_safeguard,
        retention_period,
        owner_member_id: input.owner_member_id.clone(),
        review_interval_days,
        last_reviewed_on: head.last_reviewed_on,
        last_reviewed_at: head.last_reviewed_at,
        review_note: head.review_note,
        vendor_ids,
        control_ids,
        scope_ids,
    };
    #[derive(Serialize)]
    struct EditDigest<'a> {
        kind: &'static str,
        expected_revision: i32,
        name: &'a str,
        purpose: &'a str,
        processing_role: ProcessingActivityRole,
        status: Option<ProcessingActivityStatus>,
        legal_basis: Option<ProcessingLegalBasis>,
        legal_basis_notes: &'a Option<String>,
        controller_details: &'a Option<String>,
        categories_of_data_subjects: &'a [String],
        categories_of_personal_data: &'a [String],
        special_categories: bool,
        large_scale: bool,
        recipients: &'a [String],
        third_country_transfers: &'a Option<String>,
        transfer_safeguard: &'a Option<String>,
        retention_period: &'a Option<String>,
        owner_member_id: &'a str,
        review_interval_days: i32,
        vendor_ids: &'a [i64],
        control_ids: &'a [i64],
        scope_ids: &'a [i64],
    }
    let digest = payload_digest(&EditDigest {
        kind: "edit",
        expected_revision: input.expected_revision,
        name: &normalized.name,
        purpose: &normalized.purpose,
        processing_role: normalized.processing_role,
        status: input.status,
        legal_basis: normalized.legal_basis,
        legal_basis_notes: &normalized.legal_basis_notes,
        controller_details: &normalized.controller_details,
        categories_of_data_subjects: &normalized.categories_of_data_subjects,
        categories_of_personal_data: &normalized.categories_of_personal_data,
        special_categories: normalized.special_categories,
        large_scale: normalized.large_scale,
        recipients: &normalized.recipients,
        third_country_transfers: &normalized.third_country_transfers,
        transfer_safeguard: &normalized.transfer_safeguard,
        retention_period: &normalized.retention_period,
        owner_member_id: &normalized.owner_member_id,
        review_interval_days: normalized.review_interval_days,
        vendor_ids: &normalized.vendor_ids,
        control_ids: &normalized.control_ids,
        scope_ids: &normalized.scope_ids,
    })?;

    if let Some(saved) = replayed_revision(
        &mut *connection,
        member,
        activity_id,
        input.expected_revision,
        &input.request_id,
        &digest,
        due_soon_days,
    )
    .await?
    {
        return Ok((StatusCode::OK, saved));
    }

    if head.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    require_linked_records(
        &mut *connection,
        &member.workspace_id,
        &normalized.owner_member_id,
        &normalized.vendor_ids,
        &normalized.control_ids,
        &normalized.scope_ids,
    )
    .await?;

    append_next_revision(
        &mut *connection,
        member,
        activity_id,
        head.revision,
        &input.request_id,
        ProcessingActivityChange::Edited,
        &normalized,
        &digest,
        head.revised_at,
        "processing_activity_revised",
        due_soon_days,
    )
    .await
}

/// Records a periodic review on an activity (appends revision with `change = 'reviewed'`).
pub async fn record_review(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &RecordActivityReview,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let note = optional_text(input.note.as_deref(), TEXT_MAX)?;
    let requested_day = input.reviewed_on.map(valid_calendar_day).transpose()?;
    let digest = payload_digest(&("review", input.expected_revision, requested_day, &note))?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;
    if let Some(saved) = replayed_revision(
        &mut *connection,
        member,
        activity_id,
        input.expected_revision,
        &input.request_id,
        &digest,
        due_soon_days,
    )
    .await?
    {
        return Ok((StatusCode::OK, saved));
    }

    let today = today_utc(&mut *connection).await?;
    let reviewed_on = match requested_day {
        Some(day) => {
            if day > today {
                return Err(invalid_code(ErrorCode::ReviewedOnInFuture));
            }
            day
        }
        None => today,
    };

    let (head, vendor_ids, control_ids, scope_ids) =
        load_current_head(&mut *connection, &member.workspace_id, activity_id).await?;
    if head.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

    let next = NormalizedRevision {
        name: head.name,
        purpose: head.purpose,
        processing_role: head.processing_role,
        status: head.status,
        legal_basis: head.legal_basis,
        legal_basis_notes: head.legal_basis_notes,
        controller_details: head.controller_details,
        categories_of_data_subjects: head.categories_of_data_subjects,
        categories_of_personal_data: head.categories_of_personal_data,
        special_categories: head.special_categories,
        large_scale: head.large_scale,
        recipients: head.recipients,
        third_country_transfers: head.third_country_transfers,
        transfer_safeguard: head.transfer_safeguard,
        retention_period: head.retention_period,
        owner_member_id: head.owner_member_id,
        review_interval_days: head.review_interval_days,
        last_reviewed_on: Some(reviewed_on),
        last_reviewed_at: Some(now),
        review_note: note,
        vendor_ids,
        control_ids,
        scope_ids,
    };

    append_next_revision(
        &mut *connection,
        member,
        activity_id,
        head.revision,
        &input.request_id,
        ProcessingActivityChange::Reviewed,
        &next,
        &digest,
        head.revised_at,
        "processing_activity_reviewed",
        due_soon_days,
    )
    .await
}

/// Changes only the owner of a processing activity (single-fact dialog).
pub async fn change_owner(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &ChangeActivityOwner,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    if input.expected_revision < 1 || !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let digest = payload_digest(&("owner", input.expected_revision, &input.owner_member_id))?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;
    if let Some(saved) = replayed_revision(
        &mut *connection,
        member,
        activity_id,
        input.expected_revision,
        &input.request_id,
        &digest,
        due_soon_days,
    )
    .await?
    {
        return Ok((StatusCode::OK, saved));
    }

    let (head, vendor_ids, control_ids, scope_ids) =
        load_current_head(&mut *connection, &member.workspace_id, activity_id).await?;
    if head.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    access::require_workspace_role(
        &mut *connection,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;

    let next = NormalizedRevision {
        name: head.name,
        purpose: head.purpose,
        processing_role: head.processing_role,
        status: head.status,
        legal_basis: head.legal_basis,
        legal_basis_notes: head.legal_basis_notes,
        controller_details: head.controller_details,
        categories_of_data_subjects: head.categories_of_data_subjects,
        categories_of_personal_data: head.categories_of_personal_data,
        special_categories: head.special_categories,
        large_scale: head.large_scale,
        recipients: head.recipients,
        third_country_transfers: head.third_country_transfers,
        transfer_safeguard: head.transfer_safeguard,
        retention_period: head.retention_period,
        owner_member_id: input.owner_member_id.clone(),
        review_interval_days: head.review_interval_days,
        last_reviewed_on: head.last_reviewed_on,
        last_reviewed_at: head.last_reviewed_at,
        review_note: head.review_note,
        vendor_ids,
        control_ids,
        scope_ids,
    };

    append_next_revision(
        &mut *connection,
        member,
        activity_id,
        head.revision,
        &input.request_id,
        ProcessingActivityChange::OwnerChanged,
        &next,
        &digest,
        head.revised_at,
        "processing_activity_revised",
        due_soon_days,
    )
    .await
}

/// Changes only the review interval (days) of a processing activity (single-fact dialog).
pub async fn change_review_interval(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &ChangeActivityReviewInterval,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let review_interval_days = validate_review_interval(input.review_interval_days)?;
    let digest = payload_digest(&(
        "review_interval",
        input.expected_revision,
        review_interval_days,
    ))?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;
    if let Some(saved) = replayed_revision(
        &mut *connection,
        member,
        activity_id,
        input.expected_revision,
        &input.request_id,
        &digest,
        due_soon_days,
    )
    .await?
    {
        return Ok((StatusCode::OK, saved));
    }

    let (head, vendor_ids, control_ids, scope_ids) =
        load_current_head(&mut *connection, &member.workspace_id, activity_id).await?;
    if head.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    let next = NormalizedRevision {
        name: head.name,
        purpose: head.purpose,
        processing_role: head.processing_role,
        status: head.status,
        legal_basis: head.legal_basis,
        legal_basis_notes: head.legal_basis_notes,
        controller_details: head.controller_details,
        categories_of_data_subjects: head.categories_of_data_subjects,
        categories_of_personal_data: head.categories_of_personal_data,
        special_categories: head.special_categories,
        large_scale: head.large_scale,
        recipients: head.recipients,
        third_country_transfers: head.third_country_transfers,
        transfer_safeguard: head.transfer_safeguard,
        retention_period: head.retention_period,
        owner_member_id: head.owner_member_id,
        review_interval_days,
        last_reviewed_on: head.last_reviewed_on,
        last_reviewed_at: head.last_reviewed_at,
        review_note: head.review_note,
        vendor_ids,
        control_ids,
        scope_ids,
    };

    append_next_revision(
        &mut *connection,
        member,
        activity_id,
        head.revision,
        &input.request_id,
        ProcessingActivityChange::ReviewIntervalChanged,
        &next,
        &digest,
        head.revised_at,
        "processing_activity_revised",
        due_soon_days,
    )
    .await
}

/// Retires or reactivates a processing activity (single-fact transition).
pub async fn change_status(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &ChangeActivityStatus,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity), AppError> {
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let digest = payload_digest(&("status", input.expected_revision, input.status))?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;
    if let Some(saved) = replayed_revision(
        &mut *connection,
        member,
        activity_id,
        input.expected_revision,
        &input.request_id,
        &digest,
        due_soon_days,
    )
    .await?
    {
        return Ok((StatusCode::OK, saved));
    }

    let (head, vendor_ids, control_ids, scope_ids) =
        load_current_head(&mut *connection, &member.workspace_id, activity_id).await?;
    if head.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    let change = match input.status {
        ProcessingActivityStatus::Retired => ProcessingActivityChange::Retired,
        ProcessingActivityStatus::Active => ProcessingActivityChange::Reactivated,
    };
    let next = NormalizedRevision {
        name: head.name,
        purpose: head.purpose,
        processing_role: head.processing_role,
        status: input.status,
        legal_basis: head.legal_basis,
        legal_basis_notes: head.legal_basis_notes,
        controller_details: head.controller_details,
        categories_of_data_subjects: head.categories_of_data_subjects,
        categories_of_personal_data: head.categories_of_personal_data,
        special_categories: head.special_categories,
        large_scale: head.large_scale,
        recipients: head.recipients,
        third_country_transfers: head.third_country_transfers,
        transfer_safeguard: head.transfer_safeguard,
        retention_period: head.retention_period,
        owner_member_id: head.owner_member_id,
        review_interval_days: head.review_interval_days,
        last_reviewed_on: head.last_reviewed_on,
        last_reviewed_at: head.last_reviewed_at,
        review_note: head.review_note,
        vendor_ids,
        control_ids,
        scope_ids,
    };

    append_next_revision(
        &mut *connection,
        member,
        activity_id,
        head.revision,
        &input.request_id,
        change,
        &next,
        &digest,
        head.revised_at,
        "processing_activity_revised",
        due_soon_days,
    )
    .await
}

// ---------------------------------------------------------------------------
// DPIA screening & DPIA records
// ---------------------------------------------------------------------------

pub async fn latest_screening(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
) -> Result<Option<DpiaScreening>, AppError> {
    let fields = screening_select_fields();
    sqlx::query_as::<_, DpiaScreening>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activity_dpia_screenings s
         WHERE s.workspace_id = $1 AND s.activity_id = $2 AND NOT s.awaiting_approval
         ORDER BY s.id DESC LIMIT 1"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The newest screening while its approver can approve it. Once the activity became large scale with special
/// categories, a screening without a reason has to be made again.
pub async fn waiting_screening(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
) -> Result<Option<DpiaScreening>, AppError> {
    let fields = screening_select_fields();
    sqlx::query_as::<_, DpiaScreening>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activity_dpia_screenings s
         JOIN LATERAL (
             SELECT special_categories AND large_scale AS needs_reason
             FROM processing_activity_revisions
             WHERE (workspace_id, activity_id) = (s.workspace_id, s.activity_id)
             ORDER BY revision DESC LIMIT 1
         ) activity ON TRUE
         WHERE s.workspace_id = $1 AND s.activity_id = $2 AND s.awaiting_approval
           AND (s.reason IS NOT NULL OR NOT activity.needs_reason)
           AND NOT EXISTS (
               SELECT 1 FROM processing_activity_dpia_screenings later
               WHERE (later.workspace_id, later.activity_id) = (s.workspace_id, s.activity_id)
                 AND later.id > s.id)"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The newest DPIA version when it was sent for approval and nobody decided it. Once the activity is
/// screened again nobody can approve it either, but it holds what was written, so it is still read.
pub async fn waiting_dpia(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
) -> Result<Option<DpiaRecord>, AppError> {
    let fields = dpia_select_fields();
    sqlx::query_as::<_, DpiaRecord>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activity_dpias d
         WHERE d.workspace_id = $1 AND d.activity_id = $2 AND d.awaiting_approval
           AND NOT EXISTS (
               SELECT 1 FROM processing_activity_dpias later
               WHERE (later.workspace_id, later.activity_id) = (d.workspace_id, d.activity_id)
                 AND later.version > d.version)"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The screening in effect when it requires a DPIA.
pub(super) async fn latest_required_screening(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
) -> Result<Option<i64>, AppError> {
    Ok(sqlx::query_scalar::<_, Option<i64>>(
        "SELECT CASE WHEN outcome = 'required' THEN id END
         FROM processing_activity_dpia_screenings
         WHERE workspace_id = $1 AND activity_id = $2 AND NOT awaiting_approval
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace_id)
    .bind(activity_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .flatten())
}

pub async fn latest_dpia_for_screening(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    screening_id: i64,
) -> Result<Option<DpiaRecord>, AppError> {
    let fields = dpia_select_fields();
    sqlx::query_as::<_, DpiaRecord>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activity_dpias d
         WHERE d.decision IS NOT NULL AND d.workspace_id = $1 AND d.activity_id = $2 AND d.screening_id = $3
         ORDER BY d.version DESC LIMIT 1"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .bind(screening_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub async fn list_dpia_screenings(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    before: Option<i64>,
) -> Result<(Vec<DpiaScreening>, Option<String>), AppError> {
    lock_activity(&mut *connection, workspace_id, activity_id, false).await?;
    let fields = screening_select_fields();
    let mut rows = sqlx::query_as::<_, DpiaScreening>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activity_dpia_screenings s
         WHERE s.workspace_id = $1 AND s.activity_id = $2
           AND ($3::bigint IS NULL OR s.id < $3)
         ORDER BY s.id DESC LIMIT $4"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };
    Ok((rows, next_before))
}

/// Returns true when the workspace has at least one active member other than `member_id` who holds
/// the capability required to approve a DPIA (`DPIA_APPROVERS`).
pub(super) async fn has_other_active_dpia_approver(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
) -> Result<bool, AppError> {
    let eligible = DPIA_APPROVERS.member_sql("m");
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_members m
             WHERE m.workspace_id = $1 AND m.member_id <> $2 AND {eligible}
         )"
    )))
    .bind(workspace_id)
    .bind(member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Records a DPIA screening for `activity_id`.
///
/// Enforces Acceptance #3: an activity flagged `special_categories && large_scale` cannot be
/// marked `not_required` without BOTH a non-empty recorded `reason` AND a verified eligible
/// DPIA approver `approverMemberId` (returns 422 `dpia_override_requires_reason_and_approver`).
/// Self-approval requires `singleOperator: true` and is permitted only when the caller is the sole
/// active member eligible to approve DPIAs in the workspace.
pub async fn record_dpia_screening(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &RecordDpiaScreening,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity, DpiaScreening), AppError> {
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let approver = input
        .approver_member_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if approver.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }
    if input.single_operator && approver.as_deref() != Some(member.member_id.as_str()) {
        return Err(invalid());
    }

    #[derive(Serialize)]
    struct ScreeningKey<'a> {
        answers: DpiaScreeningAnswers,
        outcome: DpiaScreeningOutcome,
        reason: &'a Option<String>,
        approver: &'a Option<String>,
        single_operator: bool,
    }
    let digest = payload_digest(&ScreeningKey {
        answers: input.answers,
        outcome: input.outcome,
        reason: &reason,
        approver: &approver,
        single_operator: input.single_operator,
    })?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;

    if let Some((existing_id, stored_digest)) = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest
         FROM processing_activity_dpia_screenings
         WHERE workspace_id = $1 AND activity_id = $2
           AND screened_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let fields = screening_select_fields();
        let screening = sqlx::query_as::<_, DpiaScreening>(sqlx::AssertSqlSafe(format!(
            "SELECT {fields} FROM processing_activity_dpia_screenings s
             WHERE s.workspace_id = $1 AND s.id = $2"
        )))
        .bind(&member.workspace_id)
        .bind(existing_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let activity = read_activity(
            &mut *connection,
            &member.workspace_id,
            activity_id,
            None,
            due_soon_days,
        )
        .await?;
        return Ok((StatusCode::OK, activity, screening));
    }

    let (current_rev, special_categories, large_scale) = sqlx::query_as::<_, (i32, bool, bool)>(
        "SELECT revision, special_categories, large_scale
         FROM processing_activity_revisions
         WHERE workspace_id = $1 AND activity_id = $2
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if special_categories
        && large_scale
        && input.outcome == DpiaScreeningOutcome::NotRequired
        && (reason.is_none() || approver.is_none())
    {
        return Err(unprocessable(
            ErrorCode::DpiaOverrideRequiresReasonAndApprover,
        ));
    }

    let names_other = approver
        .as_deref()
        .is_some_and(|approver| approver != member.member_id);
    // Nothing is skipped when a DPIA is required, so there is nothing for another person to approve.
    if names_other && input.outcome == DpiaScreeningOutcome::Required {
        return Err(invalid());
    }

    if approver.as_deref() == Some(member.member_id.as_str())
        && (!input.single_operator
            || has_other_active_dpia_approver(
                &mut *connection,
                &member.workspace_id,
                &member.member_id,
            )
            .await?)
    {
        return Err(forbidden(ErrorCode::IndependentApproverRequired));
    }

    if let Some(approver_id) = approver.as_deref() {
        access::require_admitted_member(
            &mut *connection,
            &member.workspace_id,
            approver_id,
            &DPIA_APPROVERS,
        )
        .await?;
    }

    let screening_id: i64 = sqlx::query_scalar(
        "INSERT INTO processing_activity_dpia_screenings (
             workspace_id, activity_id, activity_revision, answers, outcome, reason,
             approver_member_id, single_operator, screened_by_member_id, request_id, request_digest,
             awaiting_approval
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .bind(current_rev)
    .bind(DbJson(input.answers))
    .bind(input.outcome)
    .bind(&reason)
    .bind(&approver)
    .bind(input.single_operator)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .bind(names_other)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let item_id = activity_id.to_string();
    record_event(
        &mut *connection,
        &member.workspace_id,
        &member.member_id,
        "processing_dpia_screened",
        None,
        Some(&item_id),
    )
    .await?;
    if let Some(approver) = approver.as_deref().filter(|_| names_other) {
        approvals::ask(
            &mut *connection,
            member,
            ApprovalKind::Screening,
            screening_id,
            activity_id,
            approver,
        )
        .await?;
    }

    let fields = screening_select_fields();
    let screening = sqlx::query_as::<_, DpiaScreening>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields} FROM processing_activity_dpia_screenings s
         WHERE s.workspace_id = $1 AND s.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(screening_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let activity = read_activity(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        None,
        due_soon_days,
    )
    .await?;
    Ok((StatusCode::CREATED, activity, screening))
}

pub async fn list_dpia_records(
    connection: &mut PgConnection,
    workspace_id: &str,
    activity_id: i64,
    before: Option<i32>,
) -> Result<(Vec<DpiaRecord>, Option<String>), AppError> {
    lock_activity(&mut *connection, workspace_id, activity_id, false).await?;
    let fields = dpia_select_fields();
    let mut rows = sqlx::query_as::<_, DpiaRecord>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM processing_activity_dpias d
         WHERE d.decision IS NOT NULL AND d.workspace_id = $1 AND d.activity_id = $2
           AND ($3::int IS NULL OR d.version < $3)
         ORDER BY d.version DESC LIMIT $4"
    )))
    .bind(workspace_id)
    .bind(activity_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.version.to_string())
    } else {
        None
    };
    Ok((rows, next_before))
}

/// Records a DPIA assessment version when the latest screening outcome is `required`.
pub async fn record_dpia(
    connection: &mut PgConnection,
    member: &Member,
    activity_id: i64,
    input: &RecordDpia,
    due_soon_days: Option<i32>,
) -> Result<(StatusCode, ProcessingActivity, DpiaRecord), AppError> {
    if !valid_id(&input.approver_member_id) {
        return Err(invalid());
    }
    if input.single_operator && input.approver_member_id != member.member_id {
        return Err(invalid());
    }
    let description = text(&input.description, CONTENT_MAX)?;
    let necessity = text(&input.necessity_and_proportionality, CONTENT_MAX)?;
    let measures = text(&input.measures, CONTENT_MAX)?;
    let residual_risk = text(&input.residual_risk, CONTENT_MAX)?;
    let dpo_advice = optional_text(input.dpo_advice.as_deref(), CONTENT_MAX)?;
    let risk_ids = normalize_ids(&input.risk_ids)?;

    let digest = payload_digest(&(
        &description,
        &necessity,
        &risk_ids,
        &measures,
        &residual_risk,
        &dpo_advice,
        input.decision,
        &input.approver_member_id,
        input.single_operator,
    ))?;

    lock_activity(&mut *connection, &member.workspace_id, activity_id, true).await?;

    if let Some((existing_id, stored_digest)) = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest
         FROM processing_activity_dpias
         WHERE workspace_id = $1 AND activity_id = $2
           AND recorded_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let fields = dpia_select_fields();
        let record = sqlx::query_as::<_, DpiaRecord>(sqlx::AssertSqlSafe(format!(
            "SELECT {fields} FROM processing_activity_dpias d
             WHERE d.workspace_id = $1 AND d.id = $2"
        )))
        .bind(&member.workspace_id)
        .bind(existing_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let activity = read_activity(
            &mut *connection,
            &member.workspace_id,
            activity_id,
            None,
            due_soon_days,
        )
        .await?;
        return Ok((StatusCode::OK, activity, record));
    }

    let screening_id = latest_required_screening(connection, &member.workspace_id, activity_id)
        .await?
        .ok_or_else(|| conflict(ErrorCode::DpiaNotRequired))?;

    if input.approver_member_id == member.member_id
        && (!input.single_operator
            || has_other_active_dpia_approver(
                &mut *connection,
                &member.workspace_id,
                &member.member_id,
            )
            .await?)
    {
        return Err(forbidden(ErrorCode::IndependentApproverRequired));
    }

    access::require_admitted_member(
        &mut *connection,
        &member.workspace_id,
        &input.approver_member_id,
        &DPIA_APPROVERS,
    )
    .await?;
    require_risks(&mut *connection, &member.workspace_id, &risk_ids).await?;

    // A DPIA from the full form is continued there: this record has fewer fields, so on top of one
    // it would drop the harms, the purposes and the review date. Such a version is an unfinished
    // draft, or it names its purposes, without which it can be neither sent nor approved.
    let has_more_fields = sqlx::query_scalar::<_, bool>(
        "SELECT (decision IS NULL AND NOT awaiting_approval) OR assessment->>'purposes' IS NOT NULL
         FROM processing_activity_dpias
         WHERE workspace_id = $1 AND activity_id = $2 ORDER BY version DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .unwrap_or(false);
    if has_more_fields {
        return Err(conflict(ErrorCode::DpiaAlreadyExists));
    }

    // Versions count through the activity. A reader sees the newest one while nobody decided it,
    // also after a new screening, and else the latest decided one of the latest screening.
    let (current_version, shown_version): (i32, i32) = sqlx::query_as(
        "SELECT COALESCE(max(version), 0),
                COALESCE(
                    CASE WHEN (array_agg(awaiting_approval ORDER BY version DESC))[1]
                         THEN max(version) END,
                    max(version) FILTER (WHERE screening_id = $3 AND decision IS NOT NULL), 0)
         FROM processing_activity_dpias
         WHERE workspace_id = $1 AND activity_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .bind(screening_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let read_version = input
        .expected_version
        .ok_or_else(|| invalid_code(ErrorCode::ExpectedVersionRequired))?;
    if read_version != shown_version {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let next_version = current_version
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    // Another person approves from their own account, so the version waits for them without a decision.
    let waits = !input.single_operator;
    let proposed = waits.then(|| {
        DbJson(assessments::waiting_dpia_fields(
            &member.member_id,
            input,
            [&description, &necessity, &measures, &residual_risk],
            dpo_advice.as_deref(),
            &risk_ids,
        ))
    });
    let dpia_id: i64 = sqlx::query_scalar(
        "INSERT INTO processing_activity_dpias (
             workspace_id, activity_id, version, screening_id, description,
             necessity_and_proportionality, measures, dpo_advice, decision,
             approver_member_id, single_operator, recorded_by_member_id, request_id, request_digest,
             residual_risk, awaiting_approval, assessment, decided_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                   CASE WHEN $16 THEN NULL ELSE statement_timestamp() END)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(activity_id)
    .bind(next_version)
    .bind(screening_id)
    .bind(&description)
    .bind(&necessity)
    .bind(&measures)
    .bind(&dpo_advice)
    .bind((!waits).then_some(input.decision))
    .bind((!waits).then_some(&input.approver_member_id))
    .bind(input.single_operator)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .bind(&residual_risk)
    .bind(waits)
    .bind(proposed)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if !risk_ids.is_empty() {
        sqlx::query(
            "INSERT INTO processing_activity_dpia_risks (workspace_id, dpia_id, risk_id)
             SELECT $1, $2, risk_id FROM unnest($3::bigint[]) risk_id",
        )
        .bind(&member.workspace_id)
        .bind(dpia_id)
        .bind(&risk_ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }

    if waits {
        approvals::ask(
            &mut *connection,
            member,
            ApprovalKind::Dpia,
            dpia_id,
            activity_id,
            &input.approver_member_id,
        )
        .await?;
    } else {
        record_event(
            &mut *connection,
            &member.workspace_id,
            &member.member_id,
            "processing_dpia_recorded",
            None,
            Some(&activity_id.to_string()),
        )
        .await?;
    }

    let fields = dpia_select_fields();
    let record = sqlx::query_as::<_, DpiaRecord>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields} FROM processing_activity_dpias d
         WHERE d.workspace_id = $1 AND d.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(dpia_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let activity = read_activity(
        &mut *connection,
        &member.workspace_id,
        activity_id,
        None,
        due_soon_days,
    )
    .await?;
    Ok((StatusCode::CREATED, activity, record))
}

// ---------------------------------------------------------------------------
// Deterministic point-in-time exports
// ---------------------------------------------------------------------------

/// Builds deterministic export bytes for `processing_role` and `format` at optional `cutoff`.
pub async fn build_export(
    connection: &mut PgConnection,
    workspace_id: &str,
    processing_role: ProcessingActivityRole,
    format: ProcessingExportFormat,
    cutoff: Option<&AsOfCutoff>,
    separator: CsvSeparator,
) -> Result<RenderedExport, AppError> {
    let cutoff_ts = cutoff.map(AsOfCutoff::inclusive_bound);
    let owner_name_sql = profile_display_name_sql!("p");
    let rows = sqlx::query_as::<_, ExportSourceRow>(sqlx::AssertSqlSafe(format!(
        "SELECT r.activity_id::text AS id, r.revision, r.name, r.purpose, r.role,
                r.legal_basis, r.legal_basis_notes, r.controller_details,
                r.categories_of_data_subjects, r.categories_of_personal_data,
                r.special_categories, r.large_scale, r.recipients,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', link.vendor_id::text,
                        'name', COALESCE(vr.name, vc.name),
                        'country', COALESCE(vr.country, vc.country)
                    ) ORDER BY link.vendor_id)
                    FROM processing_activity_revision_vendors link
                    JOIN vendor_current vc
                      ON (vc.workspace_id, vc.vendor_id) = (link.workspace_id, link.vendor_id)
                    LEFT JOIN LATERAL (
                        SELECT name, country FROM vendor_revisions
                        WHERE (workspace_id, vendor_id) = (link.workspace_id, link.vendor_id)
                          AND ($3::timestamptz IS NULL OR revised_at <= $3)
                        ORDER BY revision DESC LIMIT 1
                    ) vr ON TRUE
                    WHERE (link.workspace_id, link.activity_id, link.revision)
                        = (r.workspace_id, r.activity_id, r.revision)
                ), '[]'::jsonb) AS processors,
                r.third_country_transfers, r.transfer_safeguard, r.retention_period,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', c.id::text,
                        'title', COALESCE(cr.definition->>'title', c.title)
                    ) ORDER BY c.id)
                    FROM processing_activity_revision_controls link
                    JOIN program_controls c
                      ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
                    LEFT JOIN LATERAL (
                        SELECT definition FROM program_control_revisions
                        WHERE (workspace_id, control_id) = (c.workspace_id, c.id)
                          AND ($3::timestamptz IS NULL OR revised_at <= $3)
                        ORDER BY revision DESC LIMIT 1
                    ) cr ON TRUE
                    WHERE (link.workspace_id, link.activity_id, link.revision)
                        = (r.workspace_id, r.activity_id, r.revision)
                ), '[]'::jsonb) AS security_measures,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', s.id::text,
                        'kind', s.kind::text,
                        'name', COALESCE(ss.name, s.name)
                    ) ORDER BY s.id)
                    FROM processing_activity_revision_scope_entries link
                    JOIN program_scope_current_entries s
                      ON (s.workspace_id, s.id) = (link.workspace_id, link.scope_entry_id)
                    LEFT JOIN LATERAL (
                        SELECT name FROM program_scope_entry_snapshots
                        WHERE (workspace_id, scope_entry_id) = (s.workspace_id, s.id)
                          AND ($3::timestamptz IS NULL OR revised_at <= $3)
                        ORDER BY revision DESC LIMIT 1
                    ) ss ON TRUE
                    WHERE (link.workspace_id, link.activity_id, link.revision)
                        = (r.workspace_id, r.activity_id, r.revision)
                ), '[]'::jsonb) AS systems,
                r.owner_member_id,
                COALESCE((
                    SELECT {owner_name_sql} FROM workspace_member_profiles p
                    WHERE (p.workspace_id, p.member_id) = (r.workspace_id, r.owner_member_id)
                ), '') AS owner_display_name,
                r.review_interval_days, r.last_reviewed_on,
                ({DPIA_STATUS_SQL}) AS dpia_status,
                r.revised_at
         FROM processing_activities a
         JOIN LATERAL (
             SELECT rev.* FROM processing_activity_revisions rev
             WHERE (rev.workspace_id, rev.activity_id) = (a.workspace_id, a.id)
               AND ($3::timestamptz IS NULL OR rev.revised_at <= $3)
             ORDER BY rev.revision DESC LIMIT 1
         ) r ON TRUE
         LEFT JOIN LATERAL (
             SELECT s.id, s.outcome, s.reason, s.approver_member_id
             FROM processing_activity_dpia_screenings s
             WHERE (s.workspace_id, s.activity_id) = (a.workspace_id, a.id)
               AND NOT s.awaiting_approval
               AND ($3::timestamptz IS NULL OR s.screened_at <= $3)
             ORDER BY s.id DESC LIMIT 1
         ) ls ON TRUE
         LEFT JOIN LATERAL (
             SELECT d.id, d.decision
             FROM processing_activity_dpias d
             WHERE (d.workspace_id, d.activity_id) = (a.workspace_id, a.id)
               AND d.screening_id = ls.id
               AND d.decision IS NOT NULL
               AND ($3::timestamptz IS NULL OR d.recorded_at <= $3)
             ORDER BY d.version DESC LIMIT 1
         ) ld ON TRUE
         WHERE a.workspace_id = $1 AND r.role = $2 AND r.status = 'active'
         ORDER BY a.id ASC"
    )))
    .bind(workspace_id)
    .bind(processing_role)
    .bind(cutoff_ts)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let export_rows = rows
        .into_iter()
        .map(|row| ExportActivityRow {
            id: row.id,
            revision: row.revision,
            name: row.name,
            purpose: row.purpose,
            processing_role: row.processing_role,
            legal_basis: row.legal_basis,
            legal_basis_notes: row.legal_basis_notes,
            controller_details: row.controller_details,
            categories_of_data_subjects: row.categories_of_data_subjects,
            categories_of_personal_data: row.categories_of_personal_data,
            special_categories: row.special_categories,
            large_scale: row.large_scale,
            recipients: row.recipients,
            processors: row.processors,
            third_country_transfers: row.third_country_transfers,
            transfer_safeguard: row.transfer_safeguard,
            retention_period: row.retention_period,
            security_measures: row.security_measures,
            systems: row.systems,
            owner_member_id: row.owner_member_id,
            owner_display_name: row.owner_display_name,
            review_interval_days: row.review_interval_days,
            last_reviewed_on: row.last_reviewed_on,
            dpia_status: row.dpia_status,
            revised_at: row.revised_at,
        })
        .collect();

    render_export(
        processing_role,
        format,
        cutoff.map(|c| c.label.as_str()),
        export_rows,
        separator,
    )
}

/// Records an activity event when an operator downloads a direct Article 30 export.
pub async fn record_direct_export_event(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<(), AppError> {
    record_event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "processing_register_exported",
        None,
        None,
    )
    .await
}

/// Persists a deterministic export snapshot for download and audit-engagement selection.
pub async fn create_saved_export(
    connection: &mut PgConnection,
    member: &Member,
    input: &CreateProcessingActivityExport,
) -> Result<(StatusCode, ProcessingActivityExportSummary), AppError> {
    let cutoff = input
        .as_of
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(AsOfCutoff::parse)
        .transpose()?;
    let as_of_label = cutoff.as_ref().map(|c| c.label.as_str());
    let digest = payload_digest(&(input.processing_role, input.format, as_of_label))?;

    if let Some((existing_id, stored_digest)) = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest FROM processing_activity_exports
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if stored_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let summary =
            read_export_summary(&mut *connection, &member.workspace_id, existing_id).await?;
        return Ok((StatusCode::OK, summary));
    }

    let rendered = build_export(
        &mut *connection,
        &member.workspace_id,
        input.processing_role,
        input.format,
        cutoff.as_ref(),
        CsvSeparator::Comma,
    )
    .await?;

    let inserted_id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO processing_activity_exports (
             workspace_id, role, format, as_of, state_revised_at, activity_count,
             content_digest, content_bytes, created_by_member_id, request_id, request_digest
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(input.processing_role)
    .bind(input.format)
    .bind(as_of_label)
    .bind(rendered.state_revised_at)
    .bind(rendered.activity_count)
    .bind(&rendered.content_digest)
    .bind(&rendered.bytes)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let (status, export_id) = match inserted_id {
        Some(id) => {
            let item_id = id.to_string();
            record_event(
                &mut *connection,
                &member.workspace_id,
                &member.member_id,
                "processing_register_exported",
                None,
                Some(&item_id),
            )
            .await?;
            (StatusCode::CREATED, id)
        }
        None => {
            let (existing_id, stored_digest) = sqlx::query_as::<_, (i64, Vec<u8>)>(
                "SELECT id, request_digest FROM processing_activity_exports
                 WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            if stored_digest.as_slice() != digest.as_slice() {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            (StatusCode::OK, existing_id)
        }
    };

    let summary = read_export_summary(&mut *connection, &member.workspace_id, export_id).await?;
    Ok((status, summary))
}

async fn read_export_summary(
    connection: &mut PgConnection,
    workspace_id: &str,
    export_id: i64,
) -> Result<ProcessingActivityExportSummary, AppError> {
    let fields = export_summary_fields();
    sqlx::query_as::<_, ProcessingActivityExportSummary>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields} FROM processing_activity_exports e
         WHERE e.workspace_id = $1 AND e.id = $2"
    )))
    .bind(workspace_id)
    .bind(export_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

pub async fn list_saved_exports(
    connection: &mut PgConnection,
    workspace_id: &str,
    before: Option<i64>,
) -> Result<(Vec<ProcessingActivityExportSummary>, Option<String>), AppError> {
    let fields = export_summary_fields();
    let mut rows =
        sqlx::query_as::<_, ProcessingActivityExportSummary>(sqlx::AssertSqlSafe(format!(
            "SELECT {fields} FROM processing_activity_exports e
         WHERE e.workspace_id = $1 AND ($2::bigint IS NULL OR e.id < $2)
         ORDER BY e.id DESC LIMIT $3"
        )))
        .bind(workspace_id)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };
    Ok((rows, next_before))
}

/// Stored export bytes and metadata ready to stream as an HTTP download.
#[derive(FromRow)]
pub struct StoredExportDownload {
    pub id: i64,
    #[sqlx(rename = "role")]
    pub processing_role: ProcessingActivityRole,
    pub format: ProcessingExportFormat,
    pub content_digest: String,
    pub content_bytes: Vec<u8>,
}

pub async fn load_saved_export(
    connection: &mut PgConnection,
    workspace_id: &str,
    export_id: i64,
) -> Result<StoredExportDownload, AppError> {
    sqlx::query_as::<_, StoredExportDownload>(
        "SELECT id, role, format, content_digest, content_bytes
         FROM processing_activity_exports
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(export_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

// ---------------------------------------------------------------------------
// Audit engagement selection & reviewer-scoped download
// ---------------------------------------------------------------------------

/// Verifies `member` may read/manage `engagement_id`. Uses the same `team_open!` boundary as
/// `audit_engagement.rs`; unexpected roles are refused with `route_guard::wrong_role_error()`.
pub(super) async fn require_engagement_in_scope(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    for_update: bool,
) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>), AppError> {
    if !member.is_operator() && !member.is_reviewer() {
        return Err(route_guard::wrong_role_error());
    }
    let lock = if for_update { "UPDATE" } else { "SHARE" };
    sqlx::query_as::<_, (Option<DateTime<Utc>>, Option<DateTime<Utc>>)>(sqlx::AssertSqlSafe(
        format!(
            "SELECT e.revoked_at, e.completed_at
         FROM audit_engagements e
         WHERE {ENGAGEMENT_SCOPE} AND e.id = $4
         FOR {lock} OF e"
        ),
    ))
    .bind(&member.workspace_id)
    .bind(member.is_operator())
    .bind(&member.member_id)
    .bind(engagement_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

pub async fn list_engagement_exports(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    before: Option<i64>,
) -> Result<(Vec<EngagementProcessingExport>, Option<String>), AppError> {
    require_engagement_in_scope(&mut *connection, member, engagement_id, false).await?;
    let mut rows: Vec<EngagementProcessingExport> = sqlx::query_as::<_, EngagementExportRow>(
        sqlx::AssertSqlSafe(format!(
            "SELECT sel.engagement_id, e.id::text AS export_id, e.role,
                    CASE WHEN e.role = 'controller' THEN 'GDPR Art. 30(1)' ELSE 'GDPR Art. 30(2)' END AS article,
                    e.format, e.as_of, e.state_revised_at, e.activity_count, e.content_digest,
                    octet_length(e.content_bytes)::bigint AS byte_size,
                    e.created_by_member_id, {created_by} AS created_by, e.created_at,
                    sel.selected_by_member_id, {selected_by} AS selected_by, sel.selected_at
             FROM audit_engagement_processing_exports sel
             JOIN processing_activity_exports e
               ON (e.workspace_id, e.id) = (sel.workspace_id, sel.export_id)
             WHERE sel.workspace_id = $1 AND sel.engagement_id = $2
               AND ($3::bigint IS NULL OR sel.export_id < $3)
             ORDER BY sel.export_id DESC LIMIT $4",
            created_by = person_json("e.workspace_id", "e.created_by_member_id"),
            selected_by = person_json("sel.workspace_id", "sel.selected_by_member_id"),
        )),
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(EngagementProcessingExport::from)
    .collect();

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.export.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut rows);
    Ok((rows, next_before))
}

pub async fn select_engagement_export(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    export_id_raw: &str,
) -> Result<(StatusCode, EngagementProcessingExport), AppError> {
    let export_id = positive_id(export_id_raw)?;
    let (revoked_at, completed_at) =
        require_engagement_in_scope(&mut *connection, member, engagement_id, true).await?;
    if revoked_at.is_some() || completed_at.is_some() {
        return Err(conflict(ErrorCode::EngagementClosed));
    }

    // Verify export belongs to the same workspace (cross-workspace -> 404 byte-identical).
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM processing_activity_exports WHERE workspace_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(export_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_processing_exports (
             workspace_id, engagement_id, export_id, selected_by_member_id
         ) VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, engagement_id, export_id) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(export_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();

    let status = if inserted == 1 {
        let item_id = export_id.to_string();
        record_event(
            &mut *connection,
            &member.workspace_id,
            &member.member_id,
            "audit_processing_export_selected",
            Some(engagement_id),
            Some(&item_id),
        )
        .await?;
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };

    let row = sqlx::query_as::<_, EngagementExportRow>(sqlx::AssertSqlSafe(format!(
        "SELECT sel.engagement_id, e.id::text AS export_id, e.role,
                CASE WHEN e.role = 'controller' THEN 'GDPR Art. 30(1)' ELSE 'GDPR Art. 30(2)' END AS article,
                e.format, e.as_of, e.state_revised_at, e.activity_count, e.content_digest,
                octet_length(e.content_bytes)::bigint AS byte_size,
                e.created_by_member_id, {created_by} AS created_by, e.created_at,
                sel.selected_by_member_id, {selected_by} AS selected_by, sel.selected_at
         FROM audit_engagement_processing_exports sel
         JOIN processing_activity_exports e
           ON (e.workspace_id, e.id) = (sel.workspace_id, sel.export_id)
         WHERE sel.workspace_id = $1 AND sel.engagement_id = $2 AND sel.export_id = $3",
        created_by = person_json("e.workspace_id", "e.created_by_member_id"),
        selected_by = person_json("sel.workspace_id", "sel.selected_by_member_id"),
    )))
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(export_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok((status, EngagementProcessingExport::from(row)))
}

pub async fn remove_engagement_export(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    export_id: i64,
) -> Result<(), AppError> {
    let (revoked_at, completed_at) =
        require_engagement_in_scope(&mut *connection, member, engagement_id, true).await?;
    if revoked_at.is_some() || completed_at.is_some() {
        return Err(conflict(ErrorCode::EngagementClosed));
    }
    let deleted = sqlx::query(
        "DELETE FROM audit_engagement_processing_exports
         WHERE workspace_id = $1 AND engagement_id = $2 AND export_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(export_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    if deleted == 0 {
        return Err(not_found());
    }
    let item_id = export_id.to_string();
    record_event(
        &mut *connection,
        &member.workspace_id,
        &member.member_id,
        "audit_processing_export_removed",
        Some(engagement_id),
        Some(&item_id),
    )
    .await?;
    Ok(())
}

/// Downloads a saved export ONLY when `engagement_id` is in scope for `member` AND `export_id` is
/// explicitly selected in that engagement.
pub async fn download_engagement_export(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    export_id: i64,
) -> Result<StoredExportDownload, AppError> {
    require_engagement_in_scope(&mut *connection, member, engagement_id, false).await?;
    let download = sqlx::query_as::<_, StoredExportDownload>(
        "SELECT e.id, e.role, e.format, e.content_digest, e.content_bytes
         FROM audit_engagement_processing_exports sel
         JOIN processing_activity_exports e
           ON (e.workspace_id, e.id) = (sel.workspace_id, sel.export_id)
         WHERE sel.workspace_id = $1 AND sel.engagement_id = $2 AND sel.export_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(export_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let item_id = export_id.to_string();
    record_event(
        &mut *connection,
        &member.workspace_id,
        &member.member_id,
        "audit_processing_export_read",
        Some(engagement_id),
        Some(&item_id),
    )
    .await?;

    Ok(download)
}
