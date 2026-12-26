//! PostgreSQL storage, authorization scoping, restricted requester table isolation, retention
//! anonymisation, and pseudonymised period exports for Data Subject Requests (IAN-97).

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};

use super::{
    deadline::{
        DEADLINE_RULE_SUMMARY, add_pause_days, compute_effective_due_on, compute_initial_due_on,
        compute_queue_state, is_answered_late, pause_interval_days, retention_cutoff_date,
        sum_pause_days, validate_extension,
    },
    types::{
        DataSubjectRequestDetail, DataSubjectRequestSummary, DsrAffectedSystem, DsrArt19Status,
        DsrAuditEvent, DsrClockPause, DsrErasureBlockedError, DsrErasureBlockedItem,
        DsrErasureRetainedItem, DsrEventKind, DsrExportRow, DsrIntakeChannel, DsrKeptAccount,
        DsrOutcome, DsrPauseReason, DsrPeriodExport, DsrProcessingRole, DsrQueueCounts,
        DsrQueueState, DsrRequesterType, DsrRightType, DsrSettings, DsrSystemExecutionStatus,
        DsrSystemExecutionUpdate, DsrTimelinessSummary, DsrVerificationStatus, DsrWorkflowSteps,
        ErasureTarget, ListDsrQuery, RequesterDetails, RequesterDetailsInput,
        RetainedLegalBasisInput, deadline_error, optional_text, validate_date,
    },
};
use crate::{
    AppError, ErrorCode,
    access::{self, Member},
    audit_engagement::team_open,
    capabilities::{Capability, Reach},
    config::DueSoonWindow,
    control_register::{PAGE_SIZE, TODAY_UTC},
    errors::{self, conflict, invalid, invalid_code, not_found},
    evidence_retention::{
        DeleteRecordOutcome, DeleteRecordParams, DeletionTrigger,
        activity::{
            EVENT_DSR_ERASURE_EXECUTED, LifecycleEvent, TARGET_DSR_ERASURE, record_lifecycle_event,
        },
        compute_original_digest, delete_record_to_tombstone, document_titles,
        engine::{TombstoneRow, lock_lifecycle_exclusive, lock_rule_shared},
        evaluate_blockers, lock_people_sources, lookup_record, reads_class, shared_accounts,
        types::{CanonicalLockKey, EvidenceRetentionClass, RetentionBlocker, RetentionTombstone},
    },
    limits::TEXT_MAX,
    new_hires::first_day_sql,
    people::{self, PersonRef, person_json},
    remediation_tasks::{
        REMEDIATION_OWNERS,
        store::{
            FindingRemediation, ReassignDsrTaskResult, finding_remediation_json,
            open_dsr_system_task, reassign_dsr_system_task, sync_dsr_task_due_dates,
        },
    },
    route_guard::{Admits, Internal, PRIVACY},
    system_accounts::SystemAccountState,
    trust_center::privacy,
    validation::{page_start, positive_id},
};

/// Internal operators who may own a data subject request.
pub const DSR_OWNERS: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::Privacy, Reach::Workspace),
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::WorkspaceAdministration, Reach::Workspace),
        (Capability::Contribution, Reach::OwnControls),
    ]),
    external: &[],
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    Operator,
    Reviewer,
}

pub fn reader_for(member: &Member) -> Result<Reader, AppError> {
    if member.is_dsr_operator() {
        Ok(Reader::Operator)
    } else if member.is_reviewer() {
        Ok(Reader::Reviewer)
    } else {
        Err(crate::route_guard::wrong_role_error())
    }
}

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

fn selected_for(alias: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagement_data_subject_requests selected
            WHERE (selected.workspace_id, selected.dsr_id) = ({alias}.workspace_id, {alias}.id)
              AND {open}
        )",
        open = reviewed_by("selected", reviewer),
    )
}

fn pause_aggregate_join(alias: &str) -> String {
    format!(
        "LEFT JOIN LATERAL (
            SELECT
                COUNT(*)::bigint AS pause_count,
                COALESCE(SUM(p.paused_days), 0)::bigint AS completed_pause_days,
                MAX(CASE WHEN p.resumed_on IS NULL THEN p.paused_on END) AS active_paused_on
            FROM dsr_clock_pauses p
            WHERE (p.workspace_id, p.dsr_id) = ({alias}.workspace_id, {alias}.id)
        ) pause_agg ON TRUE"
    )
}

fn effective_due_sql(alias: &str) -> String {
    format!(
        "COALESCE(
            {alias}.effective_due_on_at_close,
            (COALESCE({alias}.extended_due_on, {alias}.initial_due_on)
             + pause_agg.completed_pause_days::integer
             + CASE
                 WHEN pause_agg.active_paused_on IS NOT NULL AND {TODAY_UTC} > pause_agg.active_paused_on
                 THEN ({TODAY_UTC} - pause_agg.active_paused_on)
                 ELSE 0
               END)
        )"
    )
}

fn queue_state_sql(alias: &str, due_placeholder: &str) -> String {
    let eff = effective_due_sql(alias);
    format!(
        "CASE
            WHEN {alias}.closed_at IS NOT NULL THEN
                CASE WHEN {alias}.answered_late THEN 'closed_late' ELSE 'closed_on_time' END
            WHEN {eff} < {TODAY_UTC} THEN 'overdue'
            WHEN {due_placeholder}::integer IS NOT NULL
                 AND {eff} <= ({TODAY_UTC} + {due_placeholder}::integer) THEN 'due_soon'
            ELSE 'on_track'
        END"
    )
}

#[derive(FromRow)]
struct RawDsrRow {
    id: i64,
    requester_ref: String,
    received_on: NaiveDate,
    intake_channel: String,
    processing_role: String,
    requester_type: String,
    request_types: Vec<String>,
    summary: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    identity_verification_status: String,
    identity_verification_method: Option<String>,
    identity_verified_on: Option<NaiveDate>,
    initial_due_on: NaiveDate,
    extension_months: i32,
    extension_reason: Option<String>,
    extension_notified_on: Option<NaiveDate>,
    extended_due_on: Option<NaiveDate>,
    step_intake_done: bool,
    step_verification_done: bool,
    step_assessment_done: bool,
    step_execution_done: bool,
    step_delivery_done: bool,
    art19_applicable: bool,
    art19_notice_status: String,
    art19_recipients_note: Option<String>,
    art19_notified_on: Option<NaiveDate>,
    third_party_rights_redacted: bool,
    outcome: Option<String>,
    refusal_reason: Option<String>,
    refusal_legal_basis: Option<String>,
    responded_on: Option<NaiveDate>,
    response_evidence_ref: Option<String>,
    effective_due_on_at_close: Option<NaiveDate>,
    answered_late: bool,
    closed_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    closed_by: Option<PersonRef>,
    accepted_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    accepted_by: Option<PersonRef>,
    anonymised_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    anonymised_by: Option<PersonRef>,
    #[sqlx(json)]
    created_by: PersonRef,
    created_at: DateTime<Utc>,
    #[sqlx(json)]
    updated_by: PersonRef,
    updated_at: DateTime<Utc>,
    pause_count: i64,
    completed_pause_days: i64,
    active_paused_on: Option<NaiveDate>,
}

impl RawDsrRow {
    fn into_summary(
        self,
        today: NaiveDate,
        due_soon_days: Option<u16>,
    ) -> Result<DataSubjectRequestSummary, AppError> {
        let intake_channel =
            DsrIntakeChannel::parse(&self.intake_channel).ok_or_else(internal_corrupt)?;
        let processing_role =
            DsrProcessingRole::parse(&self.processing_role).ok_or_else(internal_corrupt)?;
        let requester_type =
            DsrRequesterType::parse(&self.requester_type).ok_or_else(internal_corrupt)?;
        let request_types = self
            .request_types
            .iter()
            .map(|value| DsrRightType::parse(value).ok_or_else(internal_corrupt))
            .collect::<Result<Vec<_>, _>>()?;
        let identity_verification_status =
            DsrVerificationStatus::parse(&self.identity_verification_status)
                .ok_or_else(internal_corrupt)?;
        let art19_notice_status =
            DsrArt19Status::parse(&self.art19_notice_status).ok_or_else(internal_corrupt)?;
        let outcome = self
            .outcome
            .as_deref()
            .map(|value| DsrOutcome::parse(value).ok_or_else(internal_corrupt))
            .transpose()?;
        let (effective_due_on, total_paused_days) =
            if let Some(frozen) = self.effective_due_on_at_close {
                (frozen, self.completed_pause_days)
            } else {
                compute_effective_due_on(
                    self.initial_due_on,
                    self.extended_due_on,
                    self.completed_pause_days,
                    self.active_paused_on,
                    today,
                )
                .map_err(deadline_error)?
            };
        let queue_state = compute_queue_state(
            self.closed_at.is_some(),
            self.answered_late,
            effective_due_on,
            today,
            due_soon_days,
        )
        .map_err(deadline_error)?;
        Ok(DataSubjectRequestSummary {
            id: self.id.to_string(),
            requester_ref: self.requester_ref,
            received_on: self.received_on,
            intake_channel,
            processing_role,
            requester_type,
            request_types,
            summary: self.summary,
            owner_member_id: self.owner_member_id,
            owner: self.owner,
            identity_verification_status,
            initial_due_on: self.initial_due_on,
            effective_due_on,
            extension_applied: self.extension_months > 0,
            extension_months: self.extension_months,
            clock_paused: self.active_paused_on.is_some(),
            total_paused_days,
            queue_state,
            outcome,
            responded_on: self.responded_on,
            answered_late: self.answered_late,
            closed_at: self.closed_at,
            anonymised_at: self.anonymised_at,
            art19_applicable: self.art19_applicable,
            art19_notice_status,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

fn dsr_select_columns() -> String {
    format!(
        "d.id, d.requester_ref, d.received_on, d.intake_channel, d.processing_role,
         d.requester_type, d.request_types, d.summary, d.owner_member_id,
         {owner} AS owner,
         d.identity_verification_status, d.identity_verification_method, d.identity_verified_on,
         d.initial_due_on, d.extension_months, d.extension_reason, d.extension_notified_on,
         d.extended_due_on, d.step_intake_done, d.step_verification_done, d.step_assessment_done,
         d.step_execution_done, d.step_delivery_done, d.art19_applicable, d.art19_notice_status,
         d.art19_recipients_note, d.art19_notified_on, d.third_party_rights_redacted,
         d.outcome, d.refusal_reason, d.refusal_legal_basis, d.responded_on,
         d.response_evidence_ref, d.effective_due_on_at_close, d.answered_late,
         d.closed_at, {closed_by} AS closed_by,
         d.accepted_at, {accepted_by} AS accepted_by,
         d.anonymised_at, {anonymised_by} AS anonymised_by,
         {created_by} AS created_by, d.created_at,
         {updated_by} AS updated_by, d.updated_at,
         pause_agg.pause_count, pause_agg.completed_pause_days, pause_agg.active_paused_on",
        owner = person_json("d.workspace_id", "d.owner_member_id"),
        closed_by = person_json("d.workspace_id", "d.closed_by_member_id"),
        accepted_by = person_json("d.workspace_id", "d.accepted_by_member_id"),
        anonymised_by = person_json("d.workspace_id", "d.anonymised_by_member_id"),
        created_by = person_json("d.workspace_id", "d.created_by_member_id"),
        updated_by = person_json("d.workspace_id", "d.updated_by_member_id"),
    )
}

fn internal_corrupt() -> AppError {
    AppError::internal(ErrorCode::DsrUnavailable)
}

pub async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct SettingsRow {
    retention_days: Option<i32>,
    updated_at: DateTime<Utc>,
}

fn decode_retention_days(raw: Option<i32>) -> Result<Option<u16>, AppError> {
    raw.map(|days| u16::try_from(days).map_err(|_| internal_corrupt()))
        .transpose()
}

pub async fn read_settings(
    connection: &mut PgConnection,
    workspace_id: &str,
    server_due_soon: Option<DueSoonWindow>,
) -> Result<DsrSettings, AppError> {
    let row = sqlx::query_as::<_, SettingsRow>(
        "SELECT retention_days, updated_at
         FROM dsr_workspace_settings
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let (retention_days, updated_at) = match row {
        Some(row) => (
            decode_retention_days(row.retention_days)?,
            Some(row.updated_at),
        ),
        None => (None, None),
    };
    Ok(DsrSettings {
        due_soon_days: server_due_soon.map(DueSoonWindow::days),
        retention_days,
        updated_at,
    })
}

pub async fn upsert_settings(
    connection: &mut PgConnection,
    member: &Member,
    retention_days: Option<u16>,
    server_due_soon: Option<DueSoonWindow>,
) -> Result<DsrSettings, AppError> {
    let row = sqlx::query_as::<_, SettingsRow>(
        "INSERT INTO dsr_workspace_settings (workspace_id, retention_days, updated_by_member_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO UPDATE
         SET retention_days = EXCLUDED.retention_days,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()
         RETURNING retention_days, updated_at",
    )
    .bind(&member.workspace_id)
    .bind(retention_days.map(i32::from))
    .bind(&member.member_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_settings_updated",
        None,
    )
    .await?;
    Ok(DsrSettings {
        due_soon_days: server_due_soon.map(DueSoonWindow::days),
        retention_days: decode_retention_days(row.retention_days)?,
        updated_at: Some(row.updated_at),
    })
}

pub async fn record_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    kind: &str,
    dsr_id: Option<i64>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(kind)
    .bind(dsr_id.map(|id| id.to_string()))
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn record_dsr_event(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
    kind: DsrEventKind,
    actor_member_id: &str,
    detail: Value,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO dsr_events (workspace_id, dsr_id, kind, actor_member_id, detail)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .bind(kind.as_str())
    .bind(actor_member_id)
    .bind(sqlx::types::Json(detail))
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

pub async fn record_reviewer_read(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    dsr_id: i64,
) -> Result<(), AppError> {
    if reader != Reader::Reviewer {
        return Ok(());
    }
    let recorded = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         SELECT selected.workspace_id, $3::text, 'audit_dsr_read', selected.engagement_id, selected.dsr_id::text
         FROM audit_engagement_data_subject_requests selected
         WHERE (selected.workspace_id, selected.dsr_id) = ($1, $2) AND {reviewed}
         ORDER BY selected.engagement_id",
        reviewed = reviewed_by("selected", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    if recorded == 0 {
        return Err(not_found());
    }
    Ok(())
}

#[derive(FromRow)]
struct RawCounts {
    total: i64,
    open: i64,
    on_track: i64,
    due_soon: i64,
    overdue: i64,
    closed_on_time: i64,
    closed_late: i64,
    eligible_for_retention: i64,
}

/// The register's queue counts (open, due soon, overdue and closed on time or late) for the
/// reader's scope: the whole workspace for an operator, selected requests for a reviewer. The
/// register and the GDPR overview both read them here, so both count the same requests.
pub async fn queue_counts(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    settings: &DsrSettings,
) -> Result<DsrQueueCounts, AppError> {
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let scope_where = format!(
        "d.workspace_id = $1 AND ($2::text IS NULL OR {})",
        selected_for("d", "$2")
    );
    let qstate = queue_state_sql("d", "$3");
    let pause_join = pause_aggregate_join("d");

    let raw_counts = sqlx::query_as::<_, RawCounts>(sqlx::AssertSqlSafe(format!(
        "SELECT
            COUNT(*)::bigint AS total,
            COUNT(*) FILTER (WHERE d.closed_at IS NULL)::bigint AS open,
            COUNT(*) FILTER (WHERE {qstate} = 'on_track')::bigint AS on_track,
            COUNT(*) FILTER (WHERE {qstate} = 'due_soon')::bigint AS due_soon,
            COUNT(*) FILTER (WHERE {qstate} = 'overdue')::bigint AS overdue,
            COUNT(*) FILTER (WHERE {qstate} = 'closed_on_time')::bigint AS closed_on_time,
            COUNT(*) FILTER (WHERE {qstate} = 'closed_late')::bigint AS closed_late,
            COUNT(*) FILTER (
                WHERE $4::integer IS NOT NULL
                  AND d.closed_at IS NOT NULL
                  AND d.anonymised_at IS NULL
                  AND (d.responded_on + $4::integer) <= {TODAY_UTC}
            )::bigint AS eligible_for_retention
         FROM data_subject_requests d
         {pause_join}
         WHERE {scope_where}"
    )))
    .bind(&member.workspace_id)
    .bind(reviewer)
    .bind(settings.due_soon_days.map(i32::from))
    .bind(settings.retention_days.map(i32::from))
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(DsrQueueCounts {
        total: raw_counts.total,
        open: raw_counts.open,
        on_track: raw_counts.on_track,
        due_soon: raw_counts.due_soon,
        overdue: raw_counts.overdue,
        closed_on_time: raw_counts.closed_on_time,
        closed_late: raw_counts.closed_late,
        eligible_for_retention: raw_counts.eligible_for_retention,
    })
}

/// One page of the register. A reviewer's list read is not recorded as an access event, although
/// a matching row shows one sentence of its summary: the engagement's selection events already say
/// which requests the reviewer can read, and opening one records `audit_dsr_read`
/// (`record_reviewer_read`). See "What an external reviewer's reads record" in docs/permissions.md.
pub async fn list(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    settings: &DsrSettings,
    query: &ListDsrQuery,
) -> Result<
    (
        DsrQueueCounts,
        Vec<DataSubjectRequestSummary>,
        i64,
        Option<String>,
    ),
    AppError,
> {
    let (before, offset) = page_start(query.before.as_deref(), query.page.as_deref())?;
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.contains('\0')) {
        return Err(invalid());
    }
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let scope_where = format!(
        "d.workspace_id = $1 AND ($2::text IS NULL OR {})",
        selected_for("d", "$2")
    );
    let qstate = queue_state_sql("d", "$3");
    let pause_join = pause_aggregate_join("d");

    let counts = queue_counts(&mut *connection, member, reader, settings).await?;

    let queue_state_filter = query.queue_state.map(|state| match state {
        DsrQueueState::OnTrack => "on_track",
        DsrQueueState::DueSoon => "due_soon",
        DsrQueueState::Overdue => "overdue",
        DsrQueueState::ClosedOnTime => "closed_on_time",
        DsrQueueState::ClosedLate => "closed_late",
    });
    let request_type_filter = query.request_type.map(DsrRightType::as_str);
    let verification_filter = query.verification_status.map(DsrVerificationStatus::as_str);
    let outcome_filter = query.outcome.map(DsrOutcome::as_str);

    let filter_where = format!(
        "{scope_where}
         AND ($4::text IS NULL OR {qstate} = $4)
         AND ($5::text IS NULL OR $5 = ANY(d.request_types))
         AND ($6::text IS NULL OR d.identity_verification_status = $6)
         AND ($7::text IS NULL OR d.outcome = $7)
         AND ($8::text IS NULL OR strpos(lower(d.requester_ref), lower($8)) > 0 OR strpos(lower(d.summary), lower($8)) > 0)"
    );

    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*)::bigint
         FROM data_subject_requests d
         {pause_join}
         WHERE {filter_where}"
    )))
    .bind(&member.workspace_id)
    .bind(reviewer)
    .bind(settings.due_soon_days.map(i32::from))
    .bind(queue_state_filter)
    .bind(request_type_filter)
    .bind(verification_filter)
    .bind(outcome_filter)
    .bind(search)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let raw_rows = sqlx::query_as::<_, RawDsrRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {cols}
         FROM data_subject_requests d
         {pause_join}
         WHERE {filter_where} AND ($9::bigint IS NULL OR d.id < $9)
         ORDER BY d.id DESC
         LIMIT $10 OFFSET $11",
        cols = dsr_select_columns(),
    )))
    .bind(&member.workspace_id)
    .bind(reviewer)
    .bind(settings.due_soon_days.map(i32::from))
    .bind(queue_state_filter)
    .bind(request_type_filter)
    .bind(verification_filter)
    .bind(outcome_filter)
    .bind(search)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(offset)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let today = today_utc(connection).await?;
    let mut requests = raw_rows
        .into_iter()
        .map(|row| row.into_summary(today, settings.due_soon_days))
        .collect::<Result<Vec<_>, _>>()?;
    let next_before = if requests.len() > PAGE_SIZE {
        requests.truncate(PAGE_SIZE);
        requests.last().map(|row| row.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut requests);
    Ok((counts, requests, total, next_before))
}

#[derive(FromRow)]
struct RawPauseRow {
    id: i64,
    note: Option<String>,
    paused_on: NaiveDate,
    resumed_on: Option<NaiveDate>,
    paused_days: Option<i32>,
    #[sqlx(json)]
    paused_by: PersonRef,
    #[sqlx(json(nullable))]
    resumed_by: Option<PersonRef>,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct RawSystemRow {
    scope_entry_id: i64,
    name: String,
    kind: String,
    execution_status: String,
    completed_on: Option<NaiveDate>,
    note: Option<String>,
    #[sqlx(json(nullable))]
    remediation_task: Option<FindingRemediation>,
}

#[derive(FromRow)]
struct RawEventRow {
    id: i64,
    kind: String,
    #[sqlx(json)]
    actor: PersonRef,
    occurred_at: DateTime<Utc>,
    #[sqlx(json)]
    detail: Value,
}

#[derive(FromRow)]
struct RawRequesterRow {
    full_name: Option<String>,
    contact_email: Option<String>,
    contact_details: Option<String>,
    identifying_notes: Option<String>,
    updated_at: DateTime<Utc>,
}

/// Events that name the audit engagement a request was selected for or taken from. An audit team
/// does not read them.
const SELECTION_EVENTS: [&str; 2] = [
    DsrEventKind::EngagementSelected.as_str(),
    DsrEventKind::EngagementRemoved.as_str(),
];

async fn load_event_page(
    connection: &mut PgConnection,
    workspace_id: &str,
    reader: Reader,
    dsr_id: i64,
    before: Option<i64>,
) -> Result<(Vec<DsrAuditEvent>, i64, Option<String>), AppError> {
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM dsr_events
         WHERE workspace_id = $1 AND dsr_id = $2 AND ($3 OR kind <> ALL($4))",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .bind(reader == Reader::Operator)
    .bind(SELECTION_EVENTS)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let raw_events = sqlx::query_as::<_, RawEventRow>(sqlx::AssertSqlSafe(format!(
        "SELECT e.id, e.kind, {actor} AS actor, e.occurred_at, e.detail
         FROM dsr_events e
         WHERE e.workspace_id = $1 AND e.dsr_id = $2
           AND ($3::bigint IS NULL OR e.id < $3)
           AND ($5 OR e.kind <> ALL($6))
         ORDER BY e.id DESC
         LIMIT $4",
        actor = person_json("e.workspace_id", "e.actor_member_id"),
    )))
    .bind(workspace_id)
    .bind(dsr_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(reader == Reader::Operator)
    .bind(SELECTION_EVENTS)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut events = raw_events
        .into_iter()
        .map(|mut row| {
            let kind = DsrEventKind::parse(&row.kind).ok_or_else(internal_corrupt)?;
            privacy::identify_actor(&mut row.actor);
            Ok(DsrAuditEvent {
                id: row.id.to_string(),
                kind,
                actor: row.actor,
                occurred_at: row.occurred_at,
                detail: row.detail,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    let next_before = if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        events.last().map(|event| event.id.clone())
    } else {
        None
    };
    Ok((events, total, next_before))
}

pub async fn list_events(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    dsr_id: i64,
    before: Option<i64>,
) -> Result<(Vec<DsrAuditEvent>, i64, Option<String>), AppError> {
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let visible: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
            SELECT 1 FROM data_subject_requests d
            WHERE d.workspace_id = $1 AND d.id = $2
              AND ($3::text IS NULL OR {selected})
        )",
        selected = selected_for("d", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(reviewer)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !visible {
        return Err(not_found());
    }
    let (mut events, total, next_before) =
        load_event_page(connection, &member.workspace_id, reader, dsr_id, before).await?;
    people::as_seen_by(member.role, &mut events);
    Ok((events, total, next_before))
}

pub async fn read_requester_details_only(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<(String, Option<DateTime<Utc>>, Option<RequesterDetails>), AppError> {
    let header = sqlx::query_as::<_, (String, Option<DateTime<Utc>>)>(
        "SELECT requester_ref, anonymised_at
         FROM data_subject_requests
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let details = sqlx::query_as::<_, RawRequesterRow>(
        "SELECT full_name, contact_email, contact_details, identifying_notes, updated_at
         FROM data_subject_request_requesters
         WHERE workspace_id = $1 AND dsr_id = $2",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|row| RequesterDetails {
        full_name: row.full_name,
        contact_email: row.contact_email,
        contact_details: row.contact_details,
        identifying_notes: row.identifying_notes,
        updated_at: row.updated_at,
    });
    Ok((header.0, header.1, details))
}

pub async fn load_detail(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    settings: &DsrSettings,
    dsr_id: i64,
) -> Result<DataSubjectRequestDetail, AppError> {
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let pause_join = pause_aggregate_join("d");
    let raw = sqlx::query_as::<_, RawDsrRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {cols}
         FROM data_subject_requests d
         {pause_join}
         WHERE d.workspace_id = $1 AND d.id = $2
           AND ($3::text IS NULL OR {selected})",
        cols = dsr_select_columns(),
        selected = selected_for("d", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(reviewer)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let today = today_utc(connection).await?;
    let identity_verification_method = raw.identity_verification_method.clone();
    let identity_verified_on = raw.identity_verified_on;
    let extension_reason = raw.extension_reason.clone();
    let extension_notified_on = raw.extension_notified_on;
    let extended_due_on = raw.extended_due_on;
    let steps = DsrWorkflowSteps {
        intake_done: raw.step_intake_done,
        verification_done: raw.step_verification_done,
        assessment_done: raw.step_assessment_done,
        execution_done: raw.step_execution_done,
        delivery_done: raw.step_delivery_done,
    };
    let art19_recipients_note = raw.art19_recipients_note.clone();
    let art19_notified_on = raw.art19_notified_on;
    let third_party_rights_redacted = raw.third_party_rights_redacted;
    let refusal_reason = raw.refusal_reason.clone();
    let refusal_legal_basis = raw.refusal_legal_basis.clone();
    let response_evidence_ref = raw.response_evidence_ref.clone();
    let effective_due_on_at_close = raw.effective_due_on_at_close;
    let closed_by = raw.closed_by.clone();
    let accepted_at = raw.accepted_at;
    let accepted_by = raw.accepted_by.clone();
    let anonymised_by = raw.anonymised_by.clone();
    let mut created_by = raw.created_by.clone();
    let mut updated_by = raw.updated_by.clone();
    privacy::identify_actor(&mut created_by);
    privacy::identify_actor(&mut updated_by);
    let completed_pause_days_for_notice = raw.completed_pause_days;

    let base = raw.into_summary(today, settings.due_soon_days)?;
    let extension_notice_due_on =
        add_pause_days(base.initial_due_on, completed_pause_days_for_notice)
            .map_err(deadline_error)?;

    let raw_pauses = sqlx::query_as::<_, RawPauseRow>(sqlx::AssertSqlSafe(format!(
        "SELECT p.id, p.note, p.paused_on, p.resumed_on, p.paused_days,
                {paused_by} AS paused_by, {resumed_by} AS resumed_by, p.created_at
         FROM dsr_clock_pauses p
         WHERE p.workspace_id = $1 AND p.dsr_id = $2
         ORDER BY p.id ASC",
        paused_by = person_json("p.workspace_id", "p.paused_by_member_id"),
        resumed_by = person_json("p.workspace_id", "p.resumed_by_member_id"),
    )))
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let pauses: Vec<DsrClockPause> = raw_pauses
        .into_iter()
        .map(|row| DsrClockPause {
            id: row.id.to_string(),
            reason: DsrPauseReason::IdentityVerificationWait,
            note: row.note,
            paused_on: row.paused_on,
            resumed_on: row.resumed_on,
            paused_days: row.paused_days,
            paused_by: row.paused_by,
            resumed_by: row.resumed_by,
            created_at: row.created_at,
        })
        .collect();
    let active_pause = pauses
        .iter()
        .find(|pause| pause.resumed_on.is_none())
        .cloned();

    let raw_systems = sqlx::query_as::<_, RawSystemRow>(sqlx::AssertSqlSafe(format!(
        "SELECT s.scope_entry_id, entry.name, entry.kind::text AS kind,
                s.execution_status, s.completed_on, s.note,
                {remediation_task} AS remediation_task
         FROM dsr_affected_systems s
         JOIN program_scope_current_entries entry
           ON (entry.workspace_id, entry.id) = (s.workspace_id, s.scope_entry_id)
         WHERE s.workspace_id = $1 AND s.dsr_id = $2
         ORDER BY entry.name ASC, s.scope_entry_id ASC",
        remediation_task = finding_remediation_json("s"),
    )))
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let affected_systems = raw_systems
        .into_iter()
        .map(|row| {
            let execution_status = DsrSystemExecutionStatus::parse(&row.execution_status)
                .ok_or_else(internal_corrupt)?;
            Ok(DsrAffectedSystem {
                scope_entry_id: row.scope_entry_id.to_string(),
                name: row.name,
                kind: row.kind,
                execution_status,
                completed_on: row.completed_on,
                note: row.note,
                remediation_task: row.remediation_task,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;

    let selected_engagement_ids = if reader == Reader::Operator {
        sqlx::query_scalar::<_, String>(
            "SELECT engagement_id
             FROM audit_engagement_data_subject_requests
             WHERE workspace_id = $1 AND dsr_id = $2
             ORDER BY engagement_id ASC",
        )
        .bind(&member.workspace_id)
        .bind(dsr_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        Vec::new()
    };

    let (events, events_total, events_next_before) =
        load_event_page(connection, &member.workspace_id, reader, dsr_id, None).await?;

    // CRITICAL PRIVACY BOUNDARY: Only query the restricted requester table when the caller holds
    // `privacy:workspace`. Non-privacy operators and external reviewers never touch it.
    let requester_details = if member.has_privacy() {
        sqlx::query_as::<_, RawRequesterRow>(
            "SELECT full_name, contact_email, contact_details, identifying_notes, updated_at
             FROM data_subject_request_requesters
             WHERE workspace_id = $1 AND dsr_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(dsr_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .map(|row| RequesterDetails {
            full_name: row.full_name,
            contact_email: row.contact_email,
            contact_details: row.contact_details,
            identifying_notes: row.identifying_notes,
            updated_at: row.updated_at,
        })
    } else {
        None
    };

    let erasure_tombstones = load_dsr_tombstones(connection, &member.workspace_id, dsr_id).await?;
    let erasure_retained_items =
        load_dsr_retained_items(connection, &member.workspace_id, dsr_id).await?;
    // An address can be the requester's, so an anonymised request names no account.
    let mut erasure_kept_accounts = if member.has_privacy() && base.anonymised_at.is_none() {
        load_dsr_kept_accounts(connection, &member.workspace_id, dsr_id).await?
    } else {
        Vec::new()
    };
    let erasure_kept_count = erasure_kept_accounts
        .iter()
        .map(|account| &account.group_id)
        .collect::<BTreeSet<_>>()
        .len();
    if !reads_class(member, EvidenceRetentionClass::PeopleRecords) {
        erasure_kept_accounts.clear();
    }

    let mut detail = DataSubjectRequestDetail {
        base,
        identity_verification_method,
        identity_verified_on,
        extension_reason,
        extension_notified_on,
        extended_due_on,
        extension_notice_due_on,
        deadline_rule_summary: DEADLINE_RULE_SUMMARY.to_owned(),
        pauses,
        active_pause,
        steps,
        art19_recipients_note,
        art19_notified_on,
        third_party_rights_redacted,
        refusal_reason,
        refusal_legal_basis,
        response_evidence_ref,
        effective_due_on_at_close,
        closed_by,
        accepted_at,
        accepted_by,
        anonymised_by,
        created_by,
        updated_by,
        affected_systems,
        selected_engagement_ids,
        events,
        events_total,
        events_next_before,
        requester_details,
        erasure_tombstones,
        erasure_retained_items,
        erasure_kept_accounts,
        erasure_kept_count,
    };
    people::as_seen_by(member.role, [&mut detail]);
    Ok(detail)
}

pub struct CreateParams {
    pub request_id: String,
    pub request_digest: [u8; 32],
    pub requester_ref: Option<String>,
    pub received_on: NaiveDate,
    pub intake_channel: DsrIntakeChannel,
    pub processing_role: DsrProcessingRole,
    pub requester_type: DsrRequesterType,
    pub request_types: Vec<DsrRightType>,
    pub summary: String,
    pub owner_member_id: String,
    pub identity_verification_status: DsrVerificationStatus,
    pub identity_verification_method: Option<String>,
    pub affected_system_ids: Vec<i64>,
    pub requester_details: Option<RequesterDetailsInput>,
}

pub(crate) enum Intake<'a> {
    Member(&'a Member),
    TrustCenter(&'a str),
}

pub(crate) async fn create(
    connection: &mut PgConnection,
    intake: Intake<'_>,
    params: CreateParams,
) -> Result<(StatusCode, i64), AppError> {
    let (workspace_id, actor_id, owners) = match intake {
        Intake::Member(member) => (
            member.workspace_id.as_str(),
            member.member_id.as_str(),
            DSR_OWNERS,
        ),
        Intake::TrustCenter(slug) => (slug, privacy::TRUST_CENTER_ACTOR, PRIVACY),
    };
    if let Some((existing_id, existing_digest)) = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest
         FROM data_subject_requests
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(workspace_id)
    .bind(actor_id)
    .bind(&params.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if existing_digest.as_slice() == params.request_digest.as_slice() {
            return Ok((StatusCode::OK, existing_id));
        }
        return Err(conflict(ErrorCode::RequestIdReused));
    }

    if params.received_on > today_utc(connection).await? {
        return Err(invalid());
    }

    access::require_admitted_member(connection, workspace_id, &params.owner_member_id, &owners)
        .await?;

    verify_scope_entries(connection, workspace_id, &params.affected_system_ids).await?;

    let initial_due_on = compute_initial_due_on(params.received_on).map_err(deadline_error)?;
    let requester_ref = match params.requester_ref {
        Some(value) => value,
        None => {
            let token = access::random_token().map_err(|_| internal_corrupt())?;
            format!(
                "DSR-{}-{}",
                params.received_on.format("%Y"),
                token[..8].to_ascii_uppercase()
            )
        }
    };
    let art19_applicable = params
        .request_types
        .iter()
        .any(|right| right.requires_art19_check());
    let art19_notice_status = if art19_applicable {
        DsrArt19Status::Pending
    } else {
        DsrArt19Status::NotApplicable
    };
    let step_verification_done = params
        .identity_verification_status
        .satisfies_verification_step();
    let identity_verified_on =
        if params.identity_verification_status == DsrVerificationStatus::Verified {
            Some(today_utc(connection).await?)
        } else {
            None
        };
    let right_strings: Vec<String> = params
        .request_types
        .iter()
        .map(|right| right.as_str().to_owned())
        .collect();

    let inserted_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO data_subject_requests (
            workspace_id, requester_ref, received_on, intake_channel, processing_role,
            requester_type, request_types, summary, owner_member_id,
            identity_verification_status, identity_verification_method, identity_verified_on,
            initial_due_on, step_intake_done, step_verification_done,
            art19_applicable, art19_notice_status,
            created_by_member_id, updated_by_member_id, request_id, request_digest
         ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9,
            $10, $11, $12,
            $13, true, $14,
            $15, $16,
            $17, $17, $18, $19
         )
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(workspace_id)
    .bind(&requester_ref)
    .bind(params.received_on)
    .bind(params.intake_channel.as_str())
    .bind(params.processing_role.as_str())
    .bind(params.requester_type.as_str())
    .bind(&right_strings)
    .bind(&params.summary)
    .bind(&params.owner_member_id)
    .bind(params.identity_verification_status.as_str())
    .bind(params.identity_verification_method.as_deref())
    .bind(identity_verified_on)
    .bind(initial_due_on)
    .bind(step_verification_done)
    .bind(art19_applicable)
    .bind(art19_notice_status.as_str())
    .bind(actor_id)
    .bind(&params.request_id)
    .bind(params.request_digest.as_slice())
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let dsr_id = if let Some(id) = inserted_id {
        id
    } else if let Some((existing_id, existing_digest)) = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest
         FROM data_subject_requests
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(workspace_id)
    .bind(actor_id)
    .bind(&params.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if existing_digest.as_slice() == params.request_digest.as_slice() {
            return Ok((StatusCode::OK, existing_id));
        }
        return Err(conflict(ErrorCode::RequestIdReused));
    } else {
        return Err(conflict(ErrorCode::RequesterRefAlreadyExists));
    };

    if let Some(details) = params.requester_details {
        upsert_requester_details(connection, workspace_id, actor_id, dsr_id, Some(details)).await?;
    }

    replace_affected_systems(
        connection,
        workspace_id,
        dsr_id,
        &params.affected_system_ids,
    )
    .await?;

    record_dsr_event(
        connection,
        workspace_id,
        dsr_id,
        DsrEventKind::Created,
        actor_id,
        json!({
            "requesterRef": requester_ref,
            "receivedOn": params.received_on,
            "initialDueOn": initial_due_on,
            "requestTypes": right_strings,
        }),
    )
    .await?;
    record_activity(
        connection,
        workspace_id,
        actor_id,
        "dsr_created",
        Some(dsr_id),
    )
    .await?;

    Ok((StatusCode::CREATED, dsr_id))
}

async fn verify_scope_entries(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
) -> Result<(), AppError> {
    if ids.is_empty() {
        return Ok(());
    }
    let found: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM program_scope_entries
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(workspace_id)
    .bind(ids)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if found as usize != ids.len() {
        return Err(not_found());
    }
    Ok(())
}

async fn replace_affected_systems(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
    ids: &[i64],
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM dsr_affected_systems
         WHERE workspace_id = $1 AND dsr_id = $2 AND NOT (scope_entry_id = ANY($3))",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .bind(ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if !ids.is_empty() {
        sqlx::query(
            "INSERT INTO dsr_affected_systems (workspace_id, dsr_id, scope_entry_id)
             SELECT $1, $2, scope_id FROM unnest($3::bigint[]) AS scope_id
             ON CONFLICT (workspace_id, dsr_id, scope_entry_id) DO NOTHING",
        )
        .bind(workspace_id)
        .bind(dsr_id)
        .bind(ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

async fn upsert_requester_details(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_id: &str,
    dsr_id: i64,
    details: Option<RequesterDetailsInput>,
) -> Result<(), AppError> {
    match details {
        Some(details) => {
            sqlx::query(
                "INSERT INTO data_subject_request_requesters (
                    workspace_id, dsr_id, full_name, contact_email, contact_details,
                    identifying_notes, updated_by_member_id
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (workspace_id, dsr_id) DO UPDATE
                 SET full_name = EXCLUDED.full_name,
                     contact_email = EXCLUDED.contact_email,
                     contact_details = EXCLUDED.contact_details,
                     identifying_notes = EXCLUDED.identifying_notes,
                     updated_by_member_id = EXCLUDED.updated_by_member_id,
                     updated_at = statement_timestamp()",
            )
            .bind(workspace_id)
            .bind(dsr_id)
            .bind(details.full_name.as_deref())
            .bind(details.contact_email.as_deref())
            .bind(details.contact_details.as_deref())
            .bind(details.identifying_notes.as_deref())
            .bind(actor_id)
            .execute(connection)
            .await
            .map_err(errors::database_input)?;
        }
        None => {
            sqlx::query(
                "DELETE FROM data_subject_request_requesters
                 WHERE workspace_id = $1 AND dsr_id = $2",
            )
            .bind(workspace_id)
            .bind(dsr_id)
            .execute(connection)
            .await
            .map_err(errors::database_input)?;
        }
    }
    Ok(())
}

#[derive(FromRow)]
struct LockedDsr {
    received_on: NaiveDate,
    initial_due_on: NaiveDate,
    extension_months: i32,
    extended_due_on: Option<NaiveDate>,
    closed_at: Option<DateTime<Utc>>,
    anonymised_at: Option<DateTime<Utc>>,
    identity_verification_status: String,
    art19_applicable: bool,
    art19_notice_status: String,
    request_types: Vec<String>,
    owner_member_id: String,
    accepted_at: Option<DateTime<Utc>>,
    accepted_by_member_id: Option<String>,
    accept_request_id: Option<String>,
    accept_request_digest: Option<Vec<u8>>,
    updated_at: DateTime<Utc>,
}

async fn lock_dsr(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<LockedDsr, AppError> {
    sqlx::query_as::<_, LockedDsr>(
        "SELECT received_on, initial_due_on, extension_months, extended_due_on,
                closed_at, anonymised_at, identity_verification_status,
                art19_applicable, art19_notice_status,
                request_types, owner_member_id,
                accepted_at, accepted_by_member_id, accept_request_id, accept_request_digest,
                updated_at
         FROM data_subject_requests
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// Refuses a save made on a version of the request that someone changed since; without `expected` nothing is compared.
fn require_unchanged(locked: &LockedDsr, expected: Option<DateTime<Utc>>) -> Result<(), AppError> {
    if expected.is_some_and(|read| read != locked.updated_at) {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    Ok(())
}

pub struct UpdateParams {
    pub expected_updated_at: DateTime<Utc>,
    pub intake_channel: DsrIntakeChannel,
    pub processing_role: DsrProcessingRole,
    pub requester_type: DsrRequesterType,
    pub request_types: Vec<DsrRightType>,
    pub summary: String,
    pub owner_member_id: String,
    pub affected_system_ids: Vec<i64>,
    pub update_requester_details: Option<Option<RequesterDetailsInput>>,
}

pub async fn update(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    params: UpdateParams,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    require_unchanged(&locked, Some(params.expected_updated_at))?;
    access::require_admitted_member(
        connection,
        &member.workspace_id,
        &params.owner_member_id,
        &DSR_OWNERS,
    )
    .await?;
    verify_scope_entries(
        connection,
        &member.workspace_id,
        &params.affected_system_ids,
    )
    .await?;

    let mut newly_added_systems: Vec<i64> = Vec::new();
    let mut accepted_due_on: Option<NaiveDate> = None;
    if locked.accepted_at.is_some() {
        if !params
            .request_types
            .iter()
            .any(|right| right.requires_system_tasks())
        {
            return Err(conflict(ErrorCode::DsrNotActionable));
        }
        let existing_systems = sqlx::query_as::<_, (i64, Option<i64>)>(
            "SELECT scope_entry_id, remediation_task_id
             FROM dsr_affected_systems
             WHERE workspace_id = $1 AND dsr_id = $2
             ORDER BY scope_entry_id ASC
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(dsr_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let requested_set: BTreeSet<i64> = params.affected_system_ids.iter().copied().collect();
        let existing_set: BTreeSet<i64> = existing_systems.iter().map(|(id, _)| *id).collect();
        if existing_systems
            .iter()
            .any(|(scope_id, task_id)| task_id.is_some() && !requested_set.contains(scope_id))
        {
            return Err(conflict(ErrorCode::DsrSystemHasTask));
        }
        newly_added_systems = params
            .affected_system_ids
            .iter()
            .copied()
            .filter(|scope_id| !existing_set.contains(scope_id))
            .collect();
        if !newly_added_systems.is_empty() {
            if access::require_admitted_member(
                connection,
                &member.workspace_id,
                &params.owner_member_id,
                &REMEDIATION_OWNERS,
            )
            .await
            .is_err()
            {
                return Err(invalid_code(ErrorCode::InvalidRemediationOwner));
            }
            let paused = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
            let active_paused_on = active_pause(connection, &member.workspace_id, dsr_id)
                .await?
                .map(|(_, paused_on)| paused_on);
            let today = today_utc(connection).await?;
            let (due_on, _) = compute_effective_due_on(
                locked.initial_due_on,
                locked.extended_due_on,
                paused,
                active_paused_on,
                today,
            )
            .map_err(deadline_error)?;
            accepted_due_on = Some(due_on);
        }
    }

    let art19_applicable = params
        .request_types
        .iter()
        .any(|right| right.requires_art19_check());
    let art19_notice_status = if !art19_applicable {
        DsrArt19Status::NotApplicable.as_str().to_owned()
    } else if locked.art19_notice_status == "not_applicable" {
        DsrArt19Status::Pending.as_str().to_owned()
    } else {
        locked.art19_notice_status
    };
    let right_strings: Vec<String> = params
        .request_types
        .iter()
        .map(|right| right.as_str().to_owned())
        .collect();

    sqlx::query(
        "UPDATE data_subject_requests
         SET intake_channel = $3,
             processing_role = $4,
             requester_type = $5,
             request_types = $6,
             summary = $7,
             owner_member_id = $8,
             art19_applicable = $9,
             art19_notice_status = $10,
             art19_recipients_note = CASE WHEN $9 THEN art19_recipients_note ELSE NULL END,
             art19_notified_on = CASE WHEN $9 THEN art19_notified_on ELSE NULL END,
             updated_by_member_id = $11,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(params.intake_channel.as_str())
    .bind(params.processing_role.as_str())
    .bind(params.requester_type.as_str())
    .bind(&right_strings)
    .bind(&params.summary)
    .bind(&params.owner_member_id)
    .bind(art19_applicable)
    .bind(&art19_notice_status)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if let Some(details) = params.update_requester_details {
        upsert_requester_details(
            connection,
            &member.workspace_id,
            &member.member_id,
            dsr_id,
            details,
        )
        .await?;
    }
    replace_affected_systems(
        connection,
        &member.workspace_id,
        dsr_id,
        &params.affected_system_ids,
    )
    .await?;

    if let Some(due_on) = accepted_due_on {
        for scope_id in newly_added_systems {
            let task_id = open_dsr_system_task(
                connection,
                &member.workspace_id,
                &member.member_id,
                dsr_id,
                scope_id,
                &params.owner_member_id,
                due_on,
            )
            .await
            .map_err(errors::database_input)?;
            sqlx::query(
                "UPDATE dsr_affected_systems
                 SET remediation_task_id = $4,
                     execution_status = 'pending',
                     completed_on = NULL
                 WHERE workspace_id = $1 AND dsr_id = $2 AND scope_entry_id = $3",
            )
            .bind(&member.workspace_id)
            .bind(dsr_id)
            .bind(scope_id)
            .bind(task_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
        }
    }

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::Edited,
        &member.member_id,
        json!({ "requestTypes": right_strings }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_updated",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn change_owner(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    owner_member_id: &str,
) -> Result<(), AppError> {
    let _locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    access::require_admitted_member(
        connection,
        &member.workspace_id,
        owner_member_id,
        &DSR_OWNERS,
    )
    .await?;

    sqlx::query(
        "UPDATE data_subject_requests
         SET owner_member_id = $3,
             updated_by_member_id = $4,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(owner_member_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::OwnerChanged,
        &member.member_id,
        json!({ "ownerMemberId": owner_member_id }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_updated",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn update_identity(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    expected_updated_at: Option<DateTime<Utc>>,
    status: DsrVerificationStatus,
    method: Option<Option<String>>,
    verified_on: Option<NaiveDate>,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    require_unchanged(&locked, expected_updated_at)?;
    let today = today_utc(connection).await?;
    let verified_date = match (status, verified_on) {
        (DsrVerificationStatus::Verified, Some(day)) => {
            validate_date(day)?;
            if day < locked.received_on {
                return Err(invalid());
            }
            Some(day)
        }
        (DsrVerificationStatus::Verified, None) => Some(today.max(locked.received_on)),
        (_, Some(_)) => return Err(invalid()),
        (_, None) => None,
    };

    // If identity verification completes while an identity-verification pause is active, close the
    // pause on the verification date so the exact pause days are locked into the audit trail.
    if status.satisfies_verification_step()
        && let Some((pause_id, paused_on)) =
            active_pause(connection, &member.workspace_id, dsr_id).await?
    {
        let resume_day = verified_date.unwrap_or_else(|| today.max(paused_on));
        let days = pause_interval_days(paused_on, resume_day)
            .map_err(|_| invalid_code(ErrorCode::InvalidResumeDate))?;
        let completed = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
        let total_completed = sum_pause_days([completed, days]).map_err(deadline_error)?;
        let (effective_due_on, _) = compute_effective_due_on(
            locked.initial_due_on,
            locked.extended_due_on,
            total_completed,
            None,
            today,
        )
        .map_err(deadline_error)?;
        sqlx::query(
            "UPDATE dsr_clock_pauses
             SET resumed_on = $4, resumed_by_member_id = $5
             WHERE workspace_id = $1 AND dsr_id = $2 AND id = $3",
        )
        .bind(&member.workspace_id)
        .bind(dsr_id)
        .bind(pause_id)
        .bind(resume_day)
        .bind(&member.member_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
        if locked.accepted_at.is_some() {
            sync_dsr_task_due_dates(connection, &member.workspace_id, dsr_id, effective_due_on)
                .await
                .map_err(errors::database_unavailable)?;
        }
        record_dsr_event(
            connection,
            &member.workspace_id,
            dsr_id,
            DsrEventKind::ClockResumed,
            &member.member_id,
            json!({ "resumedOn": resume_day, "pausedDays": days }),
        )
        .await?;
    }

    let (method_set, method_value) = match method {
        Some(value) => (true, value),
        None => (false, None),
    };
    sqlx::query(
        "UPDATE data_subject_requests
         SET identity_verification_status = $3,
             identity_verification_method = CASE WHEN $4 THEN $5 ELSE identity_verification_method END,
             identity_verified_on = $6,
             step_verification_done = $7,
             updated_by_member_id = $8,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(status.as_str())
    .bind(method_set)
    .bind(method_value.as_deref())
    .bind(verified_date)
    .bind(status.satisfies_verification_step())
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::IdentityUpdated,
        &member.member_id,
        json!({ "status": status.as_str(), "verifiedOn": verified_date }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_identity_updated",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

async fn active_pause(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<Option<(i64, NaiveDate)>, AppError> {
    sqlx::query_as::<_, (i64, NaiveDate)>(
        "SELECT id, paused_on
         FROM dsr_clock_pauses
         WHERE workspace_id = $1 AND dsr_id = $2 AND resumed_on IS NULL",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn completed_pause_days(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<i64, AppError> {
    let intervals: Vec<i64> = sqlx::query_scalar(
        "SELECT paused_days::bigint
         FROM dsr_clock_pauses
         WHERE workspace_id = $1 AND dsr_id = $2 AND paused_days IS NOT NULL",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    sum_pause_days(intervals).map_err(deadline_error)
}

pub async fn pause_clock(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    reason: DsrPauseReason,
    paused_on: NaiveDate,
    note: Option<String>,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    if matches!(
        locked.identity_verification_status.as_str(),
        "verified" | "not_needed"
    ) {
        return Err(conflict(ErrorCode::IdentityAlreadyVerified));
    }
    if paused_on < locked.received_on {
        return Err(invalid_code(ErrorCode::InvalidPauseDate));
    }
    if active_pause(connection, &member.workspace_id, dsr_id)
        .await?
        .is_some()
    {
        return Err(conflict(ErrorCode::ClockAlreadyPaused));
    }
    let last_resumed_on: Option<NaiveDate> = sqlx::query_scalar(
        "SELECT MAX(resumed_on)
         FROM dsr_clock_pauses
         WHERE workspace_id = $1 AND dsr_id = $2 AND resumed_on IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if last_resumed_on.is_some_and(|last| paused_on < last) {
        return Err(conflict(ErrorCode::PauseIntervalOverlaps));
    }
    let completed = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
    let today = today_utc(connection).await?;
    compute_effective_due_on(
        locked.initial_due_on,
        locked.extended_due_on,
        completed,
        Some(paused_on),
        today,
    )
    .map_err(deadline_error)?;

    sqlx::query(
        "INSERT INTO dsr_clock_pauses (
            workspace_id, dsr_id, reason, note, paused_on, paused_by_member_id
         ) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(reason.as_str())
    .bind(note.as_deref())
    .bind(paused_on)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if locked.identity_verification_status == "pending" {
        sqlx::query(
            "UPDATE data_subject_requests
             SET identity_verification_status = 'requested',
                 updated_by_member_id = $3,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(dsr_id)
        .bind(&member.member_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::ClockPaused,
        &member.member_id,
        json!({ "reason": reason.as_str(), "pausedOn": paused_on }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_clock_paused",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn resume_clock(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    resumed_on: NaiveDate,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    let Some((pause_id, paused_on)) =
        active_pause(connection, &member.workspace_id, dsr_id).await?
    else {
        return Err(conflict(ErrorCode::ClockNotPaused));
    };
    let days = pause_interval_days(paused_on, resumed_on)
        .map_err(|_| invalid_code(ErrorCode::InvalidResumeDate))?;
    let completed = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
    let total_completed = sum_pause_days([completed, days]).map_err(deadline_error)?;
    let today = today_utc(connection).await?;
    let (effective_due_on, _) = compute_effective_due_on(
        locked.initial_due_on,
        locked.extended_due_on,
        total_completed,
        None,
        today,
    )
    .map_err(deadline_error)?;

    sqlx::query(
        "UPDATE dsr_clock_pauses
         SET resumed_on = $4, resumed_by_member_id = $5
         WHERE workspace_id = $1 AND dsr_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(pause_id)
    .bind(resumed_on)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if locked.accepted_at.is_some() {
        sync_dsr_task_due_dates(connection, &member.workspace_id, dsr_id, effective_due_on)
            .await
            .map_err(errors::database_unavailable)?;
    }

    sqlx::query(
        "UPDATE data_subject_requests
         SET updated_by_member_id = $3, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::ClockResumed,
        &member.member_id,
        json!({ "resumedOn": resumed_on, "pausedDays": days }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_clock_resumed",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn extend_deadline(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    additional_months: i32,
    extension_reason: Option<&str>,
    extension_notified_on: Option<NaiveDate>,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    let paused = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
    let extended_due_on = validate_extension(
        locked.received_on,
        locked.initial_due_on,
        locked.extension_months > 0,
        paused,
        additional_months,
        extension_reason,
        extension_notified_on,
    )
    .map_err(deadline_error)?;
    let reason = optional_text(extension_reason, TEXT_MAX)?
        .ok_or_else(|| invalid_code(ErrorCode::ExtensionReasonRequired))?;
    let notified_on = extension_notified_on
        .ok_or_else(|| invalid_code(ErrorCode::ExtensionNotificationDateRequired))?;
    let active_paused_on = active_pause(connection, &member.workspace_id, dsr_id)
        .await?
        .map(|(_, paused_on)| paused_on);
    let today = today_utc(connection).await?;
    let (effective_due_on, _) = compute_effective_due_on(
        locked.initial_due_on,
        Some(extended_due_on),
        paused,
        active_paused_on,
        today,
    )
    .map_err(deadline_error)?;

    sqlx::query(
        "UPDATE data_subject_requests
         SET extension_months = $3,
             extension_reason = $4,
             extension_notified_on = $5,
             extended_due_on = $6,
             updated_by_member_id = $7,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(additional_months)
    .bind(&reason)
    .bind(notified_on)
    .bind(extended_due_on)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    if locked.accepted_at.is_some() {
        sync_dsr_task_due_dates(connection, &member.workspace_id, dsr_id, effective_due_on)
            .await
            .map_err(errors::database_unavailable)?;
    }

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::DeadlineExtended,
        &member.member_id,
        json!({
            "additionalMonths": additional_months,
            "notifiedOn": notified_on,
            "fromDueOn": locked.initial_due_on,
            "toDueOn": extended_due_on,
        }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_deadline_extended",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub struct WorkflowParams {
    pub expected_updated_at: Option<DateTime<Utc>>,
    pub intake_done: Option<bool>,
    pub verification_done: Option<bool>,
    pub assessment_done: Option<bool>,
    pub execution_done: Option<bool>,
    pub delivery_done: Option<bool>,
    pub art19_notice_status: Option<DsrArt19Status>,
    pub art19_recipients_note: Option<Option<String>>,
    pub art19_notified_on: Option<Option<NaiveDate>>,
    pub third_party_rights_redacted: Option<bool>,
    pub system_updates: Vec<DsrSystemExecutionUpdate>,
}

pub async fn update_workflow(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    params: WorkflowParams,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    require_unchanged(&locked, params.expected_updated_at)?;
    if let Some(status) = params.art19_notice_status
        && !locked.art19_applicable
        && status != DsrArt19Status::NotApplicable
    {
        return Err(invalid());
    }
    if let Some(Some(_)) = params.art19_recipients_note
        && !locked.art19_applicable
    {
        return Err(invalid());
    }
    if let Some(Some(notified_on)) = params.art19_notified_on {
        if !locked.art19_applicable {
            return Err(invalid());
        }
        validate_date(notified_on)?;
        if notified_on < locked.received_on || notified_on > today_utc(connection).await? {
            return Err(invalid());
        }
    }

    let (art19_note_set, art19_note_val) = match params.art19_recipients_note {
        Some(value) => (true, value),
        None => (false, None),
    };
    let (art19_date_set, art19_date_val) = match params.art19_notified_on {
        Some(value) => (true, value),
        None => (false, None),
    };

    sqlx::query(
        "UPDATE data_subject_requests
         SET step_intake_done = COALESCE($3, step_intake_done),
             step_verification_done = COALESCE($4, step_verification_done),
             step_assessment_done = COALESCE($5, step_assessment_done),
             step_execution_done = COALESCE($6, step_execution_done),
             step_delivery_done = COALESCE($7, step_delivery_done),
             art19_notice_status = COALESCE($8, art19_notice_status),
             art19_recipients_note = CASE WHEN $9 THEN $10 ELSE art19_recipients_note END,
             art19_notified_on = CASE WHEN $11 THEN $12 ELSE art19_notified_on END,
             third_party_rights_redacted = COALESCE($13, third_party_rights_redacted),
             updated_by_member_id = $14,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(params.intake_done)
    .bind(params.verification_done)
    .bind(params.assessment_done)
    .bind(params.execution_done)
    .bind(params.delivery_done)
    .bind(params.art19_notice_status.map(DsrArt19Status::as_str))
    .bind(art19_note_set)
    .bind(art19_note_val.as_deref())
    .bind(art19_date_set)
    .bind(art19_date_val)
    .bind(params.third_party_rights_redacted)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    for item in params.system_updates {
        let scope_id = positive_id(&item.scope_entry_id)?;
        if let Some(day) = item.completed_on {
            validate_date(day)?;
            if day < locked.received_on {
                return Err(invalid());
            }
        }
        let note = optional_text(item.note.as_deref(), super::types::NOTE_MAX)?;
        let (current_status, current_completed_on, linked_task_id) =
            sqlx::query_as::<_, (String, Option<NaiveDate>, Option<i64>)>(
                "SELECT execution_status, completed_on, remediation_task_id
                 FROM dsr_affected_systems
                 WHERE workspace_id = $1 AND dsr_id = $2 AND scope_entry_id = $3
                 FOR UPDATE",
            )
            .bind(&member.workspace_id)
            .bind(dsr_id)
            .bind(scope_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;

        if linked_task_id.is_some() {
            if item.execution_status.as_str() != current_status {
                return Err(conflict(ErrorCode::DsrTaskControlsSystemStatus));
            }
            let effective_completed_on = if current_status == "completed" {
                item.completed_on.or(current_completed_on)
            } else {
                None
            };
            sqlx::query(
                "UPDATE dsr_affected_systems
                 SET completed_on = $4,
                     note = $5
                 WHERE workspace_id = $1 AND dsr_id = $2 AND scope_entry_id = $3",
            )
            .bind(&member.workspace_id)
            .bind(dsr_id)
            .bind(scope_id)
            .bind(effective_completed_on)
            .bind(note.as_deref())
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
        } else {
            sqlx::query(
                "UPDATE dsr_affected_systems
                 SET execution_status = $4,
                     completed_on = $5,
                     note = $6
                 WHERE workspace_id = $1 AND dsr_id = $2 AND scope_entry_id = $3",
            )
            .bind(&member.workspace_id)
            .bind(dsr_id)
            .bind(scope_id)
            .bind(item.execution_status.as_str())
            .bind(item.completed_on)
            .bind(note.as_deref())
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
        }
    }

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::WorkflowUpdated,
        &member.member_id,
        json!({
            "art19NoticeStatus": params.art19_notice_status.map(DsrArt19Status::as_str),
        }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_updated",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn accept(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    request_id: &str,
    request_digest: [u8; 32],
    system_assignments: &BTreeMap<i64, String>,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.accepted_by_member_id.as_deref() == Some(member.member_id.as_str())
        && locked.accept_request_id.as_deref() == Some(request_id)
    {
        if locked.accept_request_digest.as_deref() == Some(request_digest.as_slice()) {
            return Ok(());
        }
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    if locked.accepted_at.is_some() {
        return Err(conflict(ErrorCode::AlreadyAccepted));
    }
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    if !locked
        .request_types
        .iter()
        .any(|right| DsrRightType::parse(right).is_some_and(DsrRightType::requires_system_tasks))
    {
        return Err(conflict(ErrorCode::DsrNotActionable));
    }
    if active_pause(connection, &member.workspace_id, dsr_id)
        .await?
        .is_some()
    {
        return Err(conflict(ErrorCode::ClockPaused));
    }
    if !DsrVerificationStatus::parse(&locked.identity_verification_status)
        .is_some_and(DsrVerificationStatus::satisfies_verification_step)
    {
        return Err(conflict(ErrorCode::IdentityVerificationRequired));
    }

    let system_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT scope_entry_id
         FROM dsr_affected_systems
         WHERE workspace_id = $1 AND dsr_id = $2
         ORDER BY scope_entry_id ASC
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if system_ids.is_empty() {
        return Err(conflict(ErrorCode::DsrAffectedSystemsRequired));
    }
    let linked_set: BTreeSet<i64> = system_ids.iter().copied().collect();
    if system_assignments
        .keys()
        .any(|scope_id| !linked_set.contains(scope_id))
    {
        return Err(not_found());
    }

    let mut resolved: Vec<(i64, String)> = Vec::with_capacity(system_ids.len());
    let mut validated_owners = BTreeSet::new();
    for scope_id in system_ids {
        let owner = system_assignments
            .get(&scope_id)
            .cloned()
            .unwrap_or_else(|| locked.owner_member_id.clone());
        if validated_owners.insert(owner.clone())
            && access::require_admitted_member(
                connection,
                &member.workspace_id,
                &owner,
                &REMEDIATION_OWNERS,
            )
            .await
            .is_err()
        {
            return Err(invalid_code(ErrorCode::InvalidRemediationOwner));
        }
        resolved.push((scope_id, owner));
    }

    let paused = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
    let today = today_utc(connection).await?;
    let (effective_due_on, _) = compute_effective_due_on(
        locked.initial_due_on,
        locked.extended_due_on,
        paused,
        None,
        today,
    )
    .map_err(deadline_error)?;

    sqlx::query(
        "UPDATE data_subject_requests
         SET accepted_at = statement_timestamp(),
             accepted_by_member_id = $3,
             accept_request_id = $4,
             accept_request_digest = $5,
             step_assessment_done = true,
             updated_by_member_id = $3,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(request_digest.as_slice())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let task_count = resolved.len();
    for (scope_id, owner_member_id) in resolved {
        let task_id = open_dsr_system_task(
            connection,
            &member.workspace_id,
            &member.member_id,
            dsr_id,
            scope_id,
            &owner_member_id,
            effective_due_on,
        )
        .await
        .map_err(errors::database_input)?;
        sqlx::query(
            "UPDATE dsr_affected_systems
             SET remediation_task_id = $4,
                 execution_status = 'pending',
                 completed_on = NULL
             WHERE workspace_id = $1 AND dsr_id = $2 AND scope_entry_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(dsr_id)
        .bind(scope_id)
        .bind(task_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::Accepted,
        &member.member_id,
        json!({
            "taskCount": task_count,
            "dueOn": effective_due_on,
        }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_updated",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn reassign_system_task_owner(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    scope_entry_id: i64,
    owner_member_id: &str,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    let task_id = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT remediation_task_id
         FROM dsr_affected_systems
         WHERE workspace_id = $1 AND dsr_id = $2 AND scope_entry_id = $3
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(scope_entry_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .flatten()
    .ok_or_else(not_found)?;

    if access::require_admitted_member(
        connection,
        &member.workspace_id,
        owner_member_id,
        &REMEDIATION_OWNERS,
    )
    .await
    .is_err()
    {
        return Err(invalid_code(ErrorCode::InvalidRemediationOwner));
    }

    match reassign_dsr_system_task(
        connection,
        &member.workspace_id,
        &member.member_id,
        task_id,
        owner_member_id,
    )
    .await
    .map_err(errors::database_input)?
    {
        ReassignDsrTaskResult::Updated => {
            sqlx::query(
                "UPDATE data_subject_requests
                 SET updated_by_member_id = $3,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(dsr_id)
            .bind(&member.member_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
            record_activity(
                connection,
                &member.workspace_id,
                &member.member_id,
                "dsr_updated",
                Some(dsr_id),
            )
            .await?;
            Ok(())
        }
        ReassignDsrTaskResult::Unchanged => Ok(()),
        ReassignDsrTaskResult::AlreadyClosed => Err(conflict(ErrorCode::RemediationConflict)),
        ReassignDsrTaskResult::FixRecorded => Err(conflict(ErrorCode::RemediationFixRecorded)),
        ReassignDsrTaskResult::NotFound => Err(not_found()),
    }
}

pub struct ResponseParams {
    pub outcome: DsrOutcome,
    pub responded_on: NaiveDate,
    pub refusal_reason: Option<String>,
    pub refusal_legal_basis: Option<String>,
    pub response_evidence_ref: Option<String>,
    pub art19_notice_status: Option<DsrArt19Status>,
    pub art19_recipients_note: Option<Option<String>>,
    pub art19_notified_on: Option<Option<NaiveDate>>,
    pub third_party_rights_redacted: Option<bool>,
}

pub async fn record_response(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    params: ResponseParams,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    if active_pause(connection, &member.workspace_id, dsr_id)
        .await?
        .is_some()
    {
        return Err(conflict(ErrorCode::ClockPaused));
    }
    let has_open_tasks: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM dsr_affected_systems s
             JOIN remediation_tasks t
               ON (t.workspace_id, t.id) = (s.workspace_id, s.remediation_task_id)
             WHERE s.workspace_id = $1
               AND s.dsr_id = $2
               AND t.verified_at IS NULL
         )",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if has_open_tasks {
        return Err(conflict(ErrorCode::DsrOpenRemediationTasks));
    }
    // An answer given on a later day would close the request, on time, before anyone answered it.
    let today = today_utc(connection).await?;
    if params.responded_on < locked.received_on || params.responded_on > today {
        return Err(invalid_code(ErrorCode::InvalidResponseDate));
    }
    if params.outcome == DsrOutcome::Refused && params.refusal_reason.is_none() {
        return Err(invalid_code(ErrorCode::RefusalReasonRequired));
    }
    if let Some(status) = params.art19_notice_status
        && !locked.art19_applicable
        && status != DsrArt19Status::NotApplicable
    {
        return Err(invalid());
    }
    if let Some(Some(_)) = params.art19_recipients_note
        && !locked.art19_applicable
    {
        return Err(invalid());
    }
    if let Some(Some(notified_on)) = params.art19_notified_on {
        if !locked.art19_applicable {
            return Err(invalid());
        }
        validate_date(notified_on)?;
        if notified_on < locked.received_on || notified_on > today {
            return Err(invalid());
        }
    }
    let paused = completed_pause_days(connection, &member.workspace_id, dsr_id).await?;
    let (effective_due_on, _) = compute_effective_due_on(
        locked.initial_due_on,
        locked.extended_due_on,
        paused,
        None,
        today,
    )
    .map_err(deadline_error)?;
    let late = is_answered_late(params.responded_on, effective_due_on);

    let (art19_note_set, art19_note_val) = match params.art19_recipients_note {
        Some(value) => (true, value),
        None => (false, None),
    };
    let (art19_date_set, art19_date_val) = match params.art19_notified_on {
        Some(value) => (true, value),
        None => (false, None),
    };

    sqlx::query(
        "UPDATE data_subject_requests
         SET outcome = $3,
             responded_on = $4,
             refusal_reason = $5,
             refusal_legal_basis = $6,
             response_evidence_ref = $7,
             art19_notice_status = COALESCE($8, art19_notice_status),
             art19_recipients_note = CASE WHEN $9 THEN $10 ELSE art19_recipients_note END,
             art19_notified_on = CASE WHEN $11 THEN $12 ELSE art19_notified_on END,
             third_party_rights_redacted = COALESCE($13, third_party_rights_redacted),
             effective_due_on_at_close = $14,
             answered_late = $15,
             step_delivery_done = true,
             closed_at = statement_timestamp(),
             closed_by_member_id = $16,
             updated_by_member_id = $16,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(params.outcome.as_str())
    .bind(params.responded_on)
    .bind(params.refusal_reason.as_deref())
    .bind(params.refusal_legal_basis.as_deref())
    .bind(params.response_evidence_ref.as_deref())
    .bind(params.art19_notice_status.map(DsrArt19Status::as_str))
    .bind(art19_note_set)
    .bind(art19_note_val.as_deref())
    .bind(art19_date_set)
    .bind(art19_date_val)
    .bind(params.third_party_rights_redacted)
    .bind(effective_due_on)
    .bind(late)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::Closed,
        &member.member_id,
        json!({
            "outcome": params.outcome.as_str(),
            "respondedOn": params.responded_on,
            "effectiveDueOn": effective_due_on,
            "answeredLate": late,
        }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_closed",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn anonymise_one(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
) -> Result<(), AppError> {
    let locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    if locked.closed_at.is_none() {
        return Err(conflict(ErrorCode::RequestNotClosed));
    }
    if locked.anonymised_at.is_some() {
        return Err(conflict(ErrorCode::AlreadyAnonymised));
    }

    sqlx::query(
        "DELETE FROM data_subject_request_requesters
         WHERE workspace_id = $1 AND dsr_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    sqlx::query(
        "UPDATE data_subject_requests
         SET anonymised_at = statement_timestamp(),
             anonymised_by_member_id = $3,
             updated_by_member_id = $3,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::Anonymised,
        &member.member_id,
        json!({ "reason": "manual_anonymisation" }),
    )
    .await?;
    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_anonymised",
        Some(dsr_id),
    )
    .await?;
    Ok(())
}

pub async fn run_retention(
    connection: &mut PgConnection,
    member: &Member,
    settings: &DsrSettings,
) -> Result<(Option<NaiveDate>, Vec<String>), AppError> {
    let Some(retention_days) = settings.retention_days else {
        return Ok((None, Vec::new()));
    };
    let today = today_utc(connection).await?;
    let cutoff = retention_cutoff_date(today, retention_days).map_err(deadline_error)?;

    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id
         FROM data_subject_requests
         WHERE workspace_id = $1
           AND closed_at IS NOT NULL
           AND anonymised_at IS NULL
           AND responded_on <= $2
         ORDER BY id ASC
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(cutoff)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if !ids.is_empty() {
        sqlx::query(
            "DELETE FROM data_subject_request_requesters
             WHERE workspace_id = $1 AND dsr_id = ANY($2)",
        )
        .bind(&member.workspace_id)
        .bind(&ids)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        sqlx::query(
            "UPDATE data_subject_requests
             SET anonymised_at = statement_timestamp(),
                 anonymised_by_member_id = $3,
                 updated_by_member_id = $3,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(&member.workspace_id)
        .bind(&ids)
        .bind(&member.member_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        for id in &ids {
            record_dsr_event(
                connection,
                &member.workspace_id,
                *id,
                DsrEventKind::Anonymised,
                &member.member_id,
                json!({
                    "reason": "retention_policy",
                    "retentionDays": retention_days,
                    "cutoffDate": cutoff,
                }),
            )
            .await?;
        }
    }

    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_retention_run",
        None,
    )
    .await?;

    Ok((
        Some(cutoff),
        ids.into_iter().map(|id| id.to_string()).collect(),
    ))
}

pub async fn select_for_engagement(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    engagement_id: &str,
) -> Result<(), AppError> {
    let _locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    let engagement_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM audit_engagements
            WHERE workspace_id = $1 AND id = $2 AND revoked_at IS NULL
        )",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !engagement_exists {
        return Err(not_found());
    }

    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_data_subject_requests (
            workspace_id, engagement_id, dsr_id, selected_by_member_id
         ) VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, engagement_id, dsr_id) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();

    if inserted == 1 {
        record_dsr_event(
            connection,
            &member.workspace_id,
            dsr_id,
            DsrEventKind::EngagementSelected,
            &member.member_id,
            json!({ "engagementId": engagement_id }),
        )
        .await?;
    }
    Ok(())
}

pub async fn remove_from_engagement(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    engagement_id: &str,
) -> Result<(), AppError> {
    let _locked = lock_dsr(connection, &member.workspace_id, dsr_id).await?;
    let deleted = sqlx::query(
        "DELETE FROM audit_engagement_data_subject_requests
         WHERE workspace_id = $1 AND engagement_id = $2 AND dsr_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .bind(dsr_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    if deleted == 0 {
        return Err(not_found());
    }
    record_dsr_event(
        connection,
        &member.workspace_id,
        dsr_id,
        DsrEventKind::EngagementRemoved,
        &member.member_id,
        json!({ "engagementId": engagement_id }),
    )
    .await?;
    Ok(())
}

/// Builds a strictly pseudonymised period export. NEVER queries `data_subject_request_requesters`.
pub async fn build_period_export(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    settings: &DsrSettings,
    period_from: NaiveDate,
    period_until: NaiveDate,
) -> Result<DsrPeriodExport, AppError> {
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let pause_join = pause_aggregate_join("d");
    let raw_rows = sqlx::query_as::<_, RawDsrRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {cols}
         FROM data_subject_requests d
         {pause_join}
         WHERE d.workspace_id = $1
           AND d.received_on >= $2 AND d.received_on <= $3
           AND ($4::text IS NULL OR {selected})
         ORDER BY d.received_on ASC, d.id ASC",
        cols = dsr_select_columns(),
        selected = selected_for("d", "$4"),
    )))
    .bind(&member.workspace_id)
    .bind(period_from)
    .bind(period_until)
    .bind(reviewer)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let today = today_utc(connection).await?;
    let exported_at: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

    let mut rows = Vec::with_capacity(raw_rows.len());
    let mut closed_total: i64 = 0;
    let mut closed_on_time: i64 = 0;
    let mut closed_late: i64 = 0;
    let mut open_on_track: i64 = 0;
    let mut open_due_soon: i64 = 0;
    let mut open_overdue: i64 = 0;
    let mut extended_count: i64 = 0;
    let mut paused_count: i64 = 0;
    let mut anonymised_count: i64 = 0;

    for raw in raw_rows {
        let extended_due_on = raw.extended_due_on;
        let extension_notified_on = raw.extension_notified_on;
        let response_evidence_ref = raw.response_evidence_ref.clone();
        let has_logged_pause = raw.pause_count > 0;
        let summary = raw.into_summary(today, settings.due_soon_days)?;
        if summary.extension_applied {
            extended_count += 1;
        }
        if has_logged_pause || summary.total_paused_days > 0 || summary.clock_paused {
            paused_count += 1;
        }
        if summary.anonymised_at.is_some() {
            anonymised_count += 1;
        }
        match summary.queue_state {
            DsrQueueState::ClosedOnTime => {
                closed_total += 1;
                closed_on_time += 1;
            }
            DsrQueueState::ClosedLate => {
                closed_total += 1;
                closed_late += 1;
            }
            DsrQueueState::OnTrack => open_on_track += 1,
            DsrQueueState::DueSoon => open_due_soon += 1,
            DsrQueueState::Overdue => open_overdue += 1,
        }
        rows.push(DsrExportRow {
            id: summary.id,
            requester_ref: summary.requester_ref,
            received_on: summary.received_on,
            intake_channel: summary.intake_channel,
            processing_role: summary.processing_role,
            requester_type: summary.requester_type,
            request_types: summary.request_types,
            identity_verification_status: summary.identity_verification_status,
            initial_due_on: summary.initial_due_on,
            extended_due_on,
            extension_months: summary.extension_months,
            extension_notified_on,
            total_paused_days: summary.total_paused_days,
            effective_due_on: summary.effective_due_on,
            queue_state: summary.queue_state,
            outcome: summary.outcome,
            responded_on: summary.responded_on,
            answered_late: summary.answered_late,
            art19_applicable: summary.art19_applicable,
            art19_notice_status: summary.art19_notice_status,
            response_evidence_ref,
            anonymised_at: summary.anonymised_at,
        });
    }

    let on_time_rate_percent = if closed_total > 0 {
        let rate = (closed_on_time as f64 / closed_total as f64) * 100.0;
        Some((rate * 10.0).round() / 10.0)
    } else {
        None
    };

    record_activity(
        connection,
        &member.workspace_id,
        &member.member_id,
        "dsr_exported",
        None,
    )
    .await?;

    Ok(DsrPeriodExport {
        format_version: 1,
        pseudonymised_only: true,
        workspace_id: member.workspace_id.clone(),
        period_from,
        period_until,
        exported_at,
        timeliness_summary: DsrTimelinessSummary {
            total_received: rows.len() as i64,
            closed_total,
            closed_on_time,
            closed_late,
            open_on_track,
            open_due_soon,
            open_overdue,
            extended_count,
            paused_count,
            anonymised_count,
            on_time_rate_percent,
        },
        rows,
    })
}

#[derive(FromRow)]
struct RawRetainedItemRow {
    id: String,
    evidence_class: EvidenceRetentionClass,
    record_id: String,
    original_digest: String,
    #[sqlx(json)]
    hold_blockers: Vec<RetentionBlocker>,
    legal_basis: String,
    #[sqlx(json)]
    recorded_by: PersonRef,
    recorded_at: DateTime<Utc>,
}

impl From<RawRetainedItemRow> for DsrErasureRetainedItem {
    fn from(row: RawRetainedItemRow) -> Self {
        Self {
            id: row.id,
            evidence_class: row.evidence_class,
            record_id: row.record_id,
            original_digest: row.original_digest,
            hold_blockers: row.hold_blockers,
            legal_basis: row.legal_basis,
            recorded_by: row.recorded_by,
            recorded_at: row.recorded_at,
        }
    }
}

async fn load_dsr_tombstones(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<Vec<RetentionTombstone>, AppError> {
    let rows: Vec<TombstoneRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT t.id::text AS id, t.evidence_class, t.record_id, t.original_digest,
                t.recorded_at, t.retention_due_at, t.deleted_at,
                {deleted_by} AS deleted_by, t.deletion_trigger, t.deletion_reason,
                t.dsr_request_id::text AS dsr_request_id
         FROM evidence_retention_tombstones t
         WHERE t.workspace_id = $1 AND t.dsr_request_id = $2
         ORDER BY t.id DESC",
        deleted_by = person_json("t.workspace_id", "t.deleted_by_member_id"),
    )))
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().map(Into::into).collect())
}

async fn load_tombstones_by_ids(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
) -> Result<Vec<RetentionTombstone>, AppError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<TombstoneRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT t.id::text AS id, t.evidence_class, t.record_id, t.original_digest,
                t.recorded_at, t.retention_due_at, t.deleted_at,
                {deleted_by} AS deleted_by, t.deletion_trigger, t.deletion_reason,
                t.dsr_request_id::text AS dsr_request_id
         FROM evidence_retention_tombstones t
         WHERE t.workspace_id = $1 AND t.id = ANY($2)
         ORDER BY t.id ASC",
        deleted_by = person_json("t.workspace_id", "t.deleted_by_member_id"),
    )))
    .bind(workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().map(Into::into).collect())
}

async fn load_dsr_retained_items(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<Vec<DsrErasureRetainedItem>, AppError> {
    let rows: Vec<RawRetainedItemRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.id::text AS id, i.evidence_class, i.record_id, i.original_digest,
                i.hold_blockers, i.legal_basis, {recorded_by} AS recorded_by, i.recorded_at
         FROM dsr_erasure_retained_items i
         WHERE i.workspace_id = $1 AND i.dsr_id = $2
         ORDER BY i.id DESC",
        recorded_by = person_json("i.workspace_id", "i.recorded_by_member_id"),
    )))
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().map(Into::into).collect())
}

async fn load_retained_items_by_ids(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
) -> Result<Vec<DsrErasureRetainedItem>, AppError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<RawRetainedItemRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.id::text AS id, i.evidence_class, i.record_id, i.original_digest,
                i.hold_blockers, i.legal_basis, {recorded_by} AS recorded_by, i.recorded_at
         FROM dsr_erasure_retained_items i
         WHERE i.workspace_id = $1 AND i.id = ANY($2)
         ORDER BY i.id ASC",
        recorded_by = person_json("i.workspace_id", "i.recorded_by_member_id"),
    )))
    .bind(workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().map(Into::into).collect())
}

pub struct ExecuteErasureOutcome {
    pub tombstones: Vec<RetentionTombstone>,
    pub retained_items: Vec<DsrErasureRetainedItem>,
    pub candidate_digests: Vec<String>,
    pub audit_figure_lost: bool,
}

#[derive(FromRow)]
struct DsrErasureRunRow {
    request_digest: Vec<u8>,
    #[sqlx(json)]
    response: Value,
}

/// Fills in what the held documents are called now, for a member who may open them.
async fn name_blocked_documents(
    connection: &mut PgConnection,
    member: &Member,
    items: &mut [DsrErasureBlockedItem],
) -> Result<(), AppError> {
    let titles = document_titles(
        connection,
        member,
        items
            .iter()
            .filter(|item| item.evidence_class == EvidenceRetentionClass::UploadedDocuments)
            .map(|item| item.record_id.as_str()),
    )
    .await
    .map_err(errors::database_unavailable)?;
    for item in items {
        if item.evidence_class == EvidenceRetentionClass::UploadedDocuments {
            item.document_title = titles.get(&item.record_id).cloned();
        }
    }
    Ok(())
}

/// What the erasures under a request left in place of the accounts of a shared address, as it is now.
async fn load_dsr_kept_accounts(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<Vec<DsrKeptAccount>, AppError> {
    let mut kept: Vec<_> = load_kept_entries(&mut *connection, workspace_id, dsr_id)
        .await?
        .into_iter()
        .map(|entry| entry.account)
        .collect();
    let from_people_source: Vec<DsrKeptAccount> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH run AS MATERIALIZED ({SHARED_ACCOUNTS})
         SELECT 'source:' || account.provider || ':' || account.account_id AS id,
                'source:' || account.provider || ':' || account.account_id AS group_id, account.provider,
                COALESCE(account.email, account.account_id) AS account, NULL::text AS email,
                CASE account.state WHEN 'deleted' THEN 'closed' WHEN 'suspended' THEN 'blocked' ELSE 'open' END AS state,
                true AS from_people_source, account.created_on AS since, NULL::date AS last_seen,
                account.state = 'deleted' AS removable
         FROM people_source_accounts account
         WHERE account.workspace_id = $1 AND account.erased_person_id IS NULL
           AND EXISTS (SELECT 1 FROM run WHERE run.accounts->'source'
                       @> jsonb_build_array(jsonb_build_array(account.provider, account.account_id)))
           -- Somebody's entry in People names it by now, so it is theirs.
           AND NOT EXISTS (
               SELECT 1 FROM policy_directory_people named
               WHERE named.workspace_id = $1
                 AND named.external_ref = account.provider || ':' || account.account_id
                 AND named.id NOT IN (SELECT person_id FROM run WHERE person_id IS NOT NULL))
         ORDER BY account.provider, account, id"
    )))
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    kept.extend(from_people_source);
    kept.sort_by(|a, b| a.provider.cmp(&b.provider));
    Ok(kept)
}

/// One entry of the history of a kept account, or its row where no entry says the same.
#[derive(FromRow)]
struct KeptEntry {
    #[sqlx(flatten)]
    account: DsrKeptAccount,
    /// Whose details were erased.
    person_id: Option<i64>,
    /// Its number in `system_account_history`.
    entry_id: Option<i64>,
    /// The row of `system_accounts` that says the same and goes with it.
    row_id: Option<i64>,
}

/// The entries that an erasure kept of the accounts of connected systems, each on its own: nothing here
/// guesses which of them had the same holder. The entries of one account follow one another, the latest
/// first. One that is somebody else's alone is left out: it is linked to them, or their address and
/// their dates say so, as in the history under People.
async fn load_kept_entries(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
) -> Result<Vec<KeptEntry>, AppError> {
    let first_day = first_day_sql("other");
    let covered = crate::system_accounts::history::COVERED.replace("account.", "entry.");
    let came_back = crate::system_accounts::history::came_back(
        "account",
        "(SELECT max(person.left_on) FROM policy_directory_people person
          WHERE person.workspace_id = $1 AND person.id = ANY(kept.persons))",
    );
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH run AS MATERIALIZED ({SHARED_ACCOUNTS}),
         found AS (
             SELECT run.person_id, account.provider, account.account_key, NULL::bigint AS entry_id, account.id AS row_id
             FROM run CROSS JOIN LATERAL jsonb_array_elements_text(run.accounts->'listed') AS listed(id)
             JOIN system_accounts account ON (account.workspace_id, account.id) = ($1, listed.id::bigint)
             UNION
             SELECT run.person_id, account.provider, account.account_key, account.id, NULL
             FROM run CROSS JOIN LATERAL jsonb_array_elements_text(
                 COALESCE(run.accounts->'past', '[]') || COALESCE(run.accounts->'left', '[]')) AS past(id)
             JOIN system_account_history account ON (account.workspace_id, account.id) = ($1, past.id::bigint)),
         kept AS MATERIALIZED (
             SELECT provider, account_key, array_remove(array_agg(DISTINCT person_id), NULL) AS persons,
                    COALESCE(array_agg(entry_id) FILTER (WHERE entry_id IS NOT NULL), '{{}}') AS entries,
                    -- A run may have found only the row; then the row stands for what it found.
                    CASE WHEN count(entry_id) = 0 THEN max(row_id) END AS row_id
             FROM found GROUP BY provider, account_key),
         -- Whichever request a removal belonged to, only the state it knew is read here, never whose it was.
         -- 'unlisted' sorts last, so it wins where two removals knew different things.
         removed_after AS MATERIALIZED (
             SELECT entry.id::bigint AS entry_id, max(accounts->>'state') AS state,
                    max(accounts->>'state') FILTER (WHERE any_run.dsr_id = $2) AS own_state
             FROM dsr_erasure_runs any_run
             CROSS JOIN LATERAL jsonb_array_elements(any_run.response->'sharedAccounts') AS accounts
             CROSS JOIN LATERAL jsonb_array_elements_text(accounts->'left') AS entry(id)
             WHERE any_run.workspace_id = $1
             GROUP BY entry.id),
         listed AS MATERIALIZED (
             SELECT account.*, kept.persons, COALESCE(account.id = kept.row_id, false) AS is_found,
                    CASE WHEN account.closed_at IS NOT NULL THEN 'closed'
                         WHEN account.blocked THEN 'blocked'
                         WHEN account.last_listed_at < source.read_at THEN 'unlisted' ELSE 'open' END AS state
             FROM kept JOIN system_accounts account
               ON (account.workspace_id, account.provider, account.account_key)
                  = ($1, kept.provider, kept.account_key)
             JOIN system_account_sources source
               ON (source.workspace_id, source.provider) = ($1, account.provider)),
         entry AS MATERIALIZED (
             SELECT account.provider, account.account_key, account.scope, account.id AS entry_id, said.id AS row_id,
                    account.account, account.user_name, account.email, account.linked_members,
                    account.first_read_at, account.last_read_at, kept.persons,
                    account.id = ANY(kept.entries) OR COALESCE(said.is_found, false) AS is_found,
                    said.id IS NOT NULL AND said.closed_at IS NULL AND said.superseded_at IS NULL AS is_live,
                    CASE WHEN said.superseded_at IS NULL AND said.id IS NOT NULL THEN said.state
                         WHEN EXISTS (
                             SELECT 1 FROM listed
                             WHERE (listed.provider, listed.account_key) = (account.provider, account.account_key)
                               AND listed.closed_at IS NOT NULL)
                         THEN 'closed'
                         -- What was known when a later entry was removed: nothing else tells how it ended.
                         -- Another request's removal says less than a read that closed this very entry.
                         WHEN removed_after.own_state IS NOT NULL THEN removed_after.own_state
                         WHEN account.closed_at IS NOT NULL THEN 'closed'
                         WHEN removed_after.state IS NOT NULL THEN removed_after.state
                         -- A read that closed the account at once leaves no date on the entry before it. Where
                         -- another entry follows, the account went on, and nobody knows how it ended.
                         WHEN COALESCE(account.unlisted_since, account.unread_since) IS NULL AND EXISTS (
                                  SELECT 1 FROM system_account_reads later
                                  WHERE (later.workspace_id, later.provider) = ($1, account.provider)
                                    AND later.read_at > account.last_read_at)
                              AND NOT EXISTS (
                                  SELECT 1 FROM system_account_history again
                                  WHERE (again.workspace_id, again.provider, again.account_key)
                                        = ($1, account.provider, account.account_key)
                                    AND again.first_read_at > account.last_read_at)
                         THEN 'closed' ELSE 'unlisted' END AS state
             FROM kept JOIN system_account_history account
               ON (account.workspace_id, account.provider, account.account_key)
                  = ($1, kept.provider, kept.account_key)
             LEFT JOIN listed said
               ON (said.provider, said.account_key, said.last_listed_at, said.account)
                  = (account.provider, account.account_key, account.last_read_at, account.account)
              AND said.email IS NOT DISTINCT FROM account.email AND said.linked_members = account.linked_members
             LEFT JOIN removed_after ON removed_after.entry_id = account.id
             WHERE account.account IS NOT NULL AND account.erased_person_id IS NULL
               AND (account.id = ANY(kept.entries) OR NOT {came_back})
             UNION ALL
             SELECT listed.provider, listed.account_key, NULL, NULL, listed.id, listed.account, listed.user_name,
                    listed.email, listed.linked_members, listed.first_listed_at, listed.last_listed_at,
                    listed.persons, listed.is_found, listed.closed_at IS NULL, listed.state
             FROM listed
             WHERE listed.superseded_at IS NULL AND listed.erased_person_id IS NULL AND NOT EXISTS (
                 SELECT 1 FROM system_account_history account
                 WHERE (account.workspace_id, account.provider, account.account_key,
                        account.last_read_at, account.account)
                       = ($1, listed.provider, listed.account_key, listed.last_listed_at, listed.account)
                   AND account.email IS NOT DISTINCT FROM listed.email
                   AND account.linked_members = listed.linked_members)),
         judged AS (
             SELECT entry.*,
                    -- A link to anybody but the erased person always makes it theirs.
                    EXISTS (
                        SELECT 1 FROM unnest(entry.linked_members) AS linked(member_id)
                        WHERE NOT EXISTS (
                            SELECT 1 FROM policy_directory_people person
                            WHERE person.workspace_id = $1 AND person.id = ANY(entry.persons)
                              AND person.member_id = linked.member_id))
                    -- By address it is one other person's when they alone were here then, or are the only one
                    -- known. The erased person counts where the address may be the one they shared.
                    OR (CASE WHEN others.here + (others.is_shared AND person.was_here)::int = 1
                             THEN others.here = 1
                             ELSE others.known = 1 AND NOT others.is_shared END) AS is_others
             FROM entry
             CROSS JOIN LATERAL (
                 -- They may have had it when they left no earlier than the last read that covered the
                 -- account and did not list this entry yet. Without such a read nobody can tell.
                 SELECT COALESCE(bool_or(COALESCE(person.left_on >= (
                            SELECT max(earlier.read_at) AT TIME ZONE 'UTC' FROM system_account_reads earlier
                            WHERE (earlier.workspace_id, earlier.provider) = ($1, entry.provider)
                              AND earlier.scope = COALESCE(entry.scope, earlier.scope) AND {covered}
                              AND earlier.read_at < entry.first_read_at)::date, true)), true) AS was_here
                 FROM policy_directory_people person
                 WHERE person.workspace_id = $1 AND person.id = ANY(entry.persons)) AS person
             CROSS JOIN LATERAL (
                 SELECT count(*) AS known,
                        count(*) FILTER (WHERE COALESCE(
                            other.left_on >= (entry.first_read_at AT TIME ZONE 'UTC')::date, true)) AS here,
                        COALESCE(bool_or(EXISTS (
                            SELECT 1 FROM entry shared
                            WHERE (shared.provider, shared.account_key) = (entry.provider, entry.account_key)
                              AND shared.is_found
                              AND lower(btrim(other.email)) IN
                                  (lower(shared.email), lower(COALESCE(shared.user_name, shared.account))))),
                            false) AS is_shared
                 FROM policy_directory_people other
                 WHERE other.workspace_id = $1 AND other.id <> ALL(entry.persons)
                   AND lower(btrim(other.email)) IN
                       (lower(entry.email), lower(COALESCE(entry.user_name, entry.account)))
                   AND COALESCE({first_day} <= (entry.last_read_at AT TIME ZONE 'UTC')::date, true)) AS others)
         SELECT COALESCE('past:' || entry_id, 'listed:' || row_id) AS id,
                first_value(COALESCE('past:' || entry_id, 'listed:' || row_id)) OVER account AS group_id,
                provider, account, CASE WHEN lower(email) <> lower(account) THEN email END AS email,
                -- Whether the account has closed is one answer for all entries shown: that of the latest.
                first_value(state) OVER account AS state,
                false AS from_people_source, (first_read_at AT TIME ZONE 'UTC')::date AS since,
                (last_read_at AT TIME ZONE 'UTC')::date AS last_seen,
                -- While the system may still list the account, it stays as a whole.
                cardinality(persons) > 0 AND NOT bool_or(is_live) OVER (PARTITION BY provider, account_key)
                    AS removable,
                persons[1] AS person_id, entry_id, row_id
         FROM judged WHERE NOT is_others
         WINDOW account AS (PARTITION BY provider, account_key ORDER BY last_read_at DESC, entry_id DESC NULLS FIRST)
         ORDER BY provider, account_key, last_read_at DESC, entry_id DESC NULLS FIRST"
    )))
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// SQL: the accounts each erasure of request `$2` in workspace `$1` found under a shared address, with
/// the person it was for. Runs stored before that person was kept name them by the erased record.
const SHARED_ACCOUNTS: &str = "SELECT accounts, COALESCE(
         (accounts->>'person')::bigint,
         (SELECT min(person.id) FROM jsonb_array_elements(run.response->'tombstones') AS tombstone
          JOIN policy_directory_people person ON person.workspace_id = $1
           AND tombstone->>'recordId' IN ('person:' || person.id, 'member:' || person.member_id))) AS person_id
     FROM dsr_erasure_runs run
     CROSS JOIN LATERAL jsonb_array_elements(run.response->'sharedAccounts') AS accounts
     WHERE run.workspace_id = $1 AND run.dsr_id = $2";

/// Removes what an erasure kept of an account, once the account has closed or only its history names it:
/// a person decided that these were the erased person's. Exactly the chosen entries go. They lose the
/// name, login and roles, as at an erasure, and the closed row that says the same as one goes with it.
/// An open legal hold on somebody the account may belong to refuses it.
pub async fn remove_kept_account(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    account_ids: &[String],
) -> Result<(), AppError> {
    crate::evidence_retention::require_class_read_access(
        member,
        EvidenceRetentionClass::PeopleRecords,
    )?;
    let workspace_id = &member.workspace_id;
    let anonymised: bool = sqlx::query_scalar(
        "SELECT anonymised_at IS NOT NULL FROM data_subject_requests
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(dsr_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if anonymised {
        return Err(not_found());
    }
    // As at an erasure: a hold that is being placed is in force, or not there yet, before this looks.
    lock_lifecycle_exclusive(
        &mut *connection,
        workspace_id,
        &[EvidenceRetentionClass::PeopleRecords],
    )
    .await
    .map_err(errors::database_unavailable)?;
    lock_rule_shared(
        &mut *connection,
        workspace_id,
        &[EvidenceRetentionClass::PeopleRecords],
    )
    .await
    .map_err(errors::database_unavailable)?;
    lock_people_sources(&mut *connection, workspace_id).await?;
    let kept = load_dsr_kept_accounts(&mut *connection, workspace_id, dsr_id).await?;
    let chosen = account_ids
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|id| {
            kept.iter()
                .find(|account| account.id == *id)
                .ok_or_else(not_found)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if chosen.iter().any(|account| !account.removable) {
        return Err(conflict(ErrorCode::KeptAccountOpen));
    }
    for account in &chosen {
        if kept_account_is_held(&mut *connection, workspace_id, dsr_id, &account.id).await? {
            return Err(conflict(ErrorCode::LegalHoldActive));
        }
    }
    let ids: Vec<&str> = chosen.iter().map(|account| account.id.as_str()).collect();
    sqlx::query(
        "DELETE FROM people_source_accounts
         WHERE workspace_id = $1 AND state = 'deleted'
           AND 'source:' || provider || ':' || account_id = ANY($2)",
    )
    .bind(workspace_id)
    .bind(&ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let (gone, left): (Vec<_>, Vec<_>) = load_kept_entries(&mut *connection, workspace_id, dsr_id)
        .await?
        .into_iter()
        .partition(|entry| ids.contains(&entry.account.id.as_str()));
    // The removal clears what tied the rest of an account to the request, which goes on listing it, and
    // what told whether the account had closed.
    let mut rest: BTreeMap<&str, (&KeptEntry, Vec<i64>)> = BTreeMap::new();
    for entry in &left {
        let is_of_removed = gone
            .iter()
            .any(|gone| gone.account.group_id == entry.account.group_id);
        if let (true, Some(id)) = (is_of_removed, entry.entry_id) {
            rest.entry(&entry.account.group_id)
                .or_insert((entry, Vec::new()))
                .1
                .push(id);
        }
    }
    let left: Vec<_> = rest
        .values()
        .map(|(entry, ids)| {
            json!({ "person": entry.person_id, "left": ids, "state": entry.account.state })
        })
        .collect();
    if !left.is_empty() {
        sqlx::query(
            "UPDATE dsr_erasure_runs
             SET response = jsonb_set(response, '{sharedAccounts}', response->'sharedAccounts' || $3)
             WHERE workspace_id = $1 AND dsr_id = $2 AND (actor_member_id, request_id) = (
                 SELECT actor_member_id, request_id FROM dsr_erasure_runs
                 WHERE workspace_id = $1 AND dsr_id = $2 AND response ? 'sharedAccounts'
                 ORDER BY recorded_at DESC, request_id LIMIT 1)",
        )
        .bind(workspace_id)
        .bind(dsr_id)
        .bind(json!(left))
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    for entry in &gone {
        sqlx::query(
            "UPDATE system_account_history SET erased_person_id = $3 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id)
        .bind(entry.entry_id)
        .bind(entry.person_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    sqlx::query(
        "DELETE FROM system_accounts
         WHERE workspace_id = $1 AND id = ANY($2) AND (closed_at IS NOT NULL OR superseded_at IS NOT NULL)",
    )
    .bind(workspace_id)
    .bind(gone.iter().filter_map(|entry| entry.row_id).collect::<Vec<_>>())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    crate::system_accounts::history::clear_erased(&mut *connection, workspace_id, None).await?;
    let states: Vec<_> = chosen.iter().map(|account| account.state).collect();
    let dsr_ref = dsr_id.to_string();
    record_lifecycle_event(
        connection,
        LifecycleEvent {
            workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_DSR_ERASURE_EXECUTED,
            evidence_class: Some(EvidenceRetentionClass::PeopleRecords),
            target_kind: Some(TARGET_DSR_ERASURE),
            target_ref: Some(&dsr_ref),
            reason: Some(if states.contains(&SystemAccountState::Unlisted) {
                "An account the erasure had kept was removed. Whether it had closed was not known"
            } else {
                "An account the erasure had kept was removed"
            }),
            audit_engagement_id: None,
            metadata: json!({ "dsrId": dsr_ref, "keptAccountsRemoved": states.len(), "accountStates": states }),
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Whether an open legal hold covers people's records as a whole, the erased person or anybody whose
/// member or address the kept account names.
async fn kept_account_is_held(
    connection: &mut PgConnection,
    workspace_id: &str,
    dsr_id: i64,
    account_id: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "WITH kept AS (
             SELECT provider, account_key FROM system_accounts
             WHERE workspace_id = $1 AND 'listed:' || id = $3
             UNION
             SELECT provider, account_key FROM system_account_history
             WHERE workspace_id = $1 AND 'past:' || id = $3),
         named AS (
             SELECT linked_members, ARRAY[lower(account), lower(user_name), lower(email)] AS addresses
             FROM system_accounts JOIN kept USING (provider, account_key) WHERE workspace_id = $1
             UNION ALL
             SELECT linked_members, ARRAY[lower(account), lower(user_name), lower(email)]
             FROM system_account_history JOIN kept USING (provider, account_key) WHERE workspace_id = $1
             UNION ALL
             SELECT '{{}}', ARRAY[lower(email)] FROM people_source_accounts
             WHERE workspace_id = $1 AND 'source:' || provider || ':' || account_id = $3)
         SELECT EXISTS (
             SELECT 1 FROM evidence_legal_holds hold
             WHERE hold.workspace_id = $1 AND hold.evidence_class = 'people_records'
               AND hold.released_at IS NULL
               AND (hold.record_id IS NULL OR EXISTS (
                   SELECT 1 FROM policy_directory_people person
                   WHERE person.workspace_id = $1
                     AND hold.record_id IN ('person:' || person.id, 'member:' || person.member_id)
                     AND (EXISTS (SELECT 1 FROM named
                                  WHERE person.member_id = ANY(named.linked_members)
                                     OR lower(btrim(person.email)) = ANY(named.addresses))
                          OR EXISTS (
                              SELECT 1 FROM ({SHARED_ACCOUNTS}) AS run WHERE run.person_id = person.id)))))"
    )))
    .bind(workspace_id)
    .bind(dsr_id)
    .bind(account_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_erasure(
    connection: &mut PgConnection,
    member: &Member,
    dsr_id: i64,
    request_id: &str,
    request_digest: [u8; 32],
    targets: &[ErasureTarget],
    retained_legal_bases: &[RetainedLegalBasisInput],
    window: Option<DueSoonWindow>,
) -> Result<ExecuteErasureOutcome, AppError> {
    for target in targets {
        crate::evidence_retention::require_class_read_access(member, target.evidence_class)?;
    }

    let header = sqlx::query_as::<_, (Option<DateTime<Utc>>, Vec<String>)>(
        "SELECT closed_at, request_types
         FROM data_subject_requests
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if let Some(existing) = sqlx::query_as::<_, DsrErasureRunRow>(
        "SELECT request_digest, response
         FROM dsr_erasure_runs
         WHERE workspace_id = $1 AND dsr_id = $2 AND actor_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let tombstone_ids: Vec<i64> = existing
            .response
            .get("tombstoneIds")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let retained_ids: Vec<i64> = existing
            .response
            .get("retainedItemIds")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let tombstones =
            load_tombstones_by_ids(&mut *connection, &member.workspace_id, &tombstone_ids).await?;
        let retained_items =
            load_retained_items_by_ids(&mut *connection, &member.workspace_id, &retained_ids)
                .await?;
        return Ok(ExecuteErasureOutcome {
            tombstones,
            retained_items,
            candidate_digests: Vec::new(),
            audit_figure_lost: existing
                .response
                .get("auditFigureLost")
                .and_then(Value::as_bool)
                .unwrap_or_default(),
        });
    }

    if header.0.is_some() {
        return Err(conflict(ErrorCode::RequestAlreadyClosed));
    }
    if !header
        .1
        .iter()
        .any(|kind| kind == DsrRightType::Erasure.as_str())
    {
        return Err(conflict(ErrorCode::DsrNotErasure));
    }

    let locked: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('evidence-retention:' || $1, 0))",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !locked {
        return Err(conflict(ErrorCode::RetentionRunInProgress));
    }

    let target_keys: BTreeSet<(EvidenceRetentionClass, &str)> = targets
        .iter()
        .map(|target| (target.evidence_class, target.record_id.as_str()))
        .collect();
    if retained_legal_bases
        .iter()
        .any(|item| !target_keys.contains(&(item.evidence_class, item.record_id.as_str())))
    {
        return Err(invalid());
    }

    let retained_map: BTreeMap<(EvidenceRetentionClass, String), String> = retained_legal_bases
        .iter()
        .map(|item| {
            (
                (item.evidence_class, item.record_id.clone()),
                item.legal_basis.clone(),
            )
        })
        .collect();

    // L2(X): serialize DSR erasure against concurrent legal hold placement across all targeted
    // classes in deterministic EvidenceRetentionClass::ALL order.
    let target_classes: Vec<EvidenceRetentionClass> =
        targets.iter().map(|target| target.evidence_class).collect();
    lock_lifecycle_exclusive(&mut *connection, &member.workspace_id, &target_classes)
        .await
        .map_err(errors::database_unavailable)?;
    let kept_figures = crate::framework_packs::kept_figures::keep_before_deletion(
        &mut *connection,
        &member.workspace_id,
        window,
    )
    .await?;

    struct TargetPlan {
        target: ErasureTarget,
        blockers: Vec<RetentionBlocker>,
        legal_basis: Option<String>,
        lock_key: CanonicalLockKey,
    }

    let mut plans = Vec::with_capacity(targets.len());
    let mut missing_legal_basis = Vec::new();

    for target in targets {
        let meta = lookup_record(
            &mut *connection,
            &member.workspace_id,
            target.evidence_class,
            &target.record_id,
        )
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;

        if meta.tombstoned_at.is_some() {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }

        let blockers = evaluate_blockers(
            &mut *connection,
            &member.workspace_id,
            target.evidence_class,
            &target.record_id,
        )
        .await
        .map_err(errors::database_unavailable)?;

        let legal_basis = retained_map
            .get(&(target.evidence_class, target.record_id.clone()))
            .cloned();

        if !blockers.is_empty() && legal_basis.is_none() {
            missing_legal_basis.push(DsrErasureBlockedItem {
                evidence_class: target.evidence_class,
                record_id: target.record_id.clone(),
                document_title: None,
                blockers,
            });
            continue;
        }
        plans.push(TargetPlan {
            target: target.clone(),
            blockers,
            legal_basis,
            lock_key: meta.lock_key,
        });
    }

    if !missing_legal_basis.is_empty() {
        name_blocked_documents(&mut *connection, member, &mut missing_legal_basis).await?;
        return Err(AppError::with_payload(
            StatusCode::CONFLICT,
            ErrorCode::RetentionLegalBasisRequired,
            DsrErasureBlockedError {
                error: ErrorCode::RetentionLegalBasisRequired,
                blocked_items: missing_legal_basis,
            },
        ));
    }

    let deletion_reason = format!("DSR #{dsr_id} erasure");
    let mut tombstones = Vec::new();
    let mut tombstone_ids: Vec<i64> = Vec::new();
    let mut retained_items = Vec::new();
    let mut retained_item_ids: Vec<i64> = Vec::new();
    let mut candidate_digests = Vec::new();
    // By reference only, so that no name or address outlives the account here.
    let mut shared = Vec::new();

    // Sort targets by the shared CanonicalLockKey (class -> table -> raw DB PK tuple in
    // COLLATE "C" / numeric ascending order) documented in `evidence_retention::engine`, so
    // advisory/row lock ordering stays a DAG with `rules::update_rule`, retention runs,
    // `set_evidence_retention_due_at`, and the `0162` code-host writers.
    plans.sort_by(|a, b| a.lock_key.cmp(&b.lock_key));

    let mut locked_rule_class: Option<EvidenceRetentionClass> = None;
    for plan in plans {
        if let Some(legal_basis) = plan.legal_basis {
            let (original_digest, _, _) = compute_original_digest(
                &mut *connection,
                &member.workspace_id,
                plan.target.evidence_class,
                &plan.target.record_id,
            )
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;

            let row: RawRetainedItemRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "INSERT INTO dsr_erasure_retained_items (
                     workspace_id, dsr_id, evidence_class, record_id,
                     original_digest, hold_blockers, legal_basis, recorded_by_member_id
                 )
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (workspace_id, dsr_id, evidence_class, record_id)
                 DO UPDATE SET
                     original_digest = EXCLUDED.original_digest,
                     hold_blockers = EXCLUDED.hold_blockers,
                     legal_basis = EXCLUDED.legal_basis,
                     recorded_by_member_id = EXCLUDED.recorded_by_member_id,
                     recorded_at = statement_timestamp()
                 RETURNING id::text AS id, evidence_class, record_id, original_digest,
                           hold_blockers, legal_basis,
                           {recorded_by} AS recorded_by, recorded_at",
                recorded_by = person_json(
                    "dsr_erasure_retained_items.workspace_id",
                    "dsr_erasure_retained_items.recorded_by_member_id",
                ),
            )))
            .bind(&member.workspace_id)
            .bind(dsr_id)
            .bind(plan.target.evidence_class)
            .bind(&plan.target.record_id)
            .bind(&original_digest)
            .bind(sqlx::types::Json(&plan.blockers))
            .bind(&legal_basis)
            .bind(&member.member_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_input)?;

            let item: DsrErasureRetainedItem = row.into();
            if let Ok(parsed_id) = item.id.parse::<i64>() {
                retained_item_ids.push(parsed_id);
            }
            retained_items.push(item);
        } else {
            // Acquire L3(S, class) right before locking/deleting each class in phased ALL order so
            // L3(S, ActivityLog) is never held while waiting on non-ActivityLog row locks.
            if locked_rule_class != Some(plan.target.evidence_class) {
                lock_rule_shared(
                    &mut *connection,
                    &member.workspace_id,
                    &[plan.target.evidence_class],
                )
                .await
                .map_err(errors::database_unavailable)?;
                locked_rule_class = Some(plan.target.evidence_class);
            }
            if plan.target.evidence_class == EvidenceRetentionClass::PeopleRecords {
                let accounts = shared_accounts(
                    &mut *connection,
                    &member.workspace_id,
                    &plan.target.record_id,
                )
                .await
                .map_err(errors::database_unavailable)?;
                shared.push(accounts);
            }
            let outcome = match delete_record_to_tombstone(
                &mut *connection,
                DeleteRecordParams {
                    workspace_id: &member.workspace_id,
                    evidence_class: plan.target.evidence_class,
                    record_id: &plan.target.record_id,
                    actor_member_id: &member.member_id,
                    trigger: DeletionTrigger::DsrErasure,
                    reason: &deletion_reason,
                    dsr_request_id: Some(dsr_id),
                    verify_due: false,
                    check_blockers: true,
                },
            )
            .await?
            {
                DeleteRecordOutcome::Deleted(outcome) => outcome,
                DeleteRecordOutcome::AlreadyTombstoned | DeleteRecordOutcome::NoLongerDue => {
                    return Err(conflict(ErrorCode::EvidenceTombstoned));
                }
                DeleteRecordOutcome::Held(blockers) => {
                    let mut blocked = [DsrErasureBlockedItem {
                        evidence_class: plan.target.evidence_class,
                        record_id: plan.target.record_id,
                        document_title: None,
                        blockers,
                    }];
                    name_blocked_documents(&mut *connection, member, &mut blocked).await?;
                    return Err(AppError::with_payload(
                        StatusCode::CONFLICT,
                        ErrorCode::RetentionLegalBasisRequired,
                        DsrErasureBlockedError {
                            error: ErrorCode::RetentionLegalBasisRequired,
                            blocked_items: blocked.into(),
                        },
                    ));
                }
            };
            if let Ok(parsed_id) = outcome.tombstone.id.parse::<i64>() {
                tombstone_ids.push(parsed_id);
            }
            tombstones.push(outcome.tombstone);
            candidate_digests.extend(outcome.candidate_digests);
        }
    }

    let audit_figure_lost = !tombstones.is_empty()
        && (!kept_figures
            || crate::framework_packs::kept_figures::ended_during_deletion(
                &mut *connection,
                &member.workspace_id,
            )
            .await?);

    let cached_response = json!({
        "auditFigureLost": audit_figure_lost,
        "dsrId": dsr_id.to_string(),
        "tombstoneIds": tombstone_ids,
        "retainedItemIds": retained_item_ids,
        "tombstones": &tombstones,
        "retainedItems": &retained_items,
        "sharedAccounts": shared,
    });

    sqlx::query(
        "INSERT INTO dsr_erasure_runs (
             workspace_id, dsr_id, actor_member_id, request_id, request_digest, response
         )
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(dsr_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(request_digest.as_slice())
    .bind(sqlx::types::Json(&cached_response))
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let dsr_ref = dsr_id.to_string();
    record_lifecycle_event(
        connection,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_DSR_ERASURE_EXECUTED,
            evidence_class: None,
            target_kind: Some(TARGET_DSR_ERASURE),
            target_ref: Some(&dsr_ref),
            reason: Some(&deletion_reason),
            audit_engagement_id: None,
            metadata: json!({
                "dsrId": dsr_ref,
                "tombstonedCount": tombstones.len(),
                "retainedCount": retained_items.len(),
                "auditFigureLost": audit_figure_lost,
            }),
        },
    )
    .await
    .map_err(errors::database_unavailable)?;

    crate::evidence_store::queue_removals(connection, &candidate_digests)
        .await
        .map_err(errors::database_unavailable)?;

    Ok(ExecuteErasureOutcome {
        tombstones,
        retained_items,
        candidate_digests,
        audit_figure_lost,
    })
}
