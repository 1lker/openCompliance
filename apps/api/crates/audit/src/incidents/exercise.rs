//! Incident response and recovery exercises (#1065): the record an incident marked as an exercise
//! carries, the rules that hold it to its evidence, and the schedule per exercise type.
//!
//! - The exercise record: type, scenario, participants, dates, recovery time and recovery point
//!   targets with the measured results (or why one was not measured), what was restored and the
//!   output of a restore verification.
//! - An exercise does not close without its record, nor while a target has neither a measured
//!   result nor a reason, and a missed target needs at least one corrective action
//!   ([`require_closable`]).
//! - A closed exercise is approved by a member other than its owner; reopening it withdraws the
//!   approval ([`withdraw_approval`]).
//! - Findings and corrective actions are the incident's closing review and its follow-up items,
//!   and the timeline is the incident's append-only timeline.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Months, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use std::collections::BTreeMap;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, invalid, invalid_code, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_json},
    validation::{positive_id, text},
};

use super::{
    constants::{MAX_SELECTIONS, TEXT_MAX, TITLE_MAX},
    store::{
        Idempotency, Reader, append_system_timeline_entry, db_now, load_incident_detail,
        load_settings, record_idempotency, record_incident_event,
    },
    types::{CsfFunction, IncidentDetailResponse, IncidentState, TimelineEntryKind},
    validation::{bind_request, optional_text, request_digest, valid_timestamp},
};

/// The longest restore verification output a record keeps, in characters.
pub const VERIFICATION_OUTPUT_MAX: usize = 20_000;
/// The longest schedule interval, in months.
const INTERVAL_MONTHS_MAX: i32 = 60;
/// An exercise due within this many days counts as due soon when neither the workspace nor the
/// server sets a window.
const DEFAULT_DUE_SOON_DAYS: i64 = 30;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExerciseType {
    Tabletop,
    TechnicalRestore,
    Failover,
}

impl ExerciseType {
    pub const ALL: [Self; 3] = [Self::Tabletop, Self::TechnicalRestore, Self::Failover];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tabletop => "tabletop",
            Self::TechnicalRestore => "technical_restore",
            Self::Failover => "failover",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// One recovery objective of an exercise: the target from the continuity plan and what the exercise measured.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryResult {
    #[schema(required = true)]
    pub target_minutes: Option<i32>,
    #[schema(required = true)]
    pub measured_minutes: Option<i32>,
    /// Why the exercise did not measure this objective.
    #[schema(required = true)]
    pub not_measured_reason: Option<String>,
    /// Whether the measured result is within the target; null without both figures.
    #[schema(required = true)]
    pub met: Option<bool>,
}

impl RecoveryResult {
    fn new(target: Option<i32>, measured: Option<i32>, reason: Option<String>) -> Self {
        Self {
            target_minutes: target,
            measured_minutes: measured,
            not_measured_reason: reason,
            met: target
                .zip(measured)
                .map(|(target, measured)| measured <= target),
        }
    }

    /// A target that has neither a measured result nor a reason it was not measured.
    fn is_unanswered(&self) -> bool {
        self.target_minutes.is_some()
            && self.measured_minutes.is_none()
            && self.not_measured_reason.is_none()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExerciseApproval {
    pub approved_by: PersonRef,
    pub approved_at: DateTime<Utc>,
    #[schema(required = true)]
    pub note: Option<String>,
}

/// The business process an exercise rehearsed, from the business impact analysis.
#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
pub struct ExerciseProcess {
    pub id: String,
    pub title: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExerciseRecord {
    pub exercise_type: ExerciseType,
    /// Null when no process was named; an auditor never receives it.
    #[schema(required = true)]
    pub process: Option<ExerciseProcess>,
    pub scenario: String,
    /// The people who took part, by name or role; they need not be workspace members.
    pub participants: Vec<String>,
    pub started_at: DateTime<Utc>,
    #[schema(required = true)]
    pub ended_at: Option<DateTime<Utc>>,
    pub recovery_time: RecoveryResult,
    pub recovery_point: RecoveryResult,
    #[schema(required = true)]
    pub restored_summary: Option<String>,
    /// Output of a restore verification, such as `open-compliance-api verify-recovery`.
    #[schema(required = true)]
    pub restore_verification_output: Option<String>,
    #[schema(required = true)]
    pub approval: Option<ExerciseApproval>,
}

impl NamesPeople for ExerciseRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.approval
            .as_mut()
            .map(|approval| vec![&mut approval.approved_by])
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertExercise {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub exercise_type: ExerciseType,
    /// The process from the business impact analysis that was rehearsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    pub scenario: String,
    #[serde(default)]
    pub participants: Vec<String>,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub rto_target_minutes: Option<i32>,
    #[serde(default)]
    pub rto_measured_minutes: Option<i32>,
    #[serde(default)]
    pub rto_not_measured_reason: Option<String>,
    #[serde(default)]
    pub rpo_target_minutes: Option<i32>,
    #[serde(default)]
    pub rpo_measured_minutes: Option<i32>,
    #[serde(default)]
    pub rpo_not_measured_reason: Option<String>,
    #[serde(default)]
    pub restored_summary: Option<String>,
    #[serde(default)]
    pub restore_verification_output: Option<String>,
    /// The incident's `updatedAt` that was read; a save over an incident that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveExercise {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub note: Option<String>,
    /// The incident's `updatedAt` as the approver read it; an approval of a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

/// How often one exercise type is due; `intervalMonths` null means it has no schedule.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExerciseScheduleSetting {
    pub exercise_type: ExerciseType,
    #[serde(default)]
    #[schema(required = true)]
    pub interval_months: Option<i32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExerciseScheduleState {
    /// The type has no interval.
    NotScheduled,
    /// The type has an interval and no closed exercise yet.
    NeverHeld,
    OnTrack,
    DueSoon,
    Overdue,
}

/// Where one exercise type stands against its schedule.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExerciseScheduleStatus {
    pub exercise_type: ExerciseType,
    #[schema(required = true)]
    pub interval_months: Option<i32>,
    /// When the latest closed exercise of this type ended (or was closed, when it has no end time).
    #[schema(required = true)]
    pub last_held_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    pub state: ExerciseScheduleState,
}

/// Every exercise type with its interval, in the order the product lists them.
pub fn schedule_settings(intervals: &BTreeMap<String, i32>) -> Vec<ExerciseScheduleSetting> {
    ExerciseType::ALL
        .into_iter()
        .map(|exercise_type| ExerciseScheduleSetting {
            exercise_type,
            interval_months: intervals
                .get(exercise_type.as_str())
                .copied()
                .filter(|months| (1..=INTERVAL_MONTHS_MAX).contains(months)),
        })
        .collect()
}

/// Validates a schedule from a settings write: each type at most once, intervals of 1 to 60 months.
pub fn normalize_schedule(
    input: &[ExerciseScheduleSetting],
) -> Result<BTreeMap<String, i32>, AppError> {
    let mut intervals = BTreeMap::new();
    let mut seen = Vec::new();
    for item in input {
        if seen.contains(&item.exercise_type) {
            return Err(invalid());
        }
        seen.push(item.exercise_type);
        if let Some(months) = item.interval_months {
            if !(1..=INTERVAL_MONTHS_MAX).contains(&months) {
                return Err(invalid());
            }
            intervals.insert(item.exercise_type.as_str().to_owned(), months);
        }
    }
    Ok(intervals)
}

pub async fn load_intervals(
    conn: &mut PgConnection,
    workspace_id: &str,
) -> Result<BTreeMap<String, i32>, AppError> {
    let row = sqlx::query_scalar::<_, DbJson<BTreeMap<String, i32>>>(
        "SELECT exercise_intervals FROM incident_workspace_settings WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(conn)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(row.map(|DbJson(intervals)| intervals).unwrap_or_default())
}

/// Each exercise type against its schedule: the latest closed exercise and when the next is due.
pub async fn schedule_status(
    conn: &mut PgConnection,
    workspace_id: &str,
    schedule: &[ExerciseScheduleSetting],
    now: DateTime<Utc>,
    window: Option<DueSoonWindow>,
) -> Result<Vec<ExerciseScheduleStatus>, AppError> {
    let held = sqlx::query_as::<_, (String, DateTime<Utc>)>(
        "SELECT e.exercise_type, max(COALESCE(e.ended_at, i.closed_at))
         FROM incident_exercises e
         JOIN incidents i ON (i.workspace_id, i.id) = (e.workspace_id, e.incident_id)
         WHERE e.workspace_id = $1 AND i.is_exercise AND i.state = 'closed'
         GROUP BY e.exercise_type",
    )
    .bind(workspace_id)
    .fetch_all(conn)
    .await
    .map_err(errors::database_unavailable)?;
    let due_soon = window.map_or(DEFAULT_DUE_SOON_DAYS, |window| i64::from(window.days()));

    let today = now.date_naive();
    Ok(schedule
        .iter()
        .map(|setting| {
            let last_held_at = held
                .iter()
                .find(|(kind, _)| kind == setting.exercise_type.as_str())
                .map(|(_, at)| *at);
            let due_on = setting
                .interval_months
                .zip(last_held_at)
                .and_then(|(months, at)| {
                    at.date_naive()
                        .checked_add_months(Months::new(months.unsigned_abs()))
                });
            let state = match (setting.interval_months, due_on) {
                (None, _) => ExerciseScheduleState::NotScheduled,
                (Some(_), None) => ExerciseScheduleState::NeverHeld,
                (Some(_), Some(due)) if due < today => ExerciseScheduleState::Overdue,
                (Some(_), Some(due)) if (due - today).num_days() <= due_soon => {
                    ExerciseScheduleState::DueSoon
                }
                (Some(_), Some(_)) => ExerciseScheduleState::OnTrack,
            };
            ExerciseScheduleStatus {
                exercise_type: setting.exercise_type,
                interval_months: setting.interval_months,
                last_held_at,
                due_on,
                state,
            }
        })
        .collect())
}

#[derive(FromRow)]
struct ExerciseRow {
    exercise_type: String,
    #[sqlx(json(nullable))]
    process: Option<ExerciseProcess>,
    scenario: String,
    participants: Vec<String>,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    rto_target_minutes: Option<i32>,
    rto_measured_minutes: Option<i32>,
    rto_not_measured_reason: Option<String>,
    rpo_target_minutes: Option<i32>,
    rpo_measured_minutes: Option<i32>,
    rpo_not_measured_reason: Option<String>,
    restored_summary: Option<String>,
    restore_verification_output: Option<String>,
    #[sqlx(json(nullable))]
    approved_by: Option<PersonRef>,
    approved_at: Option<DateTime<Utc>>,
    approval_note: Option<String>,
}

/// The exercise record of an incident, when it has one.
pub async fn load_exercise(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
) -> Result<Option<ExerciseRecord>, AppError> {
    let approved_by_sql = person_json("e.workspace_id", "e.approved_by_member_id");
    let row = sqlx::query_as::<_, ExerciseRow>(sqlx::AssertSqlSafe(format!(
        "SELECT e.exercise_type, e.scenario, e.participants, e.started_at, e.ended_at,
                e.rto_target_minutes, e.rto_measured_minutes, e.rto_not_measured_reason,
                e.rpo_target_minutes, e.rpo_measured_minutes, e.rpo_not_measured_reason,
                e.restored_summary, e.restore_verification_output,
                CASE WHEN e.approved_by_member_id IS NULL THEN NULL ELSE {approved_by_sql} END AS approved_by,
                e.approved_at, e.approval_note,
                (SELECT jsonb_build_object('id', g.record_id::text, 'title', g.title)
                 FROM governance_revisions g
                 WHERE (g.workspace_id, g.record_id) = (e.workspace_id, e.process_record_id)
                 ORDER BY g.revision DESC LIMIT 1) AS process
         FROM incident_exercises e
         WHERE e.workspace_id = $1 AND e.incident_id = $2"
    )))
    .bind(workspace_id)
    .bind(incident_id)
    .fetch_optional(conn)
    .await
    .map_err(errors::database_unavailable)?;

    row.map(|row| {
        let exercise_type = ExerciseType::parse(&row.exercise_type)
            .ok_or_else(|| AppError::internal(ErrorCode::IncidentsUnavailable))?;
        Ok(ExerciseRecord {
            exercise_type,
            process: row.process,
            scenario: row.scenario,
            participants: row.participants,
            started_at: row.started_at,
            ended_at: row.ended_at,
            recovery_time: RecoveryResult::new(
                row.rto_target_minutes,
                row.rto_measured_minutes,
                row.rto_not_measured_reason,
            ),
            recovery_point: RecoveryResult::new(
                row.rpo_target_minutes,
                row.rpo_measured_minutes,
                row.rpo_not_measured_reason,
            ),
            restored_summary: row.restored_summary,
            restore_verification_output: row.restore_verification_output,
            approval: row
                .approved_by
                .zip(row.approved_at)
                .map(|(approved_by, approved_at)| ExerciseApproval {
                    approved_by,
                    approved_at,
                    note: row.approval_note,
                }),
        })
    })
    .transpose()
}

/// Refuses to close an exercise that lacks its evidence: the exercise record, a measured result
/// or a reason for every target, and at least one corrective action when a target was missed:
/// one sent with this close (`corrective_actions`) or one the exercise already has.
pub async fn require_closable(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    corrective_actions: usize,
) -> Result<(), AppError> {
    let Some(record) = load_exercise(conn, workspace_id, incident_id).await? else {
        return Err(invalid_code(ErrorCode::ExerciseResultsRequired));
    };
    let results = [&record.recovery_time, &record.recovery_point];
    if results.iter().any(|result| result.is_unanswered()) {
        return Err(invalid_code(ErrorCode::ExerciseResultsRequired));
    }
    if corrective_actions == 0 && results.iter().any(|result| result.met == Some(false)) {
        // A reopened exercise keeps the follow-up items of its earlier closing review.
        let existing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM incident_follow_ups
             WHERE workspace_id = $1 AND incident_id = $2",
        )
        .bind(workspace_id)
        .bind(incident_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(errors::database_unavailable)?;
        if existing == 0 {
            return Err(invalid_code(ErrorCode::CorrectiveActionRequired));
        }
    }
    Ok(())
}

/// Withdraws the approval of an exercise that is reopened: its results may change again.
pub async fn withdraw_approval(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE incident_exercises
         SET approved_by_member_id = NULL, approved_at = NULL, approval_note = NULL
         WHERE workspace_id = $1 AND incident_id = $2 AND approved_at IS NOT NULL",
    )
    .bind(workspace_id)
    .bind(incident_id)
    .execute(conn)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

fn minutes(value: Option<i32>) -> Result<Option<i32>, AppError> {
    match value {
        Some(minutes) if !(0..=limits::RECOVERY_MINUTES_MAX).contains(&minutes) => Err(invalid()),
        other => Ok(other),
    }
}

/// A result is a measurement or the reason there is none, never both.
fn result_pair(
    measured: Option<i32>,
    reason: Option<&str>,
) -> Result<(Option<i32>, Option<String>), AppError> {
    let measured = minutes(measured)?;
    let reason = optional_text(reason, TEXT_MAX)?;
    if measured.is_some() && reason.is_some() {
        return Err(invalid());
    }
    Ok((measured, reason))
}

fn participants(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut names = Vec::new();
    for name in raw {
        let name = text(name, TITLE_MAX)?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

pub(super) async fn operator_detail(
    conn: &mut PgConnection,
    member: Member,
    incident_id: i64,
    now: DateTime<Utc>,
) -> Result<IncidentDetailResponse, AppError> {
    let settings = load_settings(conn, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        conn,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    people::as_seen_by(member.role, [&mut incident]);
    Ok(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    })
}

#[utoipa::path(
    put, path = "/api/incidents/{id}/exercise", operation_id = "upsertIncidentExercise",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = UpsertExercise,
    responses(
        (status = 200, description = "Exercise record saved: type, scenario, participants, dates, recovery targets and measured results, and restore proof", body = IncidentDetailResponse),
        (status = 400, description = "Invalid exercise record, a result with both a measurement and a reason, or no version named (expected_updated_at_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident or process not found in this workspace", body = ApiError),
        (status = 409, description = "The record is not an exercise, is closed, changed since it was read (revision_changed), or the request ID conflicts", body = ApiError),
        (status = 500, description = "Exercise record could not be saved", body = ApiError)
    )
)]
pub async fn upsert_exercise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpsertExercise>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    let process_id = input.process_id.as_deref().map(positive_id).transpose()?;
    input.scenario = text(&input.scenario, TEXT_MAX)?;
    input.participants = participants(&input.participants)?;
    input.started_at = valid_timestamp(input.started_at)?;
    input.ended_at = input.ended_at.map(valid_timestamp).transpose()?;
    if input.ended_at.is_some_and(|ended| ended < input.started_at) {
        return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
    }
    input.rto_target_minutes = minutes(input.rto_target_minutes)?;
    input.rpo_target_minutes = minutes(input.rpo_target_minutes)?;
    (input.rto_measured_minutes, input.rto_not_measured_reason) = result_pair(
        input.rto_measured_minutes,
        input.rto_not_measured_reason.as_deref(),
    )?;
    (input.rpo_measured_minutes, input.rpo_not_measured_reason) = result_pair(
        input.rpo_measured_minutes,
        input.rpo_not_measured_reason.as_deref(),
    )?;
    input.restored_summary = optional_text(input.restored_summary.as_deref(), TEXT_MAX)?;
    input.restore_verification_output = optional_text(
        input.restore_verification_output.as_deref(),
        VERIFICATION_OUTPUT_MAX,
    )?;

    // The version is no part of the record, so a repeat of a recorded save is answered whether it names one or not.
    let expected_updated_at = input.expected_updated_at.take();
    let digest = request_digest("upsert_incident_exercise", &input)?;
    let now = db_now(&mut tx).await?;
    if record_idempotency(
        &mut tx,
        &member,
        "upsert_incident_exercise",
        &incident_id.to_string(),
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let response = operator_detail(&mut tx, member, incident_id, now).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(response));
    }

    let expected_updated_at =
        expected_updated_at.ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    let (is_exercise, current_state, updated_at) =
        sqlx::query_as::<_, (bool, IncidentState, DateTime<Utc>)>(
            "SELECT is_exercise, state, updated_at FROM incidents
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if !is_exercise {
        return Err(conflict(ErrorCode::NotAnExercise));
    }
    if current_state == IncidentState::Closed {
        return Err(conflict(ErrorCode::IncidentClosed));
    }
    if updated_at != expected_updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    // The revision the targets were read from stays on the record while the process is the same.
    let process_revision = match process_id {
        Some(process_id) => Some(
            sqlx::query_scalar::<_, i32>(
                "SELECT COALESCE(
                    (SELECT e.process_revision FROM incident_exercises e
                     WHERE (e.workspace_id, e.incident_id, e.process_record_id) = ($1, $3, $2)),
                    max(g.revision))
                 FROM governance_revisions g
                 WHERE g.workspace_id = $1 AND g.record_id = $2 AND g.kind = 'process'
                 HAVING count(*) > 0",
            )
            .bind(&member.workspace_id)
            .bind(process_id)
            .bind(incident_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?,
        ),
        None => None,
    };

    let existed = sqlx::query_scalar::<_, bool>(
        "INSERT INTO incident_exercises (
            workspace_id, incident_id, exercise_type, scenario, participants, started_at, ended_at,
            rto_target_minutes, rto_measured_minutes, rto_not_measured_reason,
            rpo_target_minutes, rpo_measured_minutes, rpo_not_measured_reason,
            restored_summary, restore_verification_output, updated_by_member_id, updated_at,
            process_record_id, process_revision
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
         ON CONFLICT (workspace_id, incident_id) DO UPDATE SET
            exercise_type = EXCLUDED.exercise_type,
            scenario = EXCLUDED.scenario,
            participants = EXCLUDED.participants,
            started_at = EXCLUDED.started_at,
            ended_at = EXCLUDED.ended_at,
            rto_target_minutes = EXCLUDED.rto_target_minutes,
            rto_measured_minutes = EXCLUDED.rto_measured_minutes,
            rto_not_measured_reason = EXCLUDED.rto_not_measured_reason,
            rpo_target_minutes = EXCLUDED.rpo_target_minutes,
            rpo_measured_minutes = EXCLUDED.rpo_measured_minutes,
            rpo_not_measured_reason = EXCLUDED.rpo_not_measured_reason,
            restored_summary = EXCLUDED.restored_summary,
            restore_verification_output = EXCLUDED.restore_verification_output,
            updated_by_member_id = EXCLUDED.updated_by_member_id,
            updated_at = EXCLUDED.updated_at,
            process_record_id = EXCLUDED.process_record_id,
            process_revision = EXCLUDED.process_revision
         RETURNING (xmax <> 0)",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(input.exercise_type.as_str())
    .bind(&input.scenario)
    .bind(&input.participants)
    .bind(input.started_at)
    .bind(input.ended_at)
    .bind(input.rto_target_minutes)
    .bind(input.rto_measured_minutes)
    .bind(&input.rto_not_measured_reason)
    .bind(input.rpo_target_minutes)
    .bind(input.rpo_measured_minutes)
    .bind(&input.rpo_not_measured_reason)
    .bind(&input.restored_summary)
    .bind(&input.restore_verification_output)
    .bind(&member.member_id)
    .bind(now)
    .bind(process_id)
    .bind(process_revision)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    sqlx::query(
        "UPDATE incidents SET updated_by_member_id = $3, updated_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    // The timeline keeps every change of the record: its entries cannot be edited afterwards.
    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::Note,
        Some(CsfFunction::Recover),
        if existed {
            "Exercise record updated"
        } else {
            "Exercise record added"
        },
        &results_body(&input),
        "exercise",
        &input.request_id,
        &digest,
    )
    .await?;
    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_updated",
        incident_id,
        None,
    )
    .await?;

    let response = operator_detail(&mut tx, member, incident_id, now).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

fn result_line(name: &str, target: Option<i32>, measured: Option<i32>, reason: bool) -> String {
    let target = target.map_or_else(|| "no target".to_owned(), |m| format!("target {m} min"));
    let result = match (measured, reason) {
        (Some(measured), _) => format!("measured {measured} min"),
        (None, true) => "not measured, reason recorded".to_owned(),
        (None, false) => "not measured yet".to_owned(),
    };
    format!("{name}: {target}, {result}.")
}

/// The timeline body of an exercise record save: the figures as they stood at that moment.
fn results_body(input: &UpsertExercise) -> String {
    [
        result_line(
            "Recovery time",
            input.rto_target_minutes,
            input.rto_measured_minutes,
            input.rto_not_measured_reason.is_some(),
        ),
        result_line(
            "Recovery point",
            input.rpo_target_minutes,
            input.rpo_measured_minutes,
            input.rpo_not_measured_reason.is_some(),
        ),
    ]
    .join(" ")
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/exercise/approval", operation_id = "approveIncidentExercise",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = ApproveExercise,
    responses(
        (status = 200, description = "Closed exercise approved by a member other than its owner", body = IncidentDetailResponse),
        (status = 400, description = "Invalid ID or note", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident not found in this workspace", body = ApiError),
        (status = 409, description = "The record is not a closed exercise, is already approved, the approver owns it, or the request ID conflicts", body = ApiError),
        (status = 500, description = "Approval could not be recorded", body = ApiError)
    )
)]
pub async fn approve_exercise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApproveExercise>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    input.note = optional_text(input.note.as_deref(), TEXT_MAX)?;
    // The version is no part of the decision, so a repeat of a recorded approval is answered whether it names one or not.
    let expected_updated_at = input.expected_updated_at.take();
    let digest = request_digest("approve_incident_exercise", &input)?;
    let now = db_now(&mut tx).await?;
    if record_idempotency(
        &mut tx,
        &member,
        "approve_incident_exercise",
        &incident_id.to_string(),
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let response = operator_detail(&mut tx, member, incident_id, now).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(response));
    }

    let expected_updated_at =
        expected_updated_at.ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    let (is_exercise, current_state, owner_member_id, updated_at) =
        sqlx::query_as::<_, (bool, IncidentState, String, DateTime<Utc>)>(
            "SELECT is_exercise, state, owner_member_id, updated_at FROM incidents
             WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if !is_exercise {
        return Err(conflict(ErrorCode::NotAnExercise));
    }
    if current_state != IncidentState::Closed {
        return Err(conflict(ErrorCode::ExerciseNotClosed));
    }
    // Separation of duties: the member who ran the exercise does not approve it.
    if owner_member_id == member.member_id {
        return Err(conflict(ErrorCode::ExerciseApproverIsOwner));
    }
    if updated_at != expected_updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    let approved = sqlx::query(
        "UPDATE incident_exercises
         SET approved_by_member_id = $3, approved_at = $4, approval_note = $5
         WHERE workspace_id = $1 AND incident_id = $2 AND approved_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&member.member_id)
    .bind(now)
    .bind(&input.note)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if approved.rows_affected() == 0 {
        // A closed exercise always has its record, so no row here means it is approved already.
        return Err(conflict(ErrorCode::ExerciseAlreadyApproved));
    }

    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::Note,
        Some(CsfFunction::Govern),
        "Exercise approved",
        input
            .note
            .as_deref()
            .unwrap_or("Exercise results and corrective actions approved."),
        "exercise-approval",
        &input.request_id,
        &digest,
    )
    .await?;
    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_updated",
        incident_id,
        None,
    )
    .await?;

    let response = operator_detail(&mut tx, member, incident_id, now).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
