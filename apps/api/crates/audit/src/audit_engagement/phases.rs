//! The dated plan of an engagement: its phases in order, laid from the template of its assurance
//! type when the engagement is created, and moved by an operator while it is open.
//!
//! Whether a phase is done is read from the engagement's own work and never stored: planning ends
//! when the engagement is released to the audit team, the observation period when its last day has
//! passed, evidence collection when no request waits on the organization (with no request made,
//! when its last day has passed), fieldwork when every
//! selected item has a disposition, follow-ups when none is open, and the report when the
//! engagement is closed. An engagement recorded before phases existed reads the same template
//! until its dates are first saved.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{Days, NaiveDate};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AuditEngagement, EngagementActor, assurance::AssuranceType, engagement_in_scope,
    period::PeriodState,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid},
};

/// `access_ends_on` of an engagement whose access has no planned end.
const OPEN_ENDED: NaiveDate = NaiveDate::from_ymd_opt(9999, 12, 31).unwrap();
const EARLIEST: NaiveDate = NaiveDate::from_ymd_opt(2000, 1, 1).unwrap();
const LATEST: NaiveDate = NaiveDate::from_ymd_opt(2200, 1, 1).unwrap();

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PhaseKind {
    /// Scope, evidence selection and the audit team, until the engagement is released.
    Planning,
    /// The operating period of a period type.
    Observation,
    /// Answering the audit team's requests.
    Evidence,
    /// The audit team reviews the selected items.
    Fieldwork,
    /// Follow-ups the audit team raised are resolved.
    FollowUps,
    /// The auditor reports and the engagement is closed.
    Report,
}

impl PhaseKind {
    const fn stored(self) -> &'static str {
        match self {
            Self::Planning => "planning",
            Self::Observation => "observation",
            Self::Evidence => "evidence",
            Self::Fieldwork => "fieldwork",
            Self::FollowUps => "follow_ups",
            Self::Report => "report",
        }
    }
}

impl TryFrom<String> for PhaseKind {
    type Error = serde_json::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        serde_json::from_value(serde_json::Value::String(value))
    }
}

/// Where a phase stands on the server's UTC date.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PhaseStatus {
    /// Its work is done.
    Done,
    /// Its first day has come and its work is not done.
    InProgress,
    /// Its last day has passed and its work is not done.
    Late,
    /// Its first day is still ahead or, once the engagement is closed, its work was never done.
    Upcoming,
    /// Evidence collection is over and the audit team made no request: neither work done nor late.
    NoRequests,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementPhase {
    kind: PhaseKind,
    starts_on: NaiveDate,
    /// The last day of the phase, included.
    ends_on: NaiveDate,
    status: PhaseStatus,
    /// What the phase still waits for, where its work is counted: requests waiting on the
    /// organization, selected items without a disposition, open follow-ups.
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining: Option<i64>,
    /// Everything the phase counts, the remaining included.
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<i64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementPhases {
    access: Member,
    engagement_id: String,
    /// The server's UTC date the statuses were judged on.
    today: NaiveDate,
    /// False once the engagement is completed or revoked: its plan is then a record, and no
    /// phase is in progress or late.
    open: bool,
    /// In plan order.
    phases: Vec<EngagementPhase>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhaseDates {
    kind: PhaseKind,
    starts_on: NaiveDate,
    ends_on: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveEngagementPhases {
    workspace_id: String,
    member_id: String,
    /// Every phase of the engagement, in plan order.
    phases: Vec<PhaseDates>,
    /// The dates of every phase as the member read them. If someone changed any since, the save is refused with
    /// `revision_changed`.
    #[serde(default)]
    expected_phases: Option<Vec<PhaseDates>>,
}

/// How many days each phase of an assurance type takes; the observation period is the
/// engagement's own period and takes no length here.
struct Template {
    planning: u64,
    evidence: u64,
    fieldwork: u64,
    follow_ups: u64,
    report: u64,
}

const fn template(assurance: AssuranceType) -> Template {
    let (planning, evidence, fieldwork, follow_ups, report) = match assurance {
        AssuranceType::Soc2Type1 => (28, 14, 21, 14, 28),
        AssuranceType::Soc2Type2 | AssuranceType::Unspecified => (28, 21, 28, 14, 28),
        AssuranceType::Iso27001Stage1 => (28, 14, 7, 14, 14),
        AssuranceType::Iso27001Stage2 => (28, 14, 14, 30, 21),
        AssuranceType::Iso27001Surveillance => (21, 14, 7, 30, 14),
        AssuranceType::GdprReview => (14, 21, 14, 14, 14),
    };
    Template {
        planning,
        evidence,
        fieldwork,
        follow_ups,
        report,
    }
}

fn plus(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_add_days(Days::new(days)).unwrap_or(LATEST)
}

fn minus(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_sub_days(Days::new(days)).unwrap_or(EARLIEST)
}

/// The days after `earlier` up to and including `later`; none when `later` is not after it.
fn days_between(earlier: NaiveDate, later: NaiveDate) -> u64 {
    u64::try_from((later - earlier).num_days()).unwrap_or(0)
}

/// The phases of the template, with their dates, for an engagement with these dates.
/// `period_until` is the first excluded day, as stored. Fieldwork starts with the access window
/// where that lies after the as-of date or the period. Where the access has an end, follow-ups
/// close on its last day, since the audit team resolves them; a window too short for the
/// template's lengths is shared between the phases. An access that ends with the period or before
/// it leaves no day for either, so they keep the template's lengths after it. The report follows.
fn planned(
    assurance: AssuranceType,
    as_of_on: Option<NaiveDate>,
    period_from: NaiveDate,
    period_until: NaiveDate,
    access_starts_on: Option<NaiveDate>,
    access_ends_on: Option<NaiveDate>,
) -> Vec<(PhaseKind, NaiveDate, NaiveDate)> {
    let days = template(assurance);
    let mut phases = Vec::with_capacity(6);
    // The last day the evidence is judged on, and the day evidence collection starts by default.
    let (anchor, mut evidence_from) = match as_of_on {
        Some(as_of) => {
            let evidence_from = minus(as_of, days.evidence - 1);
            phases.push((
                PhaseKind::Planning,
                minus(evidence_from, days.planning),
                minus(evidence_from, 1),
            ));
            (as_of, evidence_from)
        }
        None => {
            let last = minus(period_until, 1).max(period_from);
            phases.push((
                PhaseKind::Planning,
                minus(period_from, days.planning),
                minus(period_from, 1),
            ));
            phases.push((PhaseKind::Observation, period_from, last));
            (last, plus(last, 1))
        }
    };
    let access_until = access_ends_on.filter(|ends| *ends < OPEN_ENDED && *ends > anchor);
    let mut evidence_until = match as_of_on {
        Some(as_of) => as_of,
        None => {
            // Evidence collection leaves room for the two phases that need the audit team's access.
            let length = access_until.map_or(days.evidence, |ends| {
                days.evidence.min(days_between(anchor, ends) / 3)
            });
            plus(evidence_from, length.max(1) - 1)
        }
    };
    let mut fieldwork_from = plus(evidence_until, 1).min(access_until.unwrap_or(LATEST));
    if let Some(starts) = access_starts_on.filter(|starts| *starts > plus(anchor, 1)) {
        fieldwork_from = starts;
        if as_of_on.is_none() {
            evidence_until = minus(starts, 1);
            evidence_from = evidence_from
                .max(minus(starts, days.evidence))
                .min(evidence_until);
        }
    }
    let (fieldwork_until, follow_ups_from, follow_ups_until) =
        match access_until.filter(|ends| *ends >= fieldwork_from) {
            Some(ends) => {
                // Both phases stand on the one day of a window that has no second.
                let last_days = days_between(minus(fieldwork_from, 1), ends) / 2;
                let follow_ups = days.follow_ups.min(last_days);
                (
                    minus(ends, follow_ups),
                    minus(ends, follow_ups.max(1) - 1),
                    ends,
                )
            }
            None => {
                let until = plus(fieldwork_from, days.fieldwork - 1);
                (until, plus(until, 1), plus(until, days.follow_ups))
            }
        };
    phases.push((PhaseKind::Evidence, evidence_from, evidence_until));
    phases.push((PhaseKind::Fieldwork, fieldwork_from, fieldwork_until));
    phases.push((PhaseKind::FollowUps, follow_ups_from, follow_ups_until));
    phases.push((
        PhaseKind::Report,
        plus(follow_ups_until, 1),
        plus(follow_ups_until, days.report),
    ));
    for phase in &mut phases {
        phase.1 = phase.1.clamp(EARLIEST, LATEST);
        phase.2 = phase.2.clamp(phase.1, LATEST);
    }
    phases
}

fn planned_for(engagement: &AuditEngagement) -> Vec<(PhaseKind, NaiveDate, NaiveDate)> {
    planned(
        engagement.assurance_type,
        engagement.as_of_on,
        engagement.period_from,
        engagement.period_until,
        engagement.access_starts_on,
        engagement.access_ends_on,
    )
}

/// Moves the phases of a new plan that would already be over to `today`, so a plan laid over a
/// running or past period starts no work late. The observation period keeps its dates, which are
/// the engagement's own. A moved phase keeps its length, cut at the day before fieldwork where
/// that is still ahead, and never starts after a later phase. Otherwise the phases up to fieldwork
/// are cut at the last day of the audit team's access.
fn moved_to_come(
    phases: &mut [(PhaseKind, NaiveDate, NaiveDate)],
    today: NaiveDate,
    access_ends_on: Option<NaiveDate>,
) {
    let access_until = access_ends_on.filter(|day| *day >= today);
    let before_fieldwork = phases
        .iter()
        .find(|(kind, ..)| *kind == PhaseKind::Fieldwork)
        .map(|(_, starts_on, _)| minus(*starts_on, 1))
        .filter(|day| *day >= today);
    let mut next_starts_on = LATEST;
    for (kind, starts_on, ends_on) in phases.iter_mut().rev() {
        if *kind == PhaseKind::Observation {
            continue;
        }
        if *ends_on < today {
            let last = (today + (*ends_on - *starts_on)).min(LATEST);
            *starts_on = today.min(next_starts_on);
            let cut = match kind {
                PhaseKind::Planning | PhaseKind::Evidence => before_fieldwork.or(access_until),
                PhaseKind::Fieldwork => access_until,
                _ => None,
            };
            *ends_on = cut.map_or(last, |day| last.min(day));
        }
        next_starts_on = *starts_on;
    }
}

/// Whether a phase that starts on `earlier` may stand before one that starts on `later`: phases
/// may overlap but never start before an earlier one. Planning and the observation period are
/// the exception, because an engagement is often planned while its period already runs.
fn in_order(earlier: &PhaseDates, later: &PhaseDates) -> bool {
    earlier.starts_on <= later.starts_on
        || (earlier.kind, later.kind) == (PhaseKind::Planning, PhaseKind::Observation)
}

async fn insert(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    phases: &[(PhaseKind, NaiveDate, NaiveDate)],
    updated_by: Option<&Member>,
) -> Result<(), AppError> {
    for (position, (kind, starts_on, ends_on)) in (1_i16..).zip(phases) {
        sqlx::query(
            "INSERT INTO audit_engagement_phases
                 (workspace_id, engagement_id, kind, position, starts_on, ends_on,
                  updated_by_member_id, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::text, CASE WHEN $7::text IS NOT NULL THEN statement_timestamp() END)
             ON CONFLICT (workspace_id, engagement_id, kind) DO UPDATE
             SET starts_on = EXCLUDED.starts_on, ends_on = EXCLUDED.ends_on,
                 updated_by_member_id = EXCLUDED.updated_by_member_id,
                 updated_at = EXCLUDED.updated_at
             WHERE (audit_engagement_phases.starts_on, audit_engagement_phases.ends_on)
                 IS DISTINCT FROM (EXCLUDED.starts_on, EXCLUDED.ends_on)",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind(kind.stored())
        .bind(position)
        .bind(starts_on)
        .bind(ends_on)
        .bind(updated_by.map(|member| member.member_id.as_str()))
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

/// Lays the template over a new engagement, with no phase of work already over.
pub(super) async fn plan_new(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(), AppError> {
    let today = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let mut phases = planned_for(engagement);
    moved_to_come(&mut phases, today, engagement.access_ends_on);
    insert(connection, engagement, &phases, None).await
}

#[derive(sqlx::FromRow)]
struct Counts {
    today: NaiveDate,
    waiting_requests: i64,
    requests: i64,
}

#[derive(sqlx::FromRow)]
struct StoredPhase {
    #[sqlx(try_from = "String")]
    kind: PhaseKind,
    starts_on: NaiveDate,
    ends_on: NaiveDate,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditPhaseChange {
    kind: PhaseKind,
    assurance_type: AssuranceType,
    pub previous_starts_on: NaiveDate,
    pub previous_ends_on: NaiveDate,
    pub starts_on: NaiveDate,
    pub ends_on: NaiveDate,
}

impl AuditPhaseChange {
    pub fn phase(&self) -> &'static str {
        self.kind.stored()
    }
}

fn dates_of(phases: &[PhaseDates]) -> Vec<(PhaseKind, NaiveDate, NaiveDate)> {
    phases
        .iter()
        .map(|phase| (phase.kind, phase.starts_on, phase.ends_on))
        .collect()
}

/// The same baseline for display and edits, including a legacy plan's first save.
async fn current_dates(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<(PhaseKind, NaiveDate, NaiveDate)>, AppError> {
    let stored = sqlx::query_as::<_, StoredPhase>(
        "SELECT kind, starts_on, ends_on FROM audit_engagement_phases
         WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY position",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(if stored.is_empty() {
        planned_for(engagement)
    } else {
        stored
            .into_iter()
            .map(|phase| (phase.kind, phase.starts_on, phase.ends_on))
            .collect()
    })
}

async fn plan(
    connection: &mut PgConnection,
    member: Member,
    engagement: &AuditEngagement,
) -> Result<EngagementPhases, AppError> {
    let (today, open, phases) = compute(connection, engagement).await?;
    Ok(EngagementPhases {
        access: member,
        engagement_id: engagement.id.clone(),
        today,
        open,
        phases,
    })
}

async fn compute(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(NaiveDate, bool, Vec<EngagementPhase>), AppError> {
    let dates = current_dates(connection, engagement).await?;
    // A request counts as waiting until its answer is with the audit team; a withdrawn one is
    // not counted at all. `in_review` reads as waiting for both sides, so nothing here tells the
    // audit team that an answer is being prepared.
    let counts = sqlx::query_as::<_, Counts>(
        "SELECT (now() AT TIME ZONE 'UTC')::date AS today,
                count(*) FILTER (WHERE state IN ('open', 'in_review', 'returned')) AS waiting_requests,
                count(*) FILTER (WHERE state <> 'withdrawn') AS requests
         FROM audit_engagement_requests
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let closed = engagement.completed_at.is_some();
    let open = !closed && engagement.revoked_at.is_none();
    let released = engagement.released_at.is_some();
    let reviewed = engagement
        .reviewed_items
        .unwrap_or_else(|| (engagement.review_items - engagement.items_to_review).max(0));
    let reviewable = reviewed + engagement.items_to_review;
    let open_follow_ups = engagement.open_follow_ups.unwrap_or(0);
    let fieldwork_done = released && reviewable > 0 && engagement.items_to_review == 0;
    let phases = dates
        .into_iter()
        .map(|(kind, starts_on, ends_on)| {
            let (done, remaining, total) = match kind {
                PhaseKind::Planning => (released, None, None),
                PhaseKind::Observation => {
                    (engagement.period_state == PeriodState::Ended, None, None)
                }
                // With no request made, only the finished review says the collection is over: a
                // last day that passed is not work done.
                PhaseKind::Evidence => (
                    released
                        && counts.waiting_requests == 0
                        && (counts.requests > 0 || fieldwork_done),
                    Some(counts.waiting_requests),
                    Some(counts.requests),
                ),
                PhaseKind::Fieldwork => (
                    fieldwork_done,
                    Some(engagement.items_to_review),
                    Some(reviewable),
                ),
                PhaseKind::FollowUps => (
                    (fieldwork_done || closed) && open_follow_ups == 0,
                    Some(open_follow_ups),
                    None,
                ),
                PhaseKind::Report => (closed, None, None),
            };
            // Closing the engagement finishes its report, not work that was left open.
            let status = if done {
                PhaseStatus::Done
            } else if kind == PhaseKind::Evidence
                && released
                && counts.requests == 0
                && (!open || counts.today > ends_on)
            {
                PhaseStatus::NoRequests
            } else if !open || counts.today < starts_on {
                PhaseStatus::Upcoming
            } else if counts.today > ends_on {
                PhaseStatus::Late
            } else {
                PhaseStatus::InProgress
            };
            let counted = open && !matches!(status, PhaseStatus::Done | PhaseStatus::NoRequests);
            EngagementPhase {
                kind,
                starts_on,
                ends_on,
                status,
                remaining: remaining.filter(|_| counted),
                total: total.filter(|total| counted && *total > 0),
            }
        })
        .collect();
    Ok((counts.today, open, phases))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/phases", operation_id = "listAuditEngagementPhases",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "The engagement's phases in plan order, each with its dates and where it stands today", body = EngagementPhases),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngagementPhases>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let phases = plan(&mut tx, member, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(phases))
}

#[utoipa::path(
    put, path = "/api/audit-engagements/{id}/phases", operation_id = "saveAuditEngagementPhases",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = SaveEngagementPhases,
    responses(
        (status = 200, description = "Dates saved; the phases as they now stand", body = EngagementPhases),
        (status = 400, description = "A phase is missing, repeated or out of order, or its dates are not a range", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or actor binding required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked, or revision_changed when the dates are no longer the expected ones", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SaveEngagementPhases>, JsonRejection>,
) -> Result<Json<EngagementPhases>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    EngagementActor {
        workspace_id: input.workspace_id,
        member_id: input.member_id,
    }
    .validate(&member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.completed_at.is_some() || engagement.revoked_at.is_some() {
        return Err(conflict(ErrorCode::EngagementClosed));
    }
    // The phases are the template's, in its order: dates move, phases are neither added nor dropped.
    let expected = planned_for(&engagement);
    let named = input.phases.len() == expected.len()
        && input
            .phases
            .iter()
            .zip(&expected)
            .all(|(phase, (kind, ..))| phase.kind == *kind);
    let dated = input.phases.iter().all(|phase| {
        phase.starts_on <= phase.ends_on && phase.starts_on >= EARLIEST && phase.ends_on <= LATEST
    });
    let ordered = input.phases.iter().enumerate().all(|(position, later)| {
        input.phases[..position]
            .iter()
            .all(|earlier| in_order(earlier, later))
    });
    if !(named && dated && ordered) {
        return Err(invalid());
    }
    let dates = dates_of(&input.phases);
    // The engagement row is locked for update through both writes.
    let previous = current_dates(&mut tx, &engagement).await?;
    // A repeat of a save whose answer got lost finds its own dates, not a colleague's.
    if previous != dates
        && input
            .expected_phases
            .as_deref()
            .is_some_and(|read| dates_of(read) != previous)
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    insert(&mut tx, &engagement, &dates, Some(&member)).await?;
    for (kind, previous_starts_on, previous_ends_on) in previous {
        let Some(&(_, starts_on, ends_on)) = dates.iter().find(|date| date.0 == kind) else {
            continue;
        };
        if (starts_on, ends_on) == (previous_starts_on, previous_ends_on) {
            continue;
        }
        let change = AuditPhaseChange {
            kind,
            assurance_type: engagement.assurance_type,
            previous_starts_on,
            previous_ends_on,
            starts_on,
            ends_on,
        };
        sqlx::query(
            "INSERT INTO access_events
                 (workspace_id, member_id, kind, audit_engagement_id, audit_phase_change)
             VALUES ($1, $2, 'audit_phase_dates_changed', $3, $4)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&engagement.id)
        .bind(sqlx::types::Json(change))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let phases = plan(&mut tx, member, &engagement).await?;
    persist(&mut tx, &engagement, phases.open, &phases.phases).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(phases))
}

// Match Home's currentPhaseIndex, including overlapping dates and no-request plans.
// Only the current kind is announced. Dates, counts and late status alone are silent.
async fn persist(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    open: bool,
    phases: &[EngagementPhase],
) -> Result<(), AppError> {
    // Closed plans can still show unfinished work as upcoming, but no phase is active.
    let current = if open {
        phases
            .iter()
            .find(|phase| phase.status == PhaseStatus::Late)
            .or_else(|| {
                phases
                    .iter()
                    .find(|p| !matches!(p.status, PhaseStatus::Done | PhaseStatus::NoRequests))
            })
            .map_or("none", |phase| phase.kind.stored())
    } else {
        "none"
    };
    sqlx::query(
        "INSERT INTO audit_phase_heads AS h (workspace_id, engagement_id, phase)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, engagement_id) DO UPDATE
         SET phase = excluded.phase, version = h.version + 1
         WHERE h.phase IS DISTINCT FROM excluded.phase",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(current)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

// A legacy engagement may be edited before the first scheduler pass.
pub(super) async fn ensure_baseline(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(), AppError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM audit_phase_heads WHERE workspace_id=$1 AND engagement_id=$2)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !exists {
        refresh(connection, engagement).await?;
    }
    Ok(())
}

// All callers hold the engagement row lock. Read the work in a new statement
// after taking that lock so a competing transaction's committed work is visible.
pub(super) async fn refresh(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(), AppError> {
    refresh_id(connection, &engagement.workspace_id, &engagement.id).await
}

async fn refresh_id(
    connection: &mut PgConnection,
    workspace: &str,
    id: &str,
) -> Result<(), AppError> {
    use super::{
        ENGAGEMENT_FIELDS, PEOPLE_SQL, assurance::assurance_sql, period::PERIOD_STATE_SQL,
    };
    let assurance = assurance_sql(false);
    let query = format!(
        "SELECT e.*, {PERIOD_STATE_SQL}, {ENGAGEMENT_FIELDS}, {PEOPLE_SQL}, {assurance}
         FROM audit_engagements e WHERE e.workspace_id=$1 AND e.id=$2"
    );
    let engagement = sqlx::query_as::<_, AuditEngagement>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .bind(id)
        .bind(None::<&str>)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .with_lifecycle();
    let (_, open, phases) = compute(connection, &engagement).await?;
    persist(connection, &engagement, open, &phases).await
}

/// Reconcile time-only transitions in one workspace, one short transaction per plan.
pub async fn reconcile(pool: &sqlx::PgPool, workspace: &str) -> Result<(), AppError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM audit_engagements WHERE workspace_id=$1
         AND completed_at IS NULL AND revoked_at IS NULL ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .map_err(errors::database_unavailable)?;
    for id in ids {
        let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
        let locked = sqlx::query(
            "SELECT id FROM audit_engagements WHERE workspace_id=$1 AND id=$2
             AND completed_at IS NULL AND revoked_at IS NULL FOR UPDATE",
        )
        .bind(workspace)
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if locked.is_some() {
            refresh_id(&mut tx, workspace, &id).await?;
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
    }
    Ok(())
}

pub async fn schedule(pool: sqlx::PgPool) {
    loop {
        match sqlx::query_scalar::<_, String>("SELECT id FROM workspaces ORDER BY id")
            .fetch_all(&pool)
            .await
        {
            Ok(workspaces) => {
                for workspace in workspaces {
                    if reconcile(&pool, &workspace).await.is_err() {
                        tracing::warn!("Could not reconcile audit phases for a workspace");
                    }
                }
            }
            Err(_) => tracing::warn!("Could not list workspaces for audit phases"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

// A legacy selection follows the policy revisions in force during its period.
// Inject this callback at router assembly to keep controls independent of audit.
pub fn policy_changes() -> crate::control_register::policies::PolicyAuditPhases {
    crate::control_register::policies::PolicyAuditPhases(|connection, workspace, policy| {
        Box::pin(refresh_linked(
            connection,
            workspace,
            Some(policy),
            None,
            None,
        ))
    })
}

pub(crate) async fn evidence_changed(
    connection: &mut PgConnection,
    workspace: &str,
    check: Option<&str>,
    document: Option<(i64, i32)>,
) -> Result<(), AppError> {
    refresh_linked(connection, workspace, None, check, document).await
}

// A redaction can make a restricted item available, and retention can remove it.
// Lock in engagement order before reading the review counts, as for direct edits.
async fn refresh_linked(
    connection: &mut PgConnection,
    workspace: &str,
    policy: Option<i64>,
    check: Option<&str>,
    document: Option<(i64, i32)>,
) -> Result<(), AppError> {
    let (document_id, version) = document.unzip();
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT e.id FROM audit_engagements e WHERE e.workspace_id=$1
         AND e.completed_at IS NULL AND e.revoked_at IS NULL AND e.id IN (
            SELECT engagement_id FROM audit_engagement_policies WHERE workspace_id=$1 AND policy_id=$2
            UNION ALL
            SELECT engagement_id FROM audit_engagement_checks WHERE workspace_id=$1 AND check_id=$3
            UNION ALL
            SELECT engagement_id FROM audit_engagement_document_versions
            WHERE workspace_id=$1 AND document_id=$4 AND document_version=$5
         ) ORDER BY e.id FOR UPDATE OF e",
    )
    .bind(workspace)
    .bind(policy)
    .bind(check)
    .bind(document_id)
    .bind(version)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for id in ids {
        refresh_id(connection, workspace, &id).await?;
    }
    Ok(())
}
