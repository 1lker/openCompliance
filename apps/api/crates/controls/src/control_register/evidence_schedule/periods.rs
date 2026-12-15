//! The calendar periods of a control's evidence schedule: which periods have evidence, which
//! are gaps, and the one evidence request asked for each period.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    EvidenceCadence, EvidenceInterval, SCHEDULE_ASSIGNEES, passing_period_answer, period_answer,
    period_evidence, period_revision,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlActivity, LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE, TODAY_UTC,
        date_overdue,
        evidence_requests::{
            REQUEST_AWAITING_SUBMISSION, REQUEST_UNANSWERED,
            roles::{ASSIGNEES, active_in},
        },
        manual_evidence::EvidenceDates,
        record_activity,
        retirement::require_not_retired,
        revisions::require_control,
    },
    errors::{self, conflict, forbidden, invalid, not_found},
    valid_id,
    validation::positive_id,
};

/// SQL: a member of the workspace (`$1`) as a person, by the shared people lookup. Whether they may
/// still act as an operator is a separate check next to it.
pub(crate) fn person(member: &str) -> String {
    crate::people::person_json("$1", member)
}

/// SQL predicate: member `member` of the workspace (`$1`) may still be asked for evidence on the
/// schedule.
fn active_operator(member: &str) -> String {
    active_in(SCHEDULE_ASSIGNEES, "$1", member)
}

/// SQL predicate on a requested period row `period` (`control_evidence_request_periods`): passing
/// evidence covers the period ([`passing_period_answer`]), so a request for it no longer waits for
/// a submission. Every list, count and refusal of a request reads this one predicate. A failed or
/// insufficient check covers the period in the list but closes no request.
pub(crate) fn period_covered(period: &str) -> String {
    format!(
        "COALESCE({}='covered',FALSE)",
        passing_period_answer(
            &format!("{period}.workspace_id"),
            &format!("{period}.control_id"),
            &format!("daterange({period}.period_start,{period}.period_end,'[]')"),
        )
    )
}

/// SQL: the current definition of control `$2` in workspace `$1` with its revision and the
/// member who recorded it.
fn current_definition() -> String {
    format!(
        "SELECT c.id,COALESCE(latest.revision,1) AS revision,
                COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition,
                COALESCE(latest.revised_by_member_id,c.created_by_member_id) AS revised_by_member_id,
                c.created_at,
                c.retired_at
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id=$1 AND c.id=$2"
    )
}

pub(crate) use crate::people::PersonRef;

#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum EvidencePeriodState {
    /// Evidence on the period's revision or a later one covers the period.
    Covered,
    /// The period ended without evidence on its revision.
    Gap,
    /// The current period, with no evidence on the current revision yet.
    Open,
    /// The revision the period is judged by asks for no recurring evidence, so none was required.
    NotRequired,
}

/// Evidence records that cover a period but were recorded on another control revision than the
/// one the period is judged by. Records on a later revision count for the period; records on an
/// earlier revision never do.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct OtherRevisionEvidence {
    /// The control revision the records were recorded on.
    revision: i32,
    evidence_count: i64,
    /// Whether these records count for the period: they are on a later revision.
    counted: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PeriodRequest {
    id: String,
    submitted: bool,
    /// Whether passing evidence covers the period, so the request no longer waits for a
    /// submission, whoever added that evidence. A failed or insufficient check that covers the
    /// period leaves the request waiting.
    covered: bool,
    /// Still waiting for a submission, so no passing evidence covers the period yet, and past its
    /// due date, by the same rule as every other overdue list.
    overdue: bool,
    assignee: PersonRef,
    /// Whether the assignee may still answer the request: an active member whose role may be
    /// asked for evidence, as on every other list of requests.
    assignee_active: bool,
    /// The named assignee who was no longer an active operator when the request was made.
    #[schema(required = true)]
    reassigned_from: Option<PersonRef>,
    due_on: NaiveDate,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidencePeriod {
    start: NaiveDate,
    /// Last day of the period.
    end: NaiveDate,
    state: EvidencePeriodState,
    /// The control revision the period is judged by: the one in force on its last day. The
    /// period under way follows the current revision; a period that ended before a revision was
    /// recorded keeps the revision in force then.
    revision: i32,
    /// Evidence records (manual records and linked check results) on the period's revision or a
    /// later one that cover the period and were valid on its last day, or today while it is
    /// under way.
    evidence_count: i64,
    /// Records on revisions other than the period's that cover it, oldest revision first.
    other_revision_evidence: Vec<OtherRevisionEvidence>,
    #[schema(required = true)]
    request: Option<PeriodRequest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeriodQuery {
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    before: Option<NaiveDate>,
}

#[derive(FromRow)]
struct PeriodSnapshot {
    as_of: DateTime<Utc>,
    revision: i32,
    cadence: Option<String>,
    evidence_interval: Option<String>,
    periods: DbJson<Vec<EvidencePeriod>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidencePeriodPage {
    access: Member,
    as_of: DateTime<Utc>,
    /// The control's current revision.
    revision: i32,
    #[schema(required = true)]
    evidence_cadence: Option<EvidenceCadence>,
    #[schema(required = true)]
    evidence_interval: Option<EvidenceInterval>,
    /// Up to 30 periods of the schedule within the range, newest first. Each period keeps the
    /// interval that was in force when it began.
    periods: Vec<EvidencePeriod>,
    /// Pass as `before` to read older periods.
    #[schema(required = true)]
    next_before: Option<NaiveDate>,
}

fn parse<T: for<'de> Deserialize<'de>>(value: Option<String>) -> Result<Option<T>, AppError> {
    value
        .map(|value| {
            serde_json::from_value(serde_json::Value::String(value)).map_err(|_| invalid())
        })
        .transpose()
}

fn valid_day(day: Option<NaiveDate>) -> Result<(), AppError> {
    match day {
        Some(day) if !(1..=9999).contains(&day.year()) => Err(invalid()),
        _ => Ok(()),
    }
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-periods", operation_id = "listControlEvidencePeriods",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("from" = Option<String>, Query, description = "First day of the range (UTC date); periods start no earlier than the period in which the schedule took effect"),
        ("to" = Option<String>, Query, description = "Last day of the range (UTC date); defaults to today and never reaches past today"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Calendar periods of the evidence schedule within the range, newest first, each cut by the interval in force when it began and with whether evidence exists for it", body = EvidencePeriodPage),
        (status = 400, description = "Invalid control ID, date range or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Evidence periods could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<PeriodQuery>, QueryRejection>,
) -> Result<Json<EvidencePeriodPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    for day in [query.from, query.to, query.before] {
        valid_day(day)?;
    }
    if matches!((query.from, query.to), (Some(from), Some(to)) if from > to) {
        return Err(invalid());
    }
    require_control(&mut tx, &member, id, false).await?;
    let current = current_definition();
    let assignee = person("request.assignee_member_id");
    let assignee_active = active_in(ASSIGNEES, "$1", "request.assignee_member_id");
    let reassigned = person("period.reassigned_from_member_id");
    let covered = period_covered("period");
    let overdue = date_overdue("request.due_on");
    let judged = period_revision("$1", "$2", "periods.range");
    let answer = period_answer("$1", "$2", "periods.range");
    let evidence = period_evidence("$1", "$2", "periods.range");
    let snapshot = sqlx::query_as::<_, PeriodSnapshot>(sqlx::AssertSqlSafe(format!(
        "WITH control AS MATERIALIZED ({current}),
         periods AS (
            SELECT period AS range
            FROM control,
                 LATERAL control_evidence_schedule_periods($1,$2,
                     LEAST(
                         COALESCE($4::date,{TODAY_UTC}),
                         {TODAY_UTC},
                         COALESCE($5::date-1,{TODAY_UTC}),
                         COALESCE((control.retired_at AT TIME ZONE 'UTC')::date,{TODAY_UTC})
                     )) period
            WHERE $3::date IS NULL OR upper(period)>$3::date
            ORDER BY lower(period) DESC LIMIT $6
         ), described AS (
            SELECT lower(periods.range) AS start,upper(periods.range)-1 AS last_day,
                   upper(periods.range)<={TODAY_UTC} AS ended,
                   (SELECT judged.revision FROM ({judged}) judged) AS revision,
                   {answer} AS answer,
                   (SELECT count(*) FILTER (WHERE evidence.counts) FROM ({evidence}) evidence) AS evidence_count,
                   (SELECT COALESCE(jsonb_agg(jsonb_build_object(
                               'revision',other.revision,'evidenceCount',other.records,'counted',other.counted
                           ) ORDER BY other.revision),'[]'::jsonb)
                    FROM (SELECT evidence.revision,count(*) AS records,bool_and(evidence.counts) AS counted
                          FROM ({evidence}) evidence
                          WHERE NOT evidence.own GROUP BY evidence.revision) other) AS other_revision_evidence,
                   (SELECT jsonb_build_object(
                        'id',request.id::text,
                        'submitted',NOT {REQUEST_UNANSWERED},
                        'covered',{covered},
                        'overdue',{REQUEST_AWAITING_SUBMISSION} AND {overdue},
                        'assignee',{assignee},'assigneeActive',{assignee_active},
                        'reassignedFrom',{reassigned},'dueOn',request.due_on)
                    FROM control_evidence_request_periods period
                    JOIN control_evidence_requests request
                      ON (request.workspace_id,request.control_id,request.id)=(period.workspace_id,period.control_id,period.evidence_request_id)
                    WHERE (period.workspace_id,period.control_id)=($1,$2) AND period.period_start=lower(periods.range)) AS request
            FROM periods
         )
         SELECT statement_timestamp() AS as_of,control.revision,
                control.definition->>'evidenceCadence' AS cadence,
                control.definition->>'evidenceInterval' AS evidence_interval,
                COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'start',start,'end',last_day,
                    'state',CASE WHEN answer<>'uncovered' THEN answer WHEN ended THEN 'gap' ELSE 'open' END,
                    'revision',revision,'evidenceCount',evidence_count,
                    'otherRevisionEvidence',other_revision_evidence,'request',request
                ) ORDER BY start DESC) FROM described),'[]'::jsonb) AS periods
         FROM control"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(query.from)
    .bind(query.to)
    .bind(query.before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let DbJson(mut periods) = snapshot.periods;
    let next_before = if periods.len() > PAGE_SIZE {
        periods.truncate(PAGE_SIZE);
        periods.last().map(|period| period.start)
    } else {
        None
    };
    Ok(Json(EvidencePeriodPage {
        access: member,
        as_of: snapshot.as_of,
        revision: snapshot.revision,
        evidence_cadence: parse(snapshot.cadence)?,
        evidence_interval: parse(snapshot.evidence_interval)?,
        periods,
        next_before,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestPeriodEvidence {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    /// First day of a period of the control's evidence schedule, not after today.
    period_start: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeriodRequestResponse {
    access: Member,
    request: RequestedPeriod,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestedPeriod {
    id: String,
    control_revision: i32,
    period_start: NaiveDate,
    period_end: NaiveDate,
    #[sqlx(json)]
    assignee: PersonRef,
    #[sqlx(json)]
    #[schema(required = true)]
    reassigned_from: Option<PersonRef>,
    due_on: NaiveDate,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-periods", operation_id = "requestControlPeriodEvidence",
    params(("id" = String, Path, description = "Control ID")), request_body = RequestPeriodEvidence,
    responses(
        (status = 200, description = "Original period request for the exact request", body = PeriodRequestResponse),
        (status = 201, description = "Evidence requested for the period from the schedule's assignee or the control owner", body = PeriodRequestResponse),
        (status = 400, description = "Invalid input, a day that does not start a period of the interval, or a future period", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "Revision changed, no periodic schedule, the period required no evidence under the revision it is judged by, the period overlaps a requested period, or the request ID conflicts", body = ApiError),
        (status = 500, description = "Period request could not be recorded", body = ApiError)
    )
)]
pub async fn request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RequestPeriodEvidence>, JsonRejection>,
) -> Result<(StatusCode, Json<PeriodRequestResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id)
        || input.expected_revision < 1
        || !(1..=9999).contains(&input.period_start.year())
    {
        return Err(invalid());
    }
    require_control(&mut tx, &member, id, true).await?;
    if let Some(saved) = requested(
        &mut tx,
        &member.workspace_id,
        id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if saved.period_start != input.period_start
            || saved.control_revision != input.expected_revision
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PeriodRequestResponse {
                access: member,
                request: saved,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, id).await?;
    let requested = request_period_inner(
        &mut tx,
        PeriodRequestInput {
            workspace: &member.workspace_id,
            control: id,
            day: Some(input.period_start),
            exact_start: true,
            expected_revision: Some(input.expected_revision),
            requested_by: Some(&member.member_id),
            request_id: Some(&input.request_id),
        },
    )
    .await
    .map_err(|error| match error {
        PeriodRequestError::Read(error) => errors::database_unavailable(error),
        PeriodRequestError::Write(error) => errors::database_input(error),
    })?;
    let saved = match requested {
        PeriodRequestOutcome::Created { revision } => {
            record_activity(
                &mut tx,
                &member,
                id,
                revision,
                ControlActivity::EvidenceRequested,
            )
            .await?;
            requested_after_insert(&mut tx, &member, id, &input.request_id).await?
        }
        PeriodRequestOutcome::NoSchedule => {
            return Err(conflict(ErrorCode::EvidenceScheduleMissing));
        }
        PeriodRequestOutcome::Overlaps => {
            return Err(conflict(ErrorCode::PeriodOverlaps));
        }
        PeriodRequestOutcome::NotPeriodStart => return Err(invalid()),
        PeriodRequestOutcome::NotRequired => {
            return Err(conflict(ErrorCode::PeriodNotRequired));
        }
        PeriodRequestOutcome::RevisionChanged => {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PeriodRequestResponse {
            access: member,
            request: saved,
        }),
    ))
}

async fn requested_after_insert(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<RequestedPeriod, AppError> {
    requested(
        connection,
        &member.workspace_id,
        id,
        &member.member_id,
        request_id,
    )
    .await?
    .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))
}

async fn requested(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
    requested_by: &str,
    request_id: &str,
) -> Result<Option<RequestedPeriod>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT request.id::text AS id,request.control_revision,period.period_start,period.period_end,
                {} AS assignee,COALESCE({},'null'::jsonb) AS reassigned_from,request.due_on
         FROM control_evidence_requests request
         JOIN control_evidence_request_periods period
           ON (period.workspace_id,period.control_id,period.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
         WHERE request.workspace_id=$1 AND request.control_id=$2
           AND request.requested_by_member_id=$3 AND request.request_id=$4",
        person("request.assignee_member_id"),
        person("period.reassigned_from_member_id"),
    )))
    .bind(workspace)
    .bind(id)
    .bind(requested_by)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) struct PeriodRequestInput<'a> {
    pub(super) workspace: &'a str,
    pub(super) control: i64,
    /// A day in the period to request; today on the database clock when absent.
    pub(super) day: Option<NaiveDate>,
    /// The day must be the first day of its period.
    pub(super) exact_start: bool,
    pub(super) expected_revision: Option<i32>,
    /// The requester; the member who recorded the current schedule when absent.
    pub(super) requested_by: Option<&'a str>,
    /// Idempotency key; derived from the period when absent, so each period is asked once.
    pub(super) request_id: Option<&'a str>,
}

pub(super) enum PeriodRequestOutcome {
    Created {
        revision: i32,
    },
    NoSchedule,
    Overlaps,
    NotPeriodStart,
    /// The revision the period is judged by asks for no recurring evidence ([`period_answer`]).
    NotRequired,
    RevisionChanged,
}

#[derive(FromRow)]
struct PeriodPlan {
    revision: i32,
    periodic: bool,
    evidence_interval: Option<String>,
    period_start: Option<NaiveDate>,
    period_end: Option<NaiveDate>,
    future: bool,
    not_required: bool,
    overlaps: bool,
    assignee: String,
    reassigned_from: Option<String>,
    due_on: Option<NaiveDate>,
    revised_by_member_id: String,
}

const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn month_abbr(month: u32) -> &'static str {
    SHORT_MONTHS
        .get(month.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan")
}

/// Formats a concise, plain-English prompt for an auto-generated recurring period evidence
/// request (for example `"Evidence for Q4 2026 (1 Oct – 31 Dec 2026)"`), rather than copying the
/// control's full objective paragraph.
pub(crate) fn format_period_prompt(
    interval: Option<&str>,
    start: NaiveDate,
    end: NaiveDate,
) -> String {
    let range = if start.year() == end.year() {
        format!(
            "{} {} – {} {} {}",
            start.day(),
            month_abbr(start.month()),
            end.day(),
            month_abbr(end.month()),
            end.year()
        )
    } else {
        format!(
            "{} {} {} – {} {} {}",
            start.day(),
            month_abbr(start.month()),
            start.year(),
            end.day(),
            month_abbr(end.month()),
            end.year()
        )
    };
    match interval {
        Some("monthly") => format!(
            "Evidence for {} {} ({range})",
            month_abbr(start.month()),
            start.year()
        ),
        Some("quarterly") => {
            let quarter = (start.month() - 1) / 3 + 1;
            format!("Evidence for Q{quarter} {} ({range})", start.year())
        }
        Some("half_yearly") => {
            let half = if start.month() <= 6 { 1 } else { 2 };
            format!("Evidence for H{half} {} ({range})", start.year())
        }
        Some("yearly") => format!("Evidence for {} ({range})", start.year()),
        _ => format!("Evidence for {range}"),
    }
}

enum PeriodRequestError {
    Read(sqlx::Error),
    Write(sqlx::Error),
}

impl PeriodRequestError {
    fn into_sqlx(self) -> sqlx::Error {
        match self {
            Self::Read(error) | Self::Write(error) => error,
        }
    }
}

/// Requests evidence for one period of the control's schedule that requires evidence under the
/// revision it is judged by ([`period_answer`]). The caller holds the control row lock, so the
/// overlap check and the insert see one committed state; the period keys in the database back
/// this up, and a violation reads as an overlap. The request goes to the named
/// assignee while they are an active operator, otherwise to the control owner with the
/// assignee recorded as `reassigned_from`. It is due a grace window after the period starts
/// or, when asked later, after the day it is made, and never on the day it is made: without a
/// grace window that ends later, it is due the next day.
pub(super) async fn request_period(
    connection: &mut PgConnection,
    input: PeriodRequestInput<'_>,
) -> Result<PeriodRequestOutcome, sqlx::Error> {
    request_period_inner(connection, input)
        .await
        .map_err(PeriodRequestError::into_sqlx)
}

async fn request_period_inner(
    connection: &mut PgConnection,
    input: PeriodRequestInput<'_>,
) -> Result<PeriodRequestOutcome, PeriodRequestError> {
    let current = current_definition();
    let plan = sqlx::query_as::<_, PeriodPlan>(sqlx::AssertSqlSafe(format!(
        "WITH control AS ({current}),
         schedule AS (
            SELECT control.*,
                   COALESCE(control.definition->>'evidenceCadence'='periodic_manual',FALSE) AS periodic,
                   (SELECT period FROM control_evidence_schedule_periods($1,$2,COALESCE($3::date,{TODAY_UTC})) period
                    WHERE period @> COALESCE($3::date,{TODAY_UTC})) AS range,
                   control.definition->>'evidenceAssigneeMemberId' AS named,
                   control.definition->>'ownerMemberId' AS owner
            FROM control
         )
         SELECT schedule.revision,schedule.periodic,
                schedule.definition->>'evidenceInterval' AS evidence_interval,
                lower(schedule.range) AS period_start,upper(schedule.range)-1 AS period_end,
                COALESCE(lower(schedule.range)>{TODAY_UTC},FALSE) AS future,
                COALESCE({answer}='not_required',FALSE) AS not_required,
                EXISTS (SELECT 1 FROM control_evidence_request_periods existing
                        WHERE (existing.workspace_id,existing.control_id)=($1,$2)
                          AND daterange(existing.period_start,existing.period_end,'[]') && schedule.range) AS overlaps,
                CASE WHEN named_active THEN schedule.named ELSE schedule.owner END AS assignee,
                CASE WHEN schedule.named IS NOT NULL AND NOT named_active THEN schedule.named END AS reassigned_from,
                GREATEST(GREATEST(lower(schedule.range),{TODAY_UTC})
                             +COALESCE((schedule.definition->>'evidenceGraceDays')::integer,0),
                         {TODAY_UTC}+1) AS due_on,
                schedule.revised_by_member_id
         FROM schedule
         CROSS JOIN LATERAL (
            SELECT {named_active} AS named_active
         ) assignee",
        named_active = active_operator("schedule.named"),
        answer = period_answer("$1", "$2", "schedule.range"),
    )))
    .bind(input.workspace)
    .bind(input.control)
    .bind(input.day)
    .fetch_optional(&mut *connection)
    .await
    .map_err(PeriodRequestError::Read)?;
    let Some(plan) = plan else {
        return Ok(PeriodRequestOutcome::NoSchedule);
    };
    if !plan.periodic {
        return Ok(PeriodRequestOutcome::NoSchedule);
    }
    if input
        .expected_revision
        .is_some_and(|revision| revision != plan.revision)
    {
        return Ok(PeriodRequestOutcome::RevisionChanged);
    }
    let (Some(period_start), Some(period_end), Some(due_on)) =
        (plan.period_start, plan.period_end, plan.due_on)
    else {
        return Ok(PeriodRequestOutcome::NotPeriodStart);
    };
    if plan.future || (input.exact_start && input.day != Some(period_start)) {
        return Ok(PeriodRequestOutcome::NotPeriodStart);
    }
    if plan.not_required {
        return Ok(PeriodRequestOutcome::NotRequired);
    }
    if plan.overlaps {
        return Ok(PeriodRequestOutcome::Overlaps);
    }
    let requested_by = input.requested_by.unwrap_or(&plan.revised_by_member_id);
    let scheduled_id = format!("schedule-{period_start}");
    let request_id = input.request_id.unwrap_or(&scheduled_id);
    let prompt = format_period_prompt(plan.evidence_interval.as_deref(), period_start, period_end);
    let created = sqlx::query_scalar::<_, i64>(
        "WITH request AS (
            INSERT INTO control_evidence_requests
                (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,
                 requested_by_member_id,request_id)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
            ON CONFLICT DO NOTHING RETURNING workspace_id,control_id,id
         )
         INSERT INTO control_evidence_request_periods
             (workspace_id,control_id,evidence_request_id,period_start,period_end,reassigned_from_member_id)
         SELECT workspace_id,control_id,id,$9,$10,$11 FROM request
         RETURNING evidence_request_id",
    )
    .bind(input.workspace)
    .bind(input.control)
    .bind(plan.revision)
    .bind(&plan.assignee)
    .bind(&prompt)
    .bind(due_on)
    .bind(requested_by)
    .bind(request_id)
    .bind(period_start)
    .bind(period_end)
    .bind(&plan.reassigned_from)
    .fetch_optional(&mut *connection)
    .await;
    Ok(match created {
        Ok(Some(_)) => PeriodRequestOutcome::Created {
            revision: plan.revision,
        },
        Ok(None) => PeriodRequestOutcome::Overlaps,
        Err(error) if overlap_violation(&error) => PeriodRequestOutcome::Overlaps,
        Err(error) => return Err(PeriodRequestError::Write(error)),
    })
}

/// The database refused a second request for the same or an overlapping period of a control.
fn overlap_violation(error: &sqlx::Error) -> bool {
    error.as_database_error().is_some_and(|error| {
        error.is_unique_violation() || error.code().as_deref() == Some(EXCLUSION_VIOLATION)
    })
}

/// PostgreSQL SQLSTATE for a row that conflicts with an exclusion constraint.
const EXCLUSION_VIOLATION: &str = "23P01";

/// The dates evidence submitted for a request covers: the request's period, when it asks for one.
pub(crate) async fn requested_period_dates(
    connection: &mut PgConnection,
    member: &Member,
    control: i64,
    request: i64,
) -> Result<EvidenceDates, AppError> {
    let period: Option<(NaiveDate, NaiveDate)> = sqlx::query_as(
        "SELECT period_start,period_end FROM control_evidence_request_periods
         WHERE (workspace_id,control_id,evidence_request_id)=($1,$2,$3)",
    )
    .bind(&member.workspace_id)
    .bind(control)
    .bind(request)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(
        period.map_or_else(EvidenceDates::default, |(from, to)| EvidenceDates {
            covers_from: Some(from),
            covers_to: Some(to),
            valid_until: None,
        }),
    )
}

/// The period an evidence request asks for, as shown on the request.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestPeriod {
    start: NaiveDate,
    /// Last day of the period.
    end: NaiveDate,
    /// The named assignee who was no longer an active operator, so the control owner was asked.
    #[schema(required = true)]
    reassigned_from_member_id: Option<String>,
    /// Whether passing evidence on the control covers the period. The request then no longer
    /// waits for a submission, whoever added that evidence. A failed or insufficient check that
    /// covers the period leaves the request waiting.
    covered: bool,
}

impl RequestPeriod {
    pub(crate) fn covered(&self) -> bool {
        self.covered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(value: &str) -> NaiveDate {
        value.parse().unwrap()
    }

    #[test]
    fn period_prompt_uses_concise_period_label_for_each_interval() {
        assert_eq!(
            format_period_prompt(Some("quarterly"), day("2026-10-01"), day("2026-12-31")),
            "Evidence for Q4 2026 (1 Oct – 31 Dec 2026)"
        );
        assert_eq!(
            format_period_prompt(Some("monthly"), day("2026-12-01"), day("2026-12-31")),
            "Evidence for Dec 2026 (1 Dec – 31 Dec 2026)"
        );
        assert_eq!(
            format_period_prompt(Some("half_yearly"), day("2026-07-01"), day("2026-12-31")),
            "Evidence for H2 2026 (1 Jul – 31 Dec 2026)"
        );
        assert_eq!(
            format_period_prompt(Some("yearly"), day("2026-01-01"), day("2026-12-31")),
            "Evidence for 2026 (1 Jan – 31 Dec 2026)"
        );
        assert_eq!(
            format_period_prompt(None, day("2026-10-01"), day("2026-12-31")),
            "Evidence for 1 Oct – 31 Dec 2026"
        );
    }
}
