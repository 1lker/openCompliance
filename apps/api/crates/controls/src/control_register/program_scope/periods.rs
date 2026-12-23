use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{ScopeEntryResponse, bind_session, lock_for_update, reason, register_entry, valid_day};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{
        PAGE_SIZE, evidence_requests::REQUEST_AWAITING_SUBMISSION, invalid, not_found, positive_id,
    },
    errors,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetireScopeEntry {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The open in-scope period this retirement closes.
    period_id: String,
    /// First UTC day the entry is out of scope. A future day takes effect on that day.
    retired_on: NaiveDate,
    /// Up to 2,000 characters after trimming.
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReenterScopeEntry {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The latest, retired period this new period follows.
    expected_period_id: String,
    /// First UTC day back in scope; on or after the previous retirement day.
    in_scope_from: NaiveDate,
    /// Up to 2,000 characters after trimming.
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrectScopeFirstDay {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The entry's first in-scope period ID.
    period_id: String,
    /// The first period's current `inScopeFrom` day as observed before the correction.
    expected_in_scope_from: NaiveDate,
    /// Corrected first UTC day in scope. Must differ from the current first day, and when the
    /// first period is retired must be on or before its retirement day.
    in_scope_from: NaiveDate,
    /// Up to 2,000 characters after trimming.
    reason: String,
}

#[derive(FromRow)]
struct FirstDayCorrectionRow {
    scope_entry_id: i64,
    period_id: i64,
    previous_in_scope_from: NaiveDate,
    in_scope_from: NaiveDate,
    reason: String,
}

#[derive(FromRow)]
struct PeriodRow {
    id: i64,
    scope_entry_id: i64,
    in_scope_from: NaiveDate,
    retired_on: Option<NaiveDate>,
    entry_reason: Option<String>,
    retirement_reason: Option<String>,
}

const PERIOD_FIELDS: &str =
    "id, scope_entry_id, in_scope_from, retired_on, entry_reason, retirement_reason";

async fn latest_period(
    connection: &mut PgConnection,
    member: &Member,
    entry_id: i64,
) -> Result<PeriodRow, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PERIOD_FIELDS} FROM program_scope_periods
         WHERE workspace_id=$1 AND scope_entry_id=$2 ORDER BY id DESC LIMIT 1"
    )))
    .bind(&member.workspace_id)
    .bind(entry_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn first_period(
    connection: &mut PgConnection,
    member: &Member,
    entry_id: i64,
) -> Result<PeriodRow, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PERIOD_FIELDS} FROM program_scope_periods
         WHERE workspace_id=$1 AND scope_entry_id=$2 ORDER BY id ASC LIMIT 1"
    )))
    .bind(&member.workspace_id)
    .bind(entry_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    post, path = "/api/program/scope/{id}/retirement", operation_id = "retireProgramScopeEntry",
    params(("id" = String, Path, description = "Scope entry ID")), request_body = RetireScopeEntry,
    responses(
        (status = 200, description = "The original retirement for an identical request by this operator", body = ScopeEntryResponse),
        (status = 201, description = "Retirement recorded on the open in-scope period", body = ScopeEntryResponse),
        (status = 400, description = "Missing reason, invalid date, or a retirement day before the period starts", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Scope entry or period unavailable in this scope", body = ApiError),
        (status = 409, description = "The period changed or the request ID belongs to a different retirement", body = ApiError),
        (status = 500, description = "The retirement could not be recorded", body = ApiError)
    )
)]
pub async fn retire(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RetireScopeEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeEntryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let period_id = positive_id(&input.period_id)?;
    let retired_on = valid_day(input.retired_on)?;
    let reason = reason(&input.reason)?;
    lock_for_update(&mut tx, &member, id).await?;
    let replay = sqlx::query_as::<_, PeriodRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {PERIOD_FIELDS} FROM program_scope_periods
         WHERE workspace_id=$1 AND retired_by_member_id=$2 AND retirement_request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved) = replay {
        if saved.scope_entry_id != id
            || saved.id != period_id
            || saved.retired_on != Some(retired_on)
            || saved.retirement_reason.as_deref() != Some(reason.as_str())
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let latest = latest_period(&mut tx, &member, id).await?;
        if latest.id != period_id || latest.retired_on.is_some() {
            return Err(errors::conflict(ErrorCode::PeriodChanged));
        }
        if retired_on < latest.in_scope_from {
            return Err(errors::invalid_code(ErrorCode::RetirementBeforeInScopeFrom));
        }
        sqlx::query(
            "UPDATE program_scope_periods
             SET retired_on=$4, retired_at=statement_timestamp(), retired_by_member_id=$5,
                 retirement_reason=$6, retirement_request_id=$7
             WHERE workspace_id=$1 AND scope_entry_id=$2 AND id=$3 AND retired_on IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(period_id)
        .bind(retired_on)
        .bind(&member.member_id)
        .bind(&reason)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        crate::program_activity::scope_entry(&mut tx, &member, "scope_entry_retired", id).await?;
        StatusCode::CREATED
    };
    let entry = register_entry(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ScopeEntryResponse {
            access: member,
            entry,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/program/scope/{id}/periods", operation_id = "reenterProgramScopeEntry",
    params(("id" = String, Path, description = "Scope entry ID")), request_body = ReenterScopeEntry,
    responses(
        (status = 200, description = "The original period for an identical request by this operator", body = ScopeEntryResponse),
        (status = 201, description = "A new in-scope period recorded after the retirement gap", body = ScopeEntryResponse),
        (status = 400, description = "Missing reason, invalid date, or a start before the previous retirement day", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "The latest period changed, the entry is still in scope, or the request ID belongs to a different period", body = ApiError),
        (status = 500, description = "The period could not be recorded", body = ApiError)
    )
)]
pub async fn reenter(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReenterScopeEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeEntryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let expected_period_id = positive_id(&input.expected_period_id)?;
    let in_scope_from = valid_day(input.in_scope_from)?;
    let reason = reason(&input.reason)?;
    lock_for_update(&mut tx, &member, id).await?;
    let replay = sqlx::query_as::<_, PeriodRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {PERIOD_FIELDS} FROM program_scope_periods
         WHERE workspace_id=$1 AND entered_by_member_id=$2 AND entry_request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved) = replay {
        let previous = sqlx::query_scalar::<_, i64>(
            "SELECT max(id) FROM program_scope_periods
             WHERE workspace_id=$1 AND scope_entry_id=$2 AND id < $3",
        )
        .bind(&member.workspace_id)
        .bind(saved.scope_entry_id)
        .bind(saved.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if saved.scope_entry_id != id
            || previous != expected_period_id
            || saved.in_scope_from != in_scope_from
            || saved.entry_reason.as_deref() != Some(reason.as_str())
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let latest = latest_period(&mut tx, &member, id).await?;
        if latest.id != expected_period_id {
            return Err(errors::conflict(ErrorCode::PeriodChanged));
        }
        let still_in_scope = sqlx::query_scalar::<_, bool>(
            "SELECT program_scope_entry_in_scope($1, $2, program_scope_today(), 'infinity')",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let Some(retired_on) = latest.retired_on.filter(|_| !still_in_scope) else {
            return Err(errors::conflict(ErrorCode::ScopeEntryInScope));
        };
        if in_scope_from < retired_on {
            return Err(errors::invalid_code(ErrorCode::InScopeFromBeforeRetirement));
        }
        sqlx::query(
            "INSERT INTO program_scope_periods
                 (workspace_id,scope_entry_id,in_scope_from,entered_by_member_id,entry_reason,entry_request_id)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(in_scope_from)
        .bind(&member.member_id)
        .bind(&reason)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        crate::program_activity::scope_entry(&mut tx, &member, "scope_entry_reentered", id).await?;
        StatusCode::CREATED
    };
    let entry = register_entry(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ScopeEntryResponse {
            access: member,
            entry,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/program/scope/{id}/first-day", operation_id = "correctProgramScopeFirstDay",
    params(("id" = String, Path, description = "Scope entry ID")), request_body = CorrectScopeFirstDay,
    responses(
        (status = 200, description = "The original correction for an identical request by this operator", body = ScopeEntryResponse),
        (status = 201, description = "First in-scope day corrected; the previous day and reason stay recorded on the entry and in Activity", body = ScopeEntryResponse),
        (status = 400, description = "Missing reason, invalid date, unchanged first day, or a first day after the first period's retirement day", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "The first period changed or the request ID belongs to a different correction", body = ApiError),
        (status = 500, description = "The correction could not be recorded", body = ApiError)
    )
)]
pub async fn correct_first_day(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CorrectScopeFirstDay>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeEntryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let period_id = positive_id(&input.period_id)?;
    let expected_in_scope_from = valid_day(input.expected_in_scope_from)?;
    let in_scope_from = valid_day(input.in_scope_from)?;
    let reason = reason(&input.reason)?;
    lock_for_update(&mut tx, &member, id).await?;
    let replay = sqlx::query_as::<_, FirstDayCorrectionRow>(
        "SELECT scope_entry_id, period_id, previous_in_scope_from, in_scope_from, reason
         FROM program_scope_first_day_corrections
         WHERE workspace_id=$1 AND corrected_by_member_id=$2 AND request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved) = replay {
        if saved.scope_entry_id != id
            || saved.period_id != period_id
            || saved.previous_in_scope_from != expected_in_scope_from
            || saved.in_scope_from != in_scope_from
            || saved.reason != reason
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let first = first_period(&mut tx, &member, id).await?;
        if first.id != period_id || first.in_scope_from != expected_in_scope_from {
            return Err(errors::conflict(ErrorCode::PeriodChanged));
        }
        if in_scope_from == first.in_scope_from {
            return Err(errors::invalid_code(ErrorCode::InScopeFromUnchanged));
        }
        if first
            .retired_on
            .is_some_and(|retired_on| in_scope_from > retired_on)
        {
            return Err(errors::invalid_code(ErrorCode::InScopeFromAfterRetirement));
        }
        sqlx::query(
            "UPDATE program_scope_periods
             SET in_scope_from=$4
             WHERE workspace_id=$1 AND scope_entry_id=$2 AND id=$3",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(period_id)
        .bind(in_scope_from)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let correction_id: i64 = sqlx::query_scalar(
            "INSERT INTO program_scope_first_day_corrections
                 (workspace_id, scope_entry_id, period_id, previous_in_scope_from,
                  in_scope_from, reason, corrected_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(period_id)
        .bind(first.in_scope_from)
        .bind(in_scope_from)
        .bind(&reason)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        sqlx::query(
            "INSERT INTO access_events
                 (workspace_id, member_id, kind, scope_entry_id, scope_first_day_correction_id)
             VALUES ($1, $2, 'scope_entry_first_day_corrected', $3, $4)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(id)
        .bind(correction_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        StatusCode::CREATED
    };
    let entry = register_entry(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ScopeEntryResponse {
            access: member,
            entry,
        }),
    ))
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CoverageQuery {
    /// First UTC day of the period, inclusive.
    from: NaiveDate,
    /// Last UTC day of the period, inclusive.
    until: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCoverage {
    access: Member,
    scope_entry_id: String,
    from: NaiveDate,
    until: NaiveDate,
    /// True when the entry is in scope on at least one day of the period.
    in_scope: bool,
}

#[utoipa::path(
    get, path = "/api/program/scope/{id}/coverage", operation_id = "getProgramScopeCoverage",
    params(("id" = String, Path, description = "Scope entry ID"), CoverageQuery),
    responses(
        (status = 200, description = "Whether the entry was in scope during the period", body = ScopeCoverage),
        (status = 400, description = "Invalid entry ID or period", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 500, description = "Scope coverage could not be read", body = ApiError)
    )
)]
pub async fn coverage(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<CoverageQuery>, QueryRejection>,
) -> Result<Json<ScopeCoverage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (from, until) = (valid_day(query.from)?, valid_day(query.until)?);
    if until < from {
        return Err(invalid());
    }
    let in_scope = in_scope(&mut tx, &member, id, from, until).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeCoverage {
        access: member,
        scope_entry_id: id.to_string(),
        from,
        until,
        in_scope,
    }))
}

/// Whether an entry of the member's workspace is in scope on any day from `from` to `until`
/// (inclusive UTC days). Every period-aware reader asks through this function.
pub(crate) async fn in_scope(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    from: NaiveDate,
    until: NaiveDate,
) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT program_scope_entry_in_scope(workspace_id, id, $3, $4)
         FROM program_scope_entries WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(from)
    .bind(until)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpenEvidenceRequest {
    id: String,
    control_id: String,
    control_title: String,
    assignee_member_id: String,
    prompt: String,
    due_on: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScopeOpenWork {
    access: Member,
    /// Up to 30 open requests, earliest due first.
    evidence_requests: Vec<OpenEvidenceRequest>,
    /// All open requests on controls whose current revision is assigned to this entry.
    open_evidence_requests: i64,
}

#[derive(FromRow)]
struct OpenWorkRow {
    #[sqlx(json)]
    requests: Vec<OpenEvidenceRequest>,
    total: i64,
}

#[utoipa::path(
    get, path = "/api/program/scope/{id}/open-work", operation_id = "listProgramScopeOpenWork",
    params(("id" = String, Path, description = "Scope entry ID")),
    responses(
        (status = 200, description = "Open evidence requests on controls currently assigned to the entry", body = ScopeOpenWork),
        (status = 400, description = "Invalid scope entry ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 500, description = "Open work could not be read", body = ApiError)
    )
)]
pub async fn open_work(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ScopeOpenWork>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let row = sqlx::query_as::<_, OpenWorkRow>(sqlx::AssertSqlSafe(format!(
        "WITH controls AS (
            SELECT link.workspace_id, link.control_id
            FROM control_scope_links link
            WHERE link.workspace_id=$1 AND link.scope_entry_id=$2
              AND link.control_revision = (
                  SELECT COALESCE(max(revision), 1) FROM program_control_revisions revision
                  WHERE (revision.workspace_id, revision.control_id) = (link.workspace_id, link.control_id)
              )
         ), open AS (
            SELECT request.id, request.control_id, request.assignee_member_id, request.prompt, request.due_on,
                   COALESCE(latest.definition->>'title', control.title) AS control_title
            FROM controls
            JOIN control_evidence_requests request
              ON (request.workspace_id, request.control_id) = (controls.workspace_id, controls.control_id)
            JOIN program_controls control
              ON (control.workspace_id, control.id) = (controls.workspace_id, controls.control_id)
             AND control.retired_at IS NULL
            LEFT JOIN LATERAL (
                SELECT definition FROM program_control_revisions revision
                WHERE (revision.workspace_id, revision.control_id) = (control.workspace_id, control.id)
                ORDER BY revision.revision DESC LIMIT 1
            ) latest ON TRUE
            WHERE {REQUEST_AWAITING_SUBMISSION}
         ), page AS (
            SELECT * FROM open ORDER BY due_on, id LIMIT $3
         )
         SELECT COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'id', page.id::text, 'controlId', page.control_id::text, 'controlTitle', page.control_title,
                    'assigneeMemberId', page.assignee_member_id, 'prompt', page.prompt, 'dueOn', page.due_on
                ) ORDER BY page.due_on, page.id) FROM page), '[]'::jsonb) AS requests,
                (SELECT count(*) FROM open) AS total
         FROM program_scope_entries entry WHERE entry.workspace_id=$1 AND entry.id=$2",
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(PAGE_SIZE as i64)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeOpenWork {
        access: member,
        evidence_requests: row.requests,
        open_evidence_requests: row.total,
    }))
}
