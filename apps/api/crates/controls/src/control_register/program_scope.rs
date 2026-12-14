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
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{PAGE_SIZE, invalid, not_found, positive_id, text};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    errors,
    people::{PersonRef, person_sql},
    valid_id,
};

pub mod periods;
pub mod revisions;

/// Request body limit shared by every program scope write.
pub const BODY_LIMIT: usize = crate::limits::BODY_LIMIT_16K;
pub(crate) const NAME_LIMIT: usize = 120;
const DESCRIPTION_LIMIT: usize = 1000;
const REASON_LIMIT: usize = crate::limits::TEXT_MAX;

const FIELDS: &str = "id::text AS id, kind, name, description, created_at, created_by_member_id";

/// Current definition, latest in-scope period, status and linked counts of one entry.
/// `entry` is a row of `program_scope_current_entries`.
const REGISTER_FIELDS: &str = concat!("entry.id::text AS id, entry.kind, entry.name, entry.description,
    entry.created_at, entry.created_by_member_id, entry.revision, entry.revised_at, entry.revised_by_member_id, ",
    person_sql!("entry.workspace_id", "entry.created_by_member_id"), " AS created_by, ",
    person_sql!("entry.workspace_id", "entry.revised_by_member_id"), " AS revised_by,
    latest.id::text AS latest_period_id, latest.in_scope_from, latest.retired_on,
    CASE
        WHEN program_scope_entry_active(entry.workspace_id, entry.id)
            THEN CASE WHEN latest.retired_on IS NULL THEN 'active' ELSE 'retiring' END
        WHEN program_scope_entry_in_scope(entry.workspace_id, entry.id, program_scope_today(), 'infinity')
            THEN 'pending'
        ELSE 'retired'
    END::program_scope_status AS status,
    (SELECT count(*) FROM control_scope_links link
     WHERE (link.workspace_id, link.scope_entry_id) = (entry.workspace_id, entry.id)
       AND link.control_revision = (
           SELECT COALESCE(max(revision), 1) FROM program_control_revisions control_revision
           WHERE (control_revision.workspace_id, control_revision.control_id) = (link.workspace_id, link.control_id)
       )) AS linked_controls,
    (SELECT count(DISTINCT pin.risk_id) FROM (
         SELECT risk_id, 1 AS revision FROM program_risk_scope_entries
         WHERE workspace_id = entry.workspace_id AND scope_entry_id = entry.id
         UNION ALL
         SELECT risk_id, revision FROM program_risk_revision_scope_entries
         WHERE workspace_id = entry.workspace_id AND scope_entry_id = entry.id
     ) pin
     WHERE pin.revision = (
         SELECT COALESCE(max(revision), 1) FROM program_risk_revisions risk_revision
         WHERE risk_revision.workspace_id = entry.workspace_id AND risk_revision.risk_id = pin.risk_id
     )) AS linked_risks");
const LATEST_PERIOD: &str = "JOIN LATERAL (
    SELECT id, in_scope_from, retired_on FROM program_scope_periods period
    WHERE (period.workspace_id, period.scope_entry_id) = (entry.workspace_id, entry.id)
    ORDER BY period.id DESC LIMIT 1
) latest ON TRUE";

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "program_scope_kind", rename_all = "snake_case")]
pub(super) enum ScopeKind {
    System,
    Entity,
    Environment,
}

/// Where an entry stands on the current UTC day, from its in-scope periods.
#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "program_scope_status", rename_all = "snake_case")]
pub(crate) enum ScopeStatus {
    /// The latest period starts after today and holds at least one day: a period retired on its first
    /// day is `Retired`.
    Pending,
    /// In scope today with no retirement date.
    Active,
    /// In scope today; the retirement takes effect on `retiredOn`.
    Retiring,
    /// Not in scope today or on any later day.
    Retired,
}

#[derive(Clone, Copy, Default, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ScopeFilter {
    /// Entries in scope today or on a later day.
    #[default]
    Active,
    /// Entries with no in-scope day from today on.
    Retired,
    /// Every entry in the workspace, active or retired.
    All,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ScopeQuery {
    /// Use nextBefore from the preceding page.
    before: Option<String>,
    /// Active when neither a status nor a period is given.
    #[param(inline)]
    status: Option<ScopeFilter>,
    /// With periodUntil and no status: the entries in scope on at least one day from this UTC
    /// day up to the day before periodUntil, whatever their status today. This is the rule an
    /// audit engagement's scope entries are judged by, over its period or its as-of day.
    period_from: Option<NaiveDate>,
    /// The first UTC day after the period.
    period_until: Option<NaiveDate>,
    /// Case-insensitive substring matched against entry name or description (trimmed; empty ignored).
    search: Option<String>,
    /// Comma-separated scope kinds to keep: system, entity, environment. Absent keeps every kind.
    kind: Option<String>,
}

fn parse_kind_filter(raw: &str) -> Result<Vec<String>, AppError> {
    let mut kinds = Vec::new();
    for part in raw.split(',') {
        let canonical = match part {
            "system" => "system",
            "entity" => "entity",
            "environment" => "environment",
            _ => return Err(invalid()),
        };
        if !kinds.iter().any(|existing| existing == canonical) {
            kinds.push(canonical.to_owned());
        }
    }
    Ok(kinds)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateScopeEntry {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    kind: ScopeKind,
    #[schema(min_length = 1, max_length = 120)]
    name: String,
    #[schema(min_length = 1, max_length = 1000)]
    description: String,
    /// First UTC day in scope. Defaults to the day the entry is recorded.
    #[serde(default)]
    in_scope_from: Option<NaiveDate>,
}

/// Validates the workspace, member and request ID every scope write carries.
pub(super) fn bind_session(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn valid_day(day: NaiveDate) -> Result<NaiveDate, AppError> {
    if (1..=9999).contains(&day.year()) {
        Ok(day)
    } else {
        Err(invalid())
    }
}

pub(super) fn reason(value: &str) -> Result<String, AppError> {
    if value.trim().is_empty() {
        return Err(errors::invalid_code(ErrorCode::ReasonRequired));
    }
    text(value, REASON_LIMIT)
}

pub(super) fn definition(name: &str, description: &str) -> Result<(String, String), AppError> {
    Ok((
        text(name, NAME_LIMIT)?,
        text(description, DESCRIPTION_LIMIT)?,
    ))
}

impl CreateScopeEntry {
    fn normalize(&mut self, member: &Member) -> Result<(), AppError> {
        bind_session(
            member,
            &self.workspace_id,
            &self.member_id,
            &self.request_id,
        )?;
        (self.name, self.description) = definition(&self.name, &self.description)?;
        self.in_scope_from = self.in_scope_from.map(valid_day).transpose()?;
        Ok(())
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ScopeEntry {
    id: String,
    kind: ScopeKind,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeRegisterEntry {
    #[serde(flatten)]
    #[sqlx(flatten)]
    entry: ScopeEntry,
    revision: i32,
    revised_at: DateTime<Utc>,
    revised_by_member_id: String,
    /// The member who recorded the entry, by display name.
    #[sqlx(json)]
    created_by: PersonRef,
    #[sqlx(json)]
    revised_by: PersonRef,
    status: ScopeStatus,
    latest_period_id: String,
    /// First UTC day of the latest in-scope period.
    in_scope_from: NaiveDate,
    /// First UTC day out of scope for the latest period, when a retirement is recorded.
    #[schema(required = true)]
    retired_on: Option<NaiveDate>,
    /// Controls whose current revision is assigned to this entry.
    linked_controls: i64,
    /// Risks whose current assessment names this entry.
    linked_risks: i64,
}

#[derive(FromRow)]
struct ReplayedEntry {
    #[sqlx(flatten)]
    entry: ScopeEntry,
    first_day: NaiveDate,
}

#[derive(Serialize, ToSchema)]
pub struct ScopeEntryResponse {
    access: Member,
    entry: ScopeRegisterEntry,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScopeEntryPage {
    access: Member,
    entries: Vec<ScopeRegisterEntry>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/scope", operation_id = "listProgramScope",
    params(ScopeQuery),
    responses(
        (status = 200, description = "Up to 30 active, retired or all scope entries, or entries in scope during a period, in the active operator workspace, newest first", body = ScopeEntryPage),
        (status = 400, description = "Invalid page cursor, status filter, period, search or kind", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 500, description = "Program scope could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ScopeQuery>, QueryRejection>,
) -> Result<Json<ScopeEntryPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let period = match (query.period_from, query.period_until) {
        (Some(from), Some(until)) if from < until && query.status.is_none() => Some((from, until)),
        (None, None) => None,
        _ => return Err(invalid()),
    };
    if query
        .search
        .as_deref()
        .is_some_and(|raw| raw.contains('\0'))
    {
        return Err(invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let kinds = query.kind.as_deref().map(parse_kind_filter).transpose()?;
    let retired = match query.status.unwrap_or_default() {
        ScopeFilter::Active => Some(false),
        ScopeFilter::Retired => Some(true),
        ScopeFilter::All => None,
    };
    let mut entries = sqlx::query_as::<_, ScopeRegisterEntry>(sqlx::AssertSqlSafe(format!(
        "SELECT {REGISTER_FIELDS} FROM program_scope_current_entries entry {LATEST_PERIOD}
         WHERE entry.workspace_id=$1 AND ($2::bigint IS NULL OR entry.id < $2)
           AND CASE WHEN $5::date IS NOT NULL
                    THEN program_scope_entry_in_scope(entry.workspace_id, entry.id, $5, $6::date - 1)
                    WHEN $4::boolean IS NOT NULL
                    THEN program_scope_entry_in_scope(entry.workspace_id, entry.id, program_scope_today(), 'infinity') <> $4
                    ELSE TRUE END
           AND ($7::text IS NULL
                OR strpos(lower(entry.name), lower($7)) > 0
                OR strpos(lower(entry.description), lower($7)) > 0)
           AND ($8::text[] IS NULL OR entry.kind::text = ANY($8))
         ORDER BY entry.id DESC LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(retired)
    .bind(period.map(|(from, _)| from))
    .bind(period.map(|(_, until)| until))
    .bind(search)
    .bind(kinds)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if entries.len() > PAGE_SIZE {
        entries.truncate(PAGE_SIZE);
        entries.last().map(|entry| entry.entry.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeEntryPage {
        access: member,
        entries,
        next_before,
    }))
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopePeriod {
    id: String,
    in_scope_from: NaiveDate,
    entered_at: DateTime<Utc>,
    entered_by_member_id: String,
    #[sqlx(json)]
    entered_by: PersonRef,
    #[schema(required = true)]
    entry_reason: Option<String>,
    #[schema(required = true)]
    retired_on: Option<NaiveDate>,
    #[schema(required = true)]
    retired_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    retired_by_member_id: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    retired_by: Option<PersonRef>,
    #[schema(required = true)]
    retirement_reason: Option<String>,
}

const SCOPE_PERIOD_SELECT: &str = concat!(
    "SELECT id::text AS id, in_scope_from, entered_at, entered_by_member_id, entry_reason,
            retired_on, retired_at, retired_by_member_id, retirement_reason, ",
    person_sql!("period.workspace_id", "period.entered_by_member_id"),
    " AS entered_by, ",
    person_sql!("period.workspace_id", "period.retired_by_member_id"),
    " AS retired_by
     FROM program_scope_periods period WHERE workspace_id=$1 AND scope_entry_id=$2"
);

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeFirstDayCorrection {
    id: String,
    period_id: String,
    previous_in_scope_from: NaiveDate,
    in_scope_from: NaiveDate,
    reason: String,
    corrected_at: DateTime<Utc>,
    corrected_by_member_id: String,
    #[sqlx(json)]
    corrected_by: PersonRef,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScopeEntryDetail {
    access: Member,
    entry: ScopeRegisterEntry,
    /// Up to 30 in-scope periods, newest first.
    periods: Vec<ScopePeriod>,
    /// The entry's first in-scope period, even when more than 30 periods exist.
    first_period: ScopePeriod,
    /// Up to 30 corrections to the entry's first in-scope day, newest first.
    first_day_corrections: Vec<ScopeFirstDayCorrection>,
}

#[utoipa::path(
    get, path = "/api/program/scope/{id}", operation_id = "getProgramScopeEntry",
    params(("id" = String, Path, description = "Scope entry ID")),
    responses(
        (status = 200, description = "Current definition, status, in-scope periods and first-day corrections of one entry", body = ScopeEntryDetail),
        (status = 400, description = "Invalid scope entry ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 500, description = "Scope entry could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ScopeEntryDetail>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let entry = register_entry(&mut tx, &member, id).await?;
    let periods = sqlx::query_as::<_, ScopePeriod>(sqlx::AssertSqlSafe(format!(
        "{SCOPE_PERIOD_SELECT} ORDER BY period.id DESC LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(PAGE_SIZE as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let first_period = sqlx::query_as::<_, ScopePeriod>(sqlx::AssertSqlSafe(format!(
        "{SCOPE_PERIOD_SELECT} ORDER BY period.id ASC LIMIT 1"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let first_day_corrections = sqlx::query_as::<_, ScopeFirstDayCorrection>(concat!(
        "SELECT correction.id::text AS id, correction.period_id::text AS period_id,
                correction.previous_in_scope_from, correction.in_scope_from,
                correction.reason, correction.corrected_at, correction.corrected_by_member_id, ",
        person_sql!(
            "correction.workspace_id",
            "correction.corrected_by_member_id"
        ),
        " AS corrected_by
         FROM program_scope_first_day_corrections correction
         WHERE correction.workspace_id=$1 AND correction.scope_entry_id=$2
         ORDER BY correction.id DESC LIMIT $3"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(PAGE_SIZE as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeEntryDetail {
        access: member,
        entry,
        periods,
        first_period,
        first_day_corrections,
    }))
}

#[utoipa::path(
    post, path = "/api/program/scope", operation_id = "createProgramScopeEntry",
    request_body = CreateScopeEntry,
    responses(
        (status = 200, description = "The original entry for an identical request by this operator", body = ScopeEntryResponse),
        (status = 201, description = "Scope entry recorded with its first in-scope period", body = ScopeEntryResponse),
        (status = 400, description = "Invalid scope entry or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Program scope unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already used for different entry contents", body = ApiError),
        (status = 500, description = "The scope entry could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateScopeEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeEntryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.normalize(&member)?;
    let created = sqlx::query_as::<_, ScopeEntry>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO program_scope_entries (workspace_id,kind,name,description,created_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING {FIELDS}"
    )))
    .bind(&member.workspace_id)
    .bind(input.kind)
    .bind(&input.name)
    .bind(&input.description)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let (status, id) = if let Some(entry) = created {
        let id = positive_id(&entry.id)?;
        if let Some(day) = input.in_scope_from {
            sqlx::query(
                "UPDATE program_scope_periods SET in_scope_from=$3 WHERE workspace_id=$1 AND scope_entry_id=$2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(day)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
        (StatusCode::CREATED, id)
    } else {
        let ReplayedEntry { entry, first_day } = sqlx::query_as::<_, ReplayedEntry>(sqlx::AssertSqlSafe(format!(
            "SELECT {FIELDS}, COALESCE(
                 (SELECT correction.previous_in_scope_from
                  FROM program_scope_first_day_corrections correction
                  WHERE (correction.workspace_id, correction.scope_entry_id) = (entry.workspace_id, entry.id)
                  ORDER BY correction.id ASC LIMIT 1),
                 (SELECT period.in_scope_from FROM program_scope_periods period
                  WHERE (period.workspace_id, period.scope_entry_id) = (entry.workspace_id, entry.id)
                  ORDER BY period.id ASC LIMIT 1)
             ) AS first_day
             FROM program_scope_entries entry
             WHERE workspace_id=$1 AND created_by_member_id=$2 AND request_id=$3"
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if entry.kind != input.kind
            || entry.name != input.name
            || entry.description != input.description
            || input.in_scope_from.is_some_and(|day| day != first_day)
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, positive_id(&entry.id)?)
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

pub(super) async fn register_entry(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<ScopeRegisterEntry, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {REGISTER_FIELDS} FROM program_scope_current_entries entry {LATEST_PERIOD}
         WHERE entry.workspace_id=$1 AND entry.id=$2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// Locks an entry against concurrent period and revision writes.
pub(super) async fn lock_for_update(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM program_scope_entries WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

/// Shares a lock on an entry that is in scope today; a retired entry is refused.
pub(super) async fn lock_active_entry(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let active = sqlx::query_scalar::<_, bool>(
        "SELECT program_scope_entry_active(workspace_id, id) FROM program_scope_entries
         WHERE workspace_id=$1 AND id=$2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if !active {
        return Err(errors::conflict(ErrorCode::ScopeEntryNotInScope));
    }
    Ok(())
}

/// Shares locks on entries that are all in scope today. A missing or retired entry is reported
/// as unavailable, matching other scope pins.
pub(super) async fn lock_active_entries(
    connection: &mut PgConnection,
    member: &Member,
    ids: &[i64],
) -> Result<(), AppError> {
    let entries = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM program_scope_entries
         WHERE workspace_id=$1 AND id=ANY($2) AND program_scope_entry_active(workspace_id, id)
         ORDER BY id FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if entries != ids {
        return Err(not_found());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_kind_filter;

    #[test]
    fn kind_filter_parses_and_deduplicates_known_kinds() {
        assert_eq!(parse_kind_filter("system").unwrap(), vec!["system"]);
        assert_eq!(
            parse_kind_filter("environment,system,environment,entity").unwrap(),
            vec!["environment", "system", "entity"]
        );
    }

    #[test]
    fn kind_filter_rejects_empty_and_unknown_tokens() {
        for bad in [
            "",
            ",",
            "system,",
            ",system",
            "system,,entity",
            "system, entity",
            "unknown",
            "SYSTEM",
        ] {
            assert!(
                parse_kind_filter(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }
}
