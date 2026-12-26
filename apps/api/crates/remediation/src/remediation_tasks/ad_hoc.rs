//! Free-form tasks: work program management asks of a member outside any check, finding or
//! review, with an owner, a due date and an optional repeat. The owner completes a task; completing
//! a repeating task opens its next occurrence. Program management may close a task as not relevant
//! with a written justification, which ends its series.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, Days, Months, NaiveDate, Utc};
use open_compliance_core::invalid_field::{InField, invalid_field, refused_body};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::store::another_verifier;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, database_unavailable, invalid, invalid_code, not_found},
    limits::{TEXT_MAX, TITLE_MAX},
    notices::{self, Change},
    people::{self, NamesPeople, PersonRef, person_sql},
    route_guard::ASSIGNED_WORK,
    valid_id,
    validation::{optional_text, positive_id, text},
};
use open_compliance_core::route_guard::record_writes;

/// How often a task comes back once it is completed.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AdHocRepeat {
    None,
    Weekly,
    Monthly,
    Quarterly,
    Yearly,
}

/// Earlier occurrences read to find a series' day of the month. Within so many steps every
/// repeat meets a month long enough for the 31st, and a leap year for 29 February.
const MONTH_DAY_LOOKBACK: i32 = 12;

impl AdHocRepeat {
    /// The due date one interval after `due_on`, or `None` for a task that does not repeat or on
    /// calendar overflow. Monthly and longer steps land on `month_day`, or on the last day of a
    /// shorter month.
    fn after(self, due_on: NaiveDate, month_day: u32) -> Option<NaiveDate> {
        let months = match self {
            Self::None => return None,
            Self::Weekly => return due_on.checked_add_days(Days::new(7)),
            Self::Monthly => 1,
            Self::Quarterly => 3,
            Self::Yearly => 12,
        };
        Some(on_month_day(
            due_on.checked_add_months(Months::new(months))?,
            month_day,
        ))
    }

    /// The next occurrence's due date: the first interval step after `due_on` that is not before
    /// `today`, so a task completed late does not open an occurrence that is already overdue.
    pub(crate) fn next_due(
        self,
        due_on: NaiveDate,
        month_day: u32,
        today: NaiveDate,
    ) -> Option<NaiveDate> {
        let mut next = self.after(due_on, month_day)?;
        while next < today {
            next = self.after(next, month_day)?;
        }
        Some(next)
    }
}

/// `month_day` in the month of `date`, or that month's last day when it is shorter.
fn on_month_day(date: NaiveDate, month_day: u32) -> NaiveDate {
    date.with_day(month_day.min(u32::from(date.num_days_in_month())))
        .unwrap_or(date)
}

/// The day of the month a series is due on, from its due dates, oldest first. A date that a
/// shorter month pulled back keeps the day it came from; any other day was chosen by a member and
/// replaces it.
fn series_month_day(due_dates: &[NaiveDate]) -> Option<u32> {
    due_dates.iter().fold(None, |day, due_on| match day {
        Some(day) if on_month_day(*due_on, day) == *due_on => Some(day),
        _ => Some(due_on.day()),
    })
}

/// The due dates of a task and of the occurrences before it with the same repeat, oldest first.
async fn series_due_dates(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Vec<NaiveDate>, AppError> {
    sqlx::query_scalar(
        "WITH RECURSIVE series AS (
             SELECT due_on, repeat, previous_task_id, 0 AS step
             FROM ad_hoc_tasks WHERE workspace_id = $1 AND id = $2
             UNION ALL
             SELECT previous.due_on, previous.repeat, previous.previous_task_id, series.step + 1
             FROM series JOIN ad_hoc_tasks previous
               ON previous.workspace_id = $1 AND previous.id = series.previous_task_id
              AND previous.repeat = series.repeat
             WHERE series.step < $3
         )
         SELECT due_on FROM series ORDER BY step DESC",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(MONTH_DAY_LOOKBACK)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)
}

/// How a task was closed.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AdHocOutcome {
    /// The owner completed it.
    Done,
    /// Program management closed it as not relevant, with a justification.
    NotRelevant,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdHocTask {
    id: String,
    title: String,
    #[schema(required = true)]
    details: Option<String>,
    #[sqlx(json)]
    owner: PersonRef,
    /// Whether the owner may still hold assigned work; a task whose owner may not needs a new one.
    owner_eligible: bool,
    due_on: NaiveDate,
    overdue: bool,
    repeat: AdHocRepeat,
    /// Increases with every edit; an edit names the version it read.
    version: i32,
    #[schema(required = true)]
    outcome: Option<AdHocOutcome>,
    /// The completion note, or the justification of a task closed as not relevant.
    #[schema(required = true)]
    closure_note: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    closed_by: Option<PersonRef>,
    #[schema(required = true)]
    closed_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    created_by: PersonRef,
    created_at: DateTime<Utc>,
    /// The occurrence this one follows, in a repeating series.
    #[schema(required = true)]
    previous_task_id: Option<String>,
    /// The occurrence completing this one opened.
    #[schema(required = true)]
    next_task_id: Option<String>,
}

impl NamesPeople for AdHocTask {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.created_by];
        people.extend(self.closed_by.as_mut());
        people
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WriteAdHocTask {
    workspace_id: String,
    member_id: String,
    /// Required when creating: a replay with the same request ID returns the task it created.
    #[serde(default)]
    request_id: Option<String>,
    /// Required when editing: the version the edit was made on.
    #[serde(default)]
    expected_version: Option<i32>,
    #[schema(max_length = 160)]
    title: String,
    #[schema(max_length = 2000)]
    #[serde(default)]
    details: Option<String>,
    owner_member_id: String,
    due_on: NaiveDate,
    repeat: AdHocRepeat,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteAdHocTask {
    workspace_id: String,
    member_id: String,
    /// What was done, up to 2,000 characters.
    #[schema(max_length = 2000)]
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkAdHocTaskNotRelevant {
    workspace_id: String,
    member_id: String,
    /// Why the task does not apply, up to 2,000 characters.
    #[schema(max_length = 2000)]
    justification: String,
}

const TASK_SQL: &str = concat!(
    "SELECT task.id::text AS id, task.title, task.details, task.due_on, task.repeat, task.version,
            task.outcome, task.closure_note, task.closed_at, task.created_at,
            task.previous_task_id::text AS previous_task_id,
            (SELECT next.id::text FROM ad_hoc_tasks next
             WHERE (next.workspace_id, next.previous_task_id) = (task.workspace_id, task.id)) AS next_task_id,
            (task.outcome IS NULL
             AND task.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date) AS overdue, ",
    person_sql!("task.workspace_id", "task.owner_member_id"),
    " AS owner, ",
    person_sql!("task.workspace_id", "task.closed_by"),
    " AS closed_by, ",
    person_sql!("task.workspace_id", "task.created_by"),
    " AS created_by, "
);

fn select_task() -> String {
    format!(
        "{TASK_SQL} EXISTS (SELECT 1 FROM workspace_members member
                     WHERE member.workspace_id = task.workspace_id
                       AND member.member_id = task.owner_member_id AND {}) AS owner_eligible
         FROM ad_hoc_tasks task WHERE task.workspace_id = $1 AND task.id = $2",
        ASSIGNED_WORK.member_sql("member")
    )
}

/// Reads task `id` as `member` sees it: a member whose contribution reaches only their own work
/// reads another member's task as missing.
async fn task(db: &mut PgConnection, member: &Member, id: i64) -> Result<AdHocTask, AppError> {
    let mut task = sqlx::query_as::<_, AdHocTask>(sqlx::AssertSqlSafe(select_task()))
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut *db)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    if member
        .contribution_scope()
        .is_some_and(|own| task.owner.id != own)
    {
        return Err(not_found());
    }
    people::as_seen_by(member.role, std::iter::once(&mut task));
    Ok(task)
}

fn bind_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if workspace != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

struct Fields {
    title: String,
    details: Option<String>,
    owner_member_id: String,
    due_on: NaiveDate,
    repeat: AdHocRepeat,
}

/// The first and the last year the task table stores.
const FIRST_DUE_YEAR: i32 = 2000;
const LAST_DUE_YEAR: i32 = 9999;

async fn fields(
    db: &mut PgConnection,
    member: &Member,
    input: &WriteAdHocTask,
) -> Result<Fields, AppError> {
    bind_member(member, &input.workspace_id, &input.member_id)?;
    let title = text(&input.title, TITLE_MAX).in_field("title")?;
    let details = optional_text(input.details.as_deref(), TEXT_MAX).in_field("details")?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid_field("ownerMemberId"));
    }
    if input.due_on.year() > LAST_DUE_YEAR {
        return Err(invalid_field("dueOn"));
    }
    access::require_admitted_member(
        db,
        &member.workspace_id,
        &input.owner_member_id,
        &ASSIGNED_WORK,
    )
    .await
    .map_err(|_| invalid_code(ErrorCode::InvalidRemediationOwner))?;
    Ok(Fields {
        title,
        details,
        owner_member_id: input.owner_member_id.clone(),
        due_on: input.due_on,
        repeat: input.repeat,
    })
}

async fn today(db: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(db)
        .await
        .map_err(database_unavailable)
}

/// Records what happened to the task `id`, which the event names as a connected tool's does.
async fn record_event(
    db: &mut PgConnection,
    member: &Member,
    kind: &str,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, sync_record)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(format!("task {id}"))
    .execute(db)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

#[utoipa::path(
    get,
    path = "/api/work-items/ad-hoc/{id}",
    operation_id = "readAdHocTask",
    params(("id" = String, Path, description = "Task ID")),
    responses(
        (status = 200, description = "The task", body = AdHocTask),
        (status = 400, description = "Invalid task ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Task unavailable", body = ApiError),
        (status = 500, description = "Task unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<AdHocTask>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let task = task(&mut tx, &member, id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
}

/// Tells the member the task is given to, unless they gave it to themselves.
async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    fields: &Fields,
) -> Result<(), AppError> {
    notices::assigned(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "ad_hoc_task",
            id: &id.to_string(),
            title: &fields.title,
            link: &format!("/my-work?peek=ad_hoc_task%3A{id}"),
        },
        &fields.owner_member_id,
    )
    .await
    .map_err(database_unavailable)
}

/// Tells the member who asked for the task that its owner finished it. Completing a repeating task
/// opens the next one in the owner's name, so the first task of the series names who asked.
async fn tell_requester(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let (title, requester): (String, String) = sqlx::query_as(
        "WITH RECURSIVE series AS (
             SELECT created_by, previous_task_id
             FROM ad_hoc_tasks WHERE workspace_id = $1 AND id = $2
             UNION ALL
             SELECT previous.created_by, previous.previous_task_id
             FROM series JOIN ad_hoc_tasks previous
               ON previous.workspace_id = $1 AND previous.id = series.previous_task_id
         )
         SELECT task.title, series.created_by
         FROM series JOIN ad_hoc_tasks task ON task.workspace_id = $1 AND task.id = $2
         WHERE series.previous_task_id IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    notices::finished(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "ad_hoc_task",
            id: &id.to_string(),
            title: &title,
            link: &format!("/my-work?peek=ad_hoc_task%3A{id}"),
        },
        &requester,
    )
    .await
    .map_err(database_unavailable)
}

#[utoipa::path(
    post,
    path = "/api/work-items/ad-hoc",
    operation_id = "createAdHocTask",
    request_body = WriteAdHocTask,
    responses(
        (status = 200, description = "Request replayed", body = AdHocTask),
        (status = 201, description = "Task created", body = AdHocTask),
        (status = 400, description = "Invalid task, a past due date, or an owner who may not hold assigned work", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Workspace unavailable", body = ApiError),
        (status = 409, description = "Request ID reused for a different task", body = ApiError),
        (status = 500, description = "Task could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WriteAdHocTask>, JsonRejection>,
) -> Result<(StatusCode, Json<AdHocTask>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    let request_id = match (&input.request_id, input.expected_version) {
        (Some(request_id), None) if valid_id(request_id) => request_id.clone(),
        _ => return Err(invalid()),
    };
    let fields = fields(&mut tx, &member, &input).await?;
    if let Some(id) = replay(&mut tx, &member, &request_id, &fields).await? {
        let task = task(&mut tx, &member, id).await?;
        record_writes::finish_with_change(&mut tx, &task.id, task.version, false).await?;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((StatusCode::OK, Json(task)));
    }
    if fields.due_on < today(&mut tx).await? {
        return Err(invalid_code(ErrorCode::InvalidDueDate));
    }
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO ad_hoc_tasks
             (workspace_id, title, details, owner_member_id, due_on, repeat, created_by, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (workspace_id, created_by, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&fields.title)
    .bind(&fields.details)
    .bind(&fields.owner_member_id)
    .bind(fields.due_on)
    .bind(fields.repeat)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let (status, id) = match inserted {
        Some(id) => {
            record_event(&mut tx, &member, "ad_hoc_task_created", id).await?;
            tell_owner(&mut tx, &member, id, &fields).await?;
            (StatusCode::CREATED, id)
        }
        // Another transaction committed the same request during the insert.
        None => (
            StatusCode::OK,
            replay(&mut tx, &member, &request_id, &fields)
                .await?
                .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?,
        ),
    };
    let task = task(&mut tx, &member, id).await?;
    record_writes::finish_with_change(
        &mut tx,
        &task.id,
        task.version,
        status == StatusCode::CREATED,
    )
    .await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status, Json(task)))
}

/// The task `member` created with `request_id`, when its recorded fields match this request; a
/// request ID reused for a different task is refused.
async fn replay(
    db: &mut PgConnection,
    member: &Member,
    request_id: &str,
    fields: &Fields,
) -> Result<Option<i64>, AppError> {
    #[derive(FromRow)]
    struct Recorded {
        id: i64,
        title: String,
        details: Option<String>,
        owner_member_id: String,
        due_on: NaiveDate,
        repeat: AdHocRepeat,
        version: i32,
    }
    let recorded = sqlx::query_as::<_, Recorded>(
        "SELECT id, title, details, owner_member_id, due_on, repeat, version FROM ad_hoc_tasks
         WHERE workspace_id = $1 AND created_by = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(db)
    .await
    .map_err(database_unavailable)?;
    match recorded {
        None => Ok(None),
        Some(task)
            if task.version == 1
                && task.title == fields.title
                && task.details == fields.details
                && task.owner_member_id == fields.owner_member_id
                && task.due_on == fields.due_on
                && task.repeat == fields.repeat =>
        {
            Ok(Some(task.id))
        }
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

#[utoipa::path(
    put,
    path = "/api/work-items/ad-hoc/{id}",
    operation_id = "updateAdHocTask",
    params(("id" = String, Path, description = "Task ID")),
    request_body = WriteAdHocTask,
    responses(
        (status = 200, description = "Task updated, or unchanged", body = AdHocTask),
        (status = 400, description = "Invalid task or an owner who may not hold assigned work", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Task unavailable", body = ApiError),
        (status = 409, description = "The task changed since it was read (revision_changed) or is closed (remediation_conflict)", body = ApiError),
        (status = 500, description = "Task could not be recorded", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<WriteAdHocTask>, JsonRejection>,
) -> Result<Json<AdHocTask>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    let id = positive_id(&id)?;
    let expected = match (&input.request_id, input.expected_version) {
        (None, Some(version)) if version > 0 => version,
        _ => return Err(invalid()),
    };
    // Creating a task refuses every past day under a code of its own.
    if input.due_on.year() < FIRST_DUE_YEAR {
        return Err(invalid_field("dueOn"));
    }
    let fields = fields(&mut tx, &member, &input).await?;
    let current: Option<(i32, bool, String)> = sqlx::query_as(
        "SELECT version, outcome IS NOT NULL, owner_member_id FROM ad_hoc_tasks
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some((version, closed, previous_owner)) = current else {
        return Err(not_found());
    };
    if closed {
        return Err(conflict(ErrorCode::RemediationConflict));
    }
    if version != expected {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let changed: Option<i32> = sqlx::query_scalar(
        "UPDATE ad_hoc_tasks
         SET title = $3, details = $4, owner_member_id = $5, due_on = $6, repeat = $7,
             version = version + 1, updated_by = $8, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2
           AND (title, details, owner_member_id, due_on, repeat)
               IS DISTINCT FROM ($3, $4, $5, $6, $7)
         RETURNING version",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&fields.title)
    .bind(&fields.details)
    .bind(&fields.owner_member_id)
    .bind(fields.due_on)
    .bind(fields.repeat)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if changed.is_some() {
        record_event(&mut tx, &member, "ad_hoc_task_updated", id).await?;
        if previous_owner != fields.owner_member_id {
            tell_owner(&mut tx, &member, id, &fields).await?;
        }
    }
    let task = task(&mut tx, &member, id).await?;
    record_writes::finish_with_change(&mut tx, &task.id, task.version, changed.is_some()).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
}

#[derive(FromRow)]
struct Open {
    owner_member_id: String,
    due_on: NaiveDate,
    repeat: AdHocRepeat,
    outcome: Option<AdHocOutcome>,
    closure_note: Option<String>,
}

/// Locks task `id` for a closing step. A member whose contribution reaches only their own work
/// reads another member's task as missing.
async fn lock_open(db: &mut PgConnection, member: &Member, id: i64) -> Result<Open, AppError> {
    let open: Open = sqlx::query_as(
        "SELECT owner_member_id, due_on, repeat, outcome, closure_note FROM ad_hoc_tasks
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    if member
        .contribution_scope()
        .is_some_and(|own| own != open.owner_member_id)
    {
        return Err(not_found());
    }
    Ok(open)
}

async fn close(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    outcome: AdHocOutcome,
    note: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE ad_hoc_tasks
         SET outcome = $3, closure_note = $4, closed_by = $5, closed_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2 AND outcome IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(outcome)
    .bind(note)
    .bind(&member.member_id)
    .execute(db)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/work-items/ad-hoc/{id}/complete",
    operation_id = "completeAdHocTask",
    params(("id" = String, Path, description = "Task ID")),
    request_body = CompleteAdHocTask,
    responses(
        (status = 200, description = "Task completed, or the same completion replayed; a repeating task's next occurrence is opened", body = AdHocTask),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Task unavailable", body = ApiError),
        (status = 409, description = "Only the owner completes a task (remediation_not_assignee), or it is already closed (remediation_conflict)", body = ApiError),
        (status = 500, description = "Completion could not be recorded", body = ApiError)
    )
)]
pub async fn complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<CompleteAdHocTask>, JsonRejection>,
) -> Result<Json<AdHocTask>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&id)?;
    let note = optional_text(input.note.as_deref(), TEXT_MAX).in_field("note")?;
    let changed = complete_owned(&mut tx, &member, id, note).await?;
    let task = task(&mut tx, &member, id).await?;
    record_writes::finish_with_change(&mut tx, &task.id, task.version, changed).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
}

/// Shared by the guarded route and authenticated, mapped integrations.
pub async fn complete_owned(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: i64,
    note: Option<String>,
) -> Result<bool, AppError> {
    let open = lock_open(tx, member, id).await?;
    if open.owner_member_id != member.member_id {
        return Err(conflict(ErrorCode::RemediationNotAssignee));
    }
    match open.outcome {
        Some(AdHocOutcome::Done) if open.closure_note == note => return Ok(false),
        Some(_) => return Err(conflict(ErrorCode::RemediationConflict)),
        None => {
            close(tx, member, id, AdHocOutcome::Done, note.as_deref()).await?;
            tell_requester(tx, member, id).await?;
            let today = today(tx).await?;
            let due_dates = series_due_dates(tx, member, id).await?;
            let month_day = series_month_day(&due_dates).unwrap_or_else(|| open.due_on.day());
            if let Some(next_due) = open.repeat.next_due(open.due_on, month_day, today) {
                sqlx::query(
                    "INSERT INTO ad_hoc_tasks
                         (workspace_id, title, details, owner_member_id, due_on, repeat, created_by,
                          previous_task_id)
                     SELECT workspace_id, title, details, owner_member_id, $3, repeat, $4, id
                     FROM ad_hoc_tasks WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(id)
                .bind(next_due)
                .bind(&member.member_id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_input)?;
            }
            record_event(tx, member, "ad_hoc_task_completed", id).await?;
        }
    }
    Ok(true)
}

#[utoipa::path(
    post,
    path = "/api/work-items/ad-hoc/{id}/not-relevant",
    operation_id = "markAdHocTaskNotRelevant",
    params(("id" = String, Path, description = "Task ID")),
    request_body = MarkAdHocTaskNotRelevant,
    responses(
        (status = 200, description = "Task closed as not relevant, or the same justification replayed; a repeating series ends", body = AdHocTask),
        (status = 400, description = "Invalid request or a missing justification", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Task unavailable", body = ApiError),
        (status = 409, description = "The owner may not close their own task while another member manages the program (remediation_self_verification), or it is already closed (remediation_conflict)", body = ApiError),
        (status = 500, description = "Closure could not be recorded", body = ApiError)
    )
)]
pub async fn not_relevant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<MarkAdHocTaskNotRelevant>, JsonRejection>,
) -> Result<Json<AdHocTask>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&id)?;
    let justification = text(&input.justification, TEXT_MAX).in_field("justification")?;
    let open = lock_open(&mut tx, &member, id).await?;
    match open.outcome {
        Some(AdHocOutcome::NotRelevant) if open.closure_note.as_deref() == Some(&justification) => {
        }
        Some(_) => return Err(conflict(ErrorCode::RemediationConflict)),
        None => {
            if open.owner_member_id == member.member_id && another_manager(&mut tx, &member).await?
            {
                return Err(conflict(ErrorCode::RemediationSelfVerification));
            }
            close(
                &mut tx,
                &member,
                id,
                AdHocOutcome::NotRelevant,
                Some(&justification),
            )
            .await?;
            record_event(&mut tx, &member, "work_marked_not_relevant", id).await?;
        }
    }
    let task = task(&mut tx, &member, id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
}

/// Whether a member other than `member` manages the program, and so can decide instead of them.
async fn another_manager(db: &mut PgConnection, member: &Member) -> Result<bool, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        another_verifier("$2")
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_one(db)
    .await
    .map_err(database_unavailable)
}
