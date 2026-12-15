//! Free-form tasks: work program management asks of a member outside any check, finding or
//! review, with an owner, a due date and an optional repeat. The owner completes a task; completing
//! a repeating task opens its next occurrence. Program management may close a task as not relevant
//! with a written justification, which ends its series.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Days, Months, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::store::another_verifier;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, database_unavailable, invalid, invalid_code, not_found},
    limits::{TEXT_MAX, TITLE_MAX},
    people::{self, NamesPeople, PersonRef, person_sql},
    route_guard::ASSIGNED_WORK,
    valid_id,
    validation::{optional_text, positive_id, text},
};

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

impl AdHocRepeat {
    /// The due date one interval after `due_on`, or `None` for a task that does not repeat or on
    /// calendar overflow. A month-end date keeps to the last day of a shorter month.
    fn after(self, due_on: NaiveDate) -> Option<NaiveDate> {
        match self {
            Self::None => None,
            Self::Weekly => due_on.checked_add_days(Days::new(7)),
            Self::Monthly => due_on.checked_add_months(Months::new(1)),
            Self::Quarterly => due_on.checked_add_months(Months::new(3)),
            Self::Yearly => due_on.checked_add_months(Months::new(12)),
        }
    }

    /// The next occurrence's due date: the first interval step after `due_on` that is not before
    /// `today`, so a task completed late does not open an occurrence that is already overdue.
    pub(crate) fn next_due(self, due_on: NaiveDate, today: NaiveDate) -> Option<NaiveDate> {
        let mut next = self.after(due_on)?;
        while next < today {
            next = self.after(next)?;
        }
        Some(next)
    }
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

async fn fields(db: &mut PgConnection, member: &Member, input: &WriteAdHocTask) -> Result<Fields, AppError> {
    bind_member(member, &input.workspace_id, &input.member_id)?;
    let title = text(&input.title, TITLE_MAX)?;
    let details = optional_text(input.details.as_deref(), TEXT_MAX)?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    access::require_admitted_member(db, &member.workspace_id, &input.owner_member_id, &ASSIGNED_WORK)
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

async fn record_event(db: &mut PgConnection, member: &Member, kind: &str) -> Result<(), AppError> {
    access::event(db, &member.workspace_id, &member.member_id, kind, None)
        .await
        .map_err(database_unavailable)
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
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = match (&input.request_id, input.expected_version) {
        (Some(request_id), None) if valid_id(request_id) => request_id.clone(),
        _ => return Err(invalid()),
    };
    let fields = fields(&mut tx, &member, &input).await?;
    if let Some(id) = replay(&mut tx, &member, &request_id, &fields).await? {
        let task = task(&mut tx, &member, id).await?;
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
            record_event(&mut tx, &member, "ad_hoc_task_recorded").await?;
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
    let Json(input) = payload.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let expected = match (&input.request_id, input.expected_version) {
        (None, Some(version)) if version > 0 => version,
        _ => return Err(invalid()),
    };
    let fields = fields(&mut tx, &member, &input).await?;
    let current: Option<(i32, bool)> = sqlx::query_as(
        "SELECT version, outcome IS NOT NULL FROM ad_hoc_tasks
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some((version, closed)) = current else {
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
        record_event(&mut tx, &member, "ad_hoc_task_recorded").await?;
    }
    let task = task(&mut tx, &member, id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
}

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
    let row: Option<(String, NaiveDate, AdHocRepeat, Option<AdHocOutcome>, Option<String>)> =
        sqlx::query_as(
            "SELECT owner_member_id, due_on, repeat, outcome, closure_note FROM ad_hoc_tasks
             WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut *db)
        .await
        .map_err(database_unavailable)?;
    let (owner_member_id, due_on, repeat, outcome, closure_note) = row.ok_or_else(not_found)?;
    if member
        .contribution_scope()
        .is_some_and(|own| own != owner_member_id)
    {
        return Err(not_found());
    }
    Ok(Open {
        owner_member_id,
        due_on,
        repeat,
        outcome,
        closure_note,
    })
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
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&id)?;
    let note = optional_text(input.note.as_deref(), TEXT_MAX)?;
    let open = lock_open(&mut tx, &member, id).await?;
    match open.outcome {
        Some(AdHocOutcome::Done) if open.closure_note == note => {}
        Some(_) => return Err(conflict(ErrorCode::RemediationConflict)),
        None if open.owner_member_id != member.member_id => {
            return Err(conflict(ErrorCode::RemediationNotAssignee));
        }
        None => {
            close(&mut tx, &member, id, AdHocOutcome::Done, note.as_deref()).await?;
            let today = today(&mut tx).await?;
            if let Some(next_due) = open.repeat.next_due(open.due_on, today) {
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
                .execute(&mut *tx)
                .await
                .map_err(errors::database_input)?;
            }
            record_event(&mut tx, &member, "ad_hoc_task_recorded").await?;
        }
    }
    let task = task(&mut tx, &member, id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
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
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&id)?;
    let justification = text(&input.justification, TEXT_MAX)?;
    let open = lock_open(&mut tx, &member, id).await?;
    match open.outcome {
        Some(AdHocOutcome::NotRelevant) if open.closure_note.as_deref() == Some(&justification) => {}
        Some(_) => return Err(conflict(ErrorCode::RemediationConflict)),
        None => {
            if open.owner_member_id == member.member_id
                && another_manager(&mut tx, &member).await?
            {
                return Err(conflict(ErrorCode::RemediationSelfVerification));
            }
            close(&mut tx, &member, id, AdHocOutcome::NotRelevant, Some(&justification)).await?;
            record_event(&mut tx, &member, "work_marked_not_relevant").await?;
        }
    }
    let task = task(&mut tx, &member, id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(task))
}

/// Whether a member other than `member` manages the program, and so can decide instead of them.
async fn another_manager(db: &mut PgConnection, member: &Member) -> Result<bool, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {}", another_verifier("$2"))))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .fetch_one(db)
        .await
        .map_err(database_unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    #[test]
    fn a_task_that_does_not_repeat_has_no_next_occurrence() {
        assert_eq!(AdHocRepeat::None.next_due(day(2026, 1, 1), day(2026, 1, 1)), None);
    }

    #[test]
    fn the_next_occurrence_follows_the_previous_due_date() {
        let today = day(2026, 1, 5);
        assert_eq!(AdHocRepeat::Weekly.next_due(day(2026, 1, 9), today), Some(day(2026, 1, 16)));
        assert_eq!(AdHocRepeat::Monthly.next_due(day(2026, 1, 31), today), Some(day(2026, 2, 28)));
        assert_eq!(AdHocRepeat::Quarterly.next_due(day(2026, 1, 9), today), Some(day(2026, 4, 9)));
        assert_eq!(AdHocRepeat::Yearly.next_due(day(2026, 1, 9), today), Some(day(2027, 1, 9)));
    }

    #[test]
    fn a_late_completion_never_opens_an_overdue_occurrence() {
        let today = day(2026, 3, 20);
        assert_eq!(AdHocRepeat::Weekly.next_due(day(2026, 1, 1), today), Some(day(2026, 3, 26)));
        assert_eq!(AdHocRepeat::Monthly.next_due(day(2026, 1, 20), today), Some(day(2026, 3, 20)));
    }

    #[test]
    fn writes_refuse_unknown_fields_and_repeats() {
        let base = serde_json::json!({
            "workspaceId": "w", "memberId": "m", "requestId": "r", "title": "t",
            "ownerMemberId": "o", "dueOn": "2026-01-01", "repeat": "monthly"
        });
        assert!(serde_json::from_value::<WriteAdHocTask>(base.clone()).is_ok());
        let mut daily = base.clone();
        daily["repeat"] = "daily".into();
        assert!(serde_json::from_value::<WriteAdHocTask>(daily).is_err());
        let mut extra = base;
        extra["status"] = "done".into();
        assert!(serde_json::from_value::<WriteAdHocTask>(extra).is_err());
    }
}
