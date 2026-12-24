//! Control reviews: each control is reviewed on its own schedule, and every review is recorded with
//! its reviewer, date, outcome, note and the revision it reviewed. Editing a control is not a
//! review. The review action itself is a route of the remediation crate, because a "needs work"
//! review opens a remediation task; it records the review through [`record`].

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Applicability, CONTROL_OWNERS, ControlActivity, ControlDefinition, ControlQuery,
    ORIGINAL_DEFINITION, PAGE_SIZE, TEXT_MAX, TODAY_UTC, date_overdue, record_activity,
    retirement::{require_active_control, require_not_retired},
    revisions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    people::{PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};

/// The database refuses a review or an interval that would put the next review after the last
/// day a review may fall due (`program_control_review_due_in_range`).
const DUE_IN_RANGE: &str = "program_control_review_due_in_range";

/// SQL: the UTC day the next review of control `control` in workspace `workspace` is due, given
/// its definition `definition`; null when its latest review left the date empty. The rule is
/// `program_control_review_schedule` in the database, a function PostgreSQL reads as part of the
/// statement: a call of `program_control_review_due_on`, the same rule for a single control, costs
/// about ten times as much per control.
pub fn review_due_on(workspace: &str, control: &str, definition: &str) -> String {
    format!(
        "(SELECT schedule.due_on FROM program_control_review_schedule({workspace},{control},({definition}->>'nextReviewOn')::date) schedule)"
    )
}

/// SQL predicate: whether `control`'s review due date in `workspace` can be moved by revising
/// `definition.nextReviewOn`. True only when the control has no effective review interval
/// (matching `program_control_review_schedule`: latest revision's `definition.reviewIntervalMonths`
/// when present, else `program_controls.review_interval_months`) and no prior review decided
/// the next review date (`sets_next_review`).
pub fn review_due_date_movable(workspace: &str, control: &str, definition: &str) -> String {
    format!(
        "(EXISTS (
            SELECT 1 FROM program_controls pc
            WHERE (pc.workspace_id, pc.id) = ({workspace}, {control})
              AND (CASE
                      WHEN {definition} ? 'reviewIntervalMonths'
                          THEN ({definition}->>'reviewIntervalMonths')::integer
                      ELSE pc.review_interval_months
                  END) IS NULL
         ) AND NOT EXISTS (
            SELECT 1 FROM program_control_reviews r
            WHERE (r.workspace_id, r.control_id) = ({workspace}, {control})
              AND r.sets_next_review
         ))"
    )
}

/// What a review found.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "control_review_outcome", rename_all = "snake_case")]
pub enum ControlReviewOutcome {
    /// The control still describes what is done; no new revision.
    ConfirmedUnchanged,
    /// The control was changed; the review records the new revision.
    Changed,
    /// The control no longer applies; the review records the exclusion with its reason.
    NotApplicable,
    /// What is done falls short; the review opens a remediation task.
    NeedsWork,
}

/// How close a control is to its next review.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ControlReviewState {
    /// Due within the deployment's due-soon window.
    DueSoon,
    /// Due today (UTC).
    Due,
    /// Past its due day (UTC).
    Overdue,
}

/// A control's review schedule.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlReviewSchedule {
    /// Months between reviews; null when the control has none.
    #[schema(required = true)]
    interval_months: Option<i32>,
    /// UTC day the next review is due: with an interval, the latest review's day plus the
    /// interval; otherwise the day the latest review set, or the next review date the definition
    /// stores. Null when the latest review left the date empty: the control has no next review.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    /// Null while the next review is not yet due soon.
    #[schema(required = true)]
    state: Option<ControlReviewState>,
    /// The current revision, which a review confirms or changes.
    revision: i32,
    /// The longest interval the control may take today: a review recorded today still falls due
    /// by the last day of the date range.
    interval_months_max: i32,
}

/// One recorded review.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlReview {
    id: String,
    /// The revision that was reviewed.
    revision: i32,
    outcome: ControlReviewOutcome,
    note: String,
    /// The revision the review recorded, for "changed" and "not applicable".
    #[schema(required = true)]
    result_revision: Option<i32>,
    /// The remediation task a "needs work" review opened.
    #[schema(required = true)]
    remediation_task_id: Option<String>,
    reviewed_at: DateTime<Utc>,
    #[sqlx(json)]
    reviewed_by: PersonRef,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlReviewPage {
    access: Member,
    schedule: ControlReviewSchedule,
    /// Up to 30 reviews, newest first.
    reviews: Vec<ControlReview>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlReviewScheduleResponse {
    access: Member,
    schedule: ControlReviewSchedule,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlReviewResponse {
    access: Member,
    review: ControlReview,
    schedule: ControlReviewSchedule,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetControlReviewInterval {
    workspace_id: String,
    member_id: String,
    /// Months between reviews; null removes the interval.
    #[schema(required = true)]
    interval_months: Option<i32>,
}

/// The review fields every outcome shares. The review route adds what opens a remediation task.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlReviewInput {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// The current revision, the one reviewed.
    expected_revision: i32,
    outcome: ControlReviewOutcome,
    /// What the reviewer found; for "not applicable", the reason the control no longer applies.
    note: String,
    /// For "changed" only: the control's new definition.
    #[serde(default)]
    definition: Option<ControlDefinition>,
    /// For a control without a review interval: the day its next review is due, or null for none.
    /// A review that leaves the key out keeps the date the control reads. A control with an
    /// interval sets its next review itself, so a key here is refused.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>)]
    next_review_on: Option<Option<NaiveDate>>,
}

/// A key that is present, null or not, apart from one that is missing.
pub(super) fn stated<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<NaiveDate>>, D::Error> {
    Option::<NaiveDate>::deserialize(deserializer).map(Some)
}

impl ControlReviewInput {
    pub fn outcome(&self) -> ControlReviewOutcome {
        self.outcome
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    fn validate(&mut self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) || self.expected_revision < 1 {
            return Err(invalid());
        }
        self.note = text(&self.note, TEXT_MAX)?;
        if self
            .next_review_on
            .flatten()
            .is_some_and(|day| !(1..=9999).contains(&day.year()))
        {
            return Err(invalid());
        }
        match (self.outcome, self.definition.as_mut()) {
            (ControlReviewOutcome::Changed, Some(definition)) => definition.normalize(),
            (ControlReviewOutcome::Changed, None) | (_, Some(_)) => Err(invalid()),
            (_, None) => Ok(()),
        }
    }
}

/// A review [`record`] saved, or found saved for the same request.
pub struct Recorded {
    pub review_id: i64,
    pub created: bool,
}

/// SQL: the schedule of control `$2` in workspace `$1`; `$3` is the due-soon window in days.
fn schedule_sql() -> String {
    let due_on = review_due_on("c.workspace_id", "c.id", "head.definition");
    let overdue = date_overdue("schedule.due_on");
    format!(
        "SELECT schedule.interval_months, schedule.due_on, schedule.revision,
                program_control_review_interval_max() AS interval_months_max,
                CASE WHEN {overdue} THEN 'overdue'
                     WHEN schedule.due_on = {TODAY_UTC} THEN 'due'
                     WHEN $3::int IS NOT NULL AND schedule.due_on <= {TODAY_UTC} + $3::int THEN 'due_soon'
                END AS state
         FROM (
             SELECT CASE
                        WHEN head.definition ? 'reviewIntervalMonths'
                            THEN (head.definition->>'reviewIntervalMonths')::integer
                        ELSE c.review_interval_months
                    END AS interval_months,
                    {due_on} AS due_on,
                    head.revision
             FROM program_controls c
             {latest}
             CROSS JOIN LATERAL (
                 SELECT COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition,
                        COALESCE(latest.revision,1) AS revision
             ) head
             WHERE c.workspace_id=$1 AND c.id=$2
         ) schedule",
        latest = super::LATEST_CONTROL_REVISION,
    )
}

pub async fn schedule(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<ControlReviewSchedule, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(&(schedule_sql())[..]))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(window.map(|Extension(window)| i32::from(window.days())))
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)
}

const REVIEW_FIELDS: &str = concat!(
    "SELECT review.id::text AS id, review.revision, review.outcome, review.note,
            review.result_revision, task.id::text AS remediation_task_id, review.reviewed_at, ",
    person_sql!("review.workspace_id", "review.reviewed_by_member_id"),
    " AS reviewed_by
     FROM program_control_reviews review
     LEFT JOIN remediation_tasks task
       ON task.source_kind='control_review'
      AND (task.workspace_id,task.source_id)=(review.workspace_id,review.id::text)"
);

/// Reads one review of control `control`.
pub async fn read(
    connection: &mut PgConnection,
    member: &Member,
    control: i64,
    id: i64,
) -> Result<ControlReview, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{REVIEW_FIELDS} WHERE review.workspace_id=$1 AND review.control_id=$2 AND review.id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(control)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// The response of the review route: the review and the schedule after it.
pub async fn response(
    connection: &mut PgConnection,
    member: Member,
    control: i64,
    id: i64,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<ControlReviewResponse, AppError> {
    let review = read(&mut *connection, &member, control, id).await?;
    let schedule = schedule(connection, &member, control, window).await?;
    Ok(ControlReviewResponse {
        access: member,
        review,
        schedule,
    })
}

/// Records a review of control `id` in the caller's transaction. "Changed" appends the given
/// definition as the next revision and "not applicable" appends the current one excluded with the
/// note as its reason; both name that revision. The reviewed revision must still be current. A
/// retry with the same request ID returns the saved review; a different payload is refused.
pub async fn record(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    input: &mut ControlReviewInput,
) -> Result<Recorded, AppError> {
    input.validate(member)?;
    revisions::require_control(&mut *connection, member, id, true).await?;
    revisions::require_own_control(&mut *connection, member, id).await?;
    let saved = sqlx::query_as::<
        _,
        (
            i64,
            i32,
            ControlReviewOutcome,
            String,
            Option<DbJson<ControlDefinition>>,
            bool,
            Option<NaiveDate>,
        ),
    >(
        "SELECT review.id, review.revision, review.outcome, review.note, result.definition,
                review.sets_next_review, review.next_review_on
         FROM program_control_reviews review
         LEFT JOIN program_control_revisions result
           ON (result.workspace_id,result.control_id,result.revision)
            = (review.workspace_id,review.control_id,review.result_revision)
         WHERE review.workspace_id=$1 AND review.control_id=$2 AND review.reviewed_by_member_id=$3
           AND review.request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((review_id, revision, outcome, note, result, sets_next_review, next_review_on)) =
        saved
    {
        let same_definition = match (&input.definition, result) {
            (Some(definition), Some(DbJson(saved))) => *definition == saved,
            (None, _) => true,
            (Some(_), None) => false,
        };
        if revision != input.expected_revision
            || outcome != input.outcome
            || note != input.note
            || !same_definition
            || input.next_review_on != sets_next_review.then_some(next_review_on)
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return Ok(Recorded {
            review_id,
            created: false,
        });
    }

    let head = revisions::current_head(&mut *connection, member, id).await?;
    require_not_retired(&mut *connection, member, id).await?;
    let current = head.revision;
    let mut definition = head.definition;
    if current != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if input.next_review_on.is_some() && head.review_interval_months.is_some() {
        return Err(conflict(ErrorCode::ReviewIntervalSet));
    }
    let result = match input.outcome {
        ControlReviewOutcome::ConfirmedUnchanged | ControlReviewOutcome::NeedsWork => None,
        ControlReviewOutcome::Changed => {
            let changed = input.definition.as_ref().ok_or_else(invalid)?;
            if *changed == definition {
                return Err(conflict(ErrorCode::ControlUnchanged));
            }
            access::require_admitted_member(
                &mut *connection,
                &member.workspace_id,
                &changed.owner_member_id,
                &CONTROL_OWNERS,
            )
            .await?;
            Some(
                append(
                    &mut *connection,
                    member,
                    id,
                    current,
                    changed,
                    head.review_interval_months,
                    &input.request_id,
                    Assignee::Required,
                )
                .await?,
            )
        }
        ControlReviewOutcome::NotApplicable => {
            if definition.applicability == Applicability::Excluded {
                return Err(conflict(ErrorCode::ControlExcluded));
            }
            definition.applicability = Applicability::Excluded;
            definition.applicability_rationale = Some(input.note.clone());
            Some(
                append(
                    &mut *connection,
                    member,
                    id,
                    current,
                    &definition,
                    head.review_interval_months,
                    &input.request_id,
                    Assignee::Kept,
                )
                .await?,
            )
        }
    };
    let review_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_control_reviews
             (workspace_id,control_id,revision,outcome,note,result_revision,reviewed_by_member_id,request_id,
              sets_next_review,next_review_on)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(current)
    .bind(input.outcome)
    .bind(&input.note)
    .bind(result)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(input.next_review_on.is_some())
    .bind(input.next_review_on.flatten())
    .fetch_one(&mut *connection)
    .await
    .map_err(|error| refuse_out_of_range(error, StatusCode::CONFLICT))?;
    record_activity(
        connection,
        member,
        id,
        current,
        ControlActivity::Reviewed(review_id),
    )
    .await?;
    Ok(Recorded {
        review_id,
        created: true,
    })
}

/// A trigger's refusal of a next review past the last due day as `status`; any other error
/// mapped through `database_input`.
fn refuse_out_of_range(error: sqlx::Error, status: StatusCode) -> AppError {
    match &error {
        sqlx::Error::Database(database) if database.constraint() == Some(DUE_IN_RANGE) => {
            AppError::new(status, ErrorCode::ReviewIntervalTooLong)
        }
        _ => errors::database_input(error),
    }
}

/// Which people a revision a review appends must still name as operators.
#[derive(Clone, Copy, PartialEq)]
enum Assignee {
    /// The review saves a new definition: its evidence assignee must be an operator.
    Required,
    /// The review only excludes the control: the recorded assignee is kept as it is.
    Kept,
}

/// Appends `definition` as the revision after `current` and records the revision activity. The
/// review's request ID names the revision too, so it must not name an edit of the control already.
#[allow(clippy::too_many_arguments)]
async fn append(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    current: i32,
    definition: &ControlDefinition,
    review_interval_months: Option<i32>,
    request_id: &str,
    assignee: Assignee,
) -> Result<i32, AppError> {
    let revision = current
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    if revisions::request_recorded(&mut *connection, member, id, request_id).await? {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    if assignee == Assignee::Required {
        definition
            .evidence
            .require_assignee(&mut *connection, &member.workspace_id)
            .await?;
    }
    revisions::insert_revision_row(
        &mut *connection,
        member,
        id,
        revision,
        definition,
        review_interval_months,
        request_id,
    )
    .await?;
    record_activity(connection, member, id, revision, ControlActivity::Revised).await?;
    Ok(revision)
}

#[utoipa::path(
    get, path = "/api/controls/{id}/reviews", operation_id = "listControlReviews",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "The control's review schedule and up to 30 recorded reviews, newest first", body = ControlReviewPage),
        (status = 400, description = "Invalid control ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator role required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Reviews could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ControlReviewPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let schedule = schedule(&mut tx, &member, id, window).await?;
    let mut reviews = sqlx::query_as::<_, ControlReview>(sqlx::AssertSqlSafe(format!(
        "{REVIEW_FIELDS}
         WHERE review.workspace_id=$1 AND review.control_id=$2 AND ($3::bigint IS NULL OR review.id<$3)
         ORDER BY review.id DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if reviews.len() > PAGE_SIZE {
        reviews.truncate(PAGE_SIZE);
        reviews.last().map(|review| review.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ControlReviewPage {
        access: member,
        schedule,
        reviews,
        next_before,
    }))
}

#[utoipa::path(
    put, path = "/api/controls/{id}/review-interval", operation_id = "setControlReviewInterval",
    params(("id" = String, Path, description = "Control ID")),
    request_body = SetControlReviewInterval,
    responses(
        (status = 200, description = "Review interval saved (recording a new revision when changed); the schedule after it", body = ControlReviewScheduleResponse),
        (status = 400, description = "Invalid interval, or one that would put the next review after the last day of the date range", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or operator role refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "Control reached the revision limit", body = ApiError),
        (status = 500, description = "Review interval could not be saved", body = ApiError)
    )
)]
pub async fn set_interval(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<SetControlReviewInterval>, JsonRejection>,
) -> Result<Json<ControlReviewScheduleResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if input.interval_months.is_some_and(|months| months < 1) {
        return Err(invalid());
    }
    require_active_control(&mut tx, &member, id).await?;
    revisions::require_own_control(&mut tx, &member, id).await?;
    if let Some(months) = input.interval_months {
        let max: i32 = sqlx::query_scalar("SELECT program_control_review_interval_max()")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        if months > max {
            return Err(invalid_code(ErrorCode::ReviewIntervalTooLong));
        }
    }
    let head = revisions::current_head(&mut tx, &member, id).await?;
    if head.review_interval_months != input.interval_months {
        let next_rev = head
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        let request_id = format!("review-interval:{id}:{next_rev}");
        let previous_interval =
            (!head.review_interval_recorded).then_some(head.review_interval_months);
        revisions::insert_revision_with_previous_interval(
            &mut tx,
            &member,
            id,
            next_rev,
            &head.definition,
            input.interval_months,
            previous_interval,
            &request_id,
        )
        .await
        .map_err(|error| refuse_out_of_range(error, StatusCode::BAD_REQUEST))?;
        record_activity(&mut tx, &member, id, next_rev, ControlActivity::Revised).await?;
    } else if input.interval_months.is_some() {
        sqlx::query("SELECT program_control_review_require_due_in_range($1, $2)")
            .bind(&member.workspace_id)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|error| refuse_out_of_range(error, StatusCode::BAD_REQUEST))?;
    }
    let schedule = schedule(&mut tx, &member, id, window).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ControlReviewScheduleResponse {
        access: member,
        schedule,
    }))
}
