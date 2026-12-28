//! Access reviews that repeat: a schedule starts the next review with the same systems and
//! reviewers. A review whose accounts cannot be read does not start; program management is told
//! once, and the schedule keeps trying.

use std::time::Duration;

use axum::http::Extensions;
use chrono::Months;
use open_compliance_core::signin_throttle::SYSTEM_MEMBER_ID;

use super::*;
use crate::notification_events::{
    self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
};

/// How often schedules are looked at.
const TICK: Duration = Duration::from_secs(600);

/// How long a schedule waits after its accounts could not be read, so a broken connection is not
/// called at every look.
const RETRY_AFTER_SECONDS: i32 = 3600;

/// An access review that repeats.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewSchedule {
    pub id: String,
    pub system_name: String,
    pub source: AccessReviewSource,
    /// The connected systems it reads; empty for workspace members.
    pub providers: Vec<String>,
    #[sqlx(json)]
    pub reviewer: PersonRef,
    #[sqlx(json)]
    pub system_reviewers: Vec<AccessReviewSystemReviewer>,
    #[sqlx(json)]
    pub interval: EvidenceInterval,
    /// The day the next review starts (UTC). In the past while its accounts cannot be read.
    pub next_on: NaiveDate,
    /// How many days after its start each review is due.
    pub due_days: i32,
    /// Whether the review that was due did not start. The server tries again every hour.
    pub failed: bool,
    /// The systems whose accounts could not be read when the review was due to start, or in which nobody holds a role; empty when
    /// nothing is wrong, or when it failed for another reason.
    pub failed_providers: Vec<String>,
}

impl NamesPeople for AccessReviewSchedule {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        std::iter::once(&mut self.reviewer)
            .chain(
                self.system_reviewers
                    .iter_mut()
                    .map(|system| &mut system.reviewer),
            )
            .collect()
    }
}

/// The access reviews that repeat, the next to start first.
#[derive(Serialize, ToSchema)]
pub struct AccessReviewSchedules {
    pub access: Member,
    pub schedules: Vec<AccessReviewSchedule>,
}

/// Stops a review from repeating. Reviews already started stay.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopAccessReviewSchedule {
    pub workspace_id: String,
    pub member_id: String,
}

const SCHEDULE_SELECT: &str = concat!(
    "SELECT schedule.id::text AS id, schedule.system_name, schedule.source, schedule.providers, ",
    person_sql!("schedule.workspace_id", "schedule.reviewer_member_id"),
    " AS reviewer,
            COALESCE((SELECT jsonb_agg(jsonb_build_object('provider', assigned.provider, 'reviewer', ",
    person_sql!("schedule.workspace_id", "assigned.member_id"),
    ") ORDER BY assigned.provider)
                      FROM jsonb_each_text(schedule.system_reviewers) AS assigned(provider, member_id)),
                     '[]'::jsonb) AS system_reviewers,
            to_jsonb(schedule.repeat_interval) AS interval,
            schedule.next_on, schedule.due_days,
            schedule.failed_at IS NOT NULL AS failed,
            COALESCE(schedule.failed_providers, '{}') AS failed_providers
     FROM access_review_schedules schedule
     WHERE schedule.workspace_id = $1 AND schedule.ended_at IS NULL
     ORDER BY schedule.next_on, schedule.id"
);

async fn read_schedules(
    connection: &mut PgConnection,
    member: Member,
) -> Result<AccessReviewSchedules, AppError> {
    let mut schedules = sqlx::query_as::<_, AccessReviewSchedule>(SCHEDULE_SELECT)
        .bind(&member.workspace_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut schedules);
    Ok(AccessReviewSchedules {
        access: member,
        schedules,
    })
}

#[utoipa::path(
    get,
    path = "/api/access-reviews/schedules",
    operation_id = "listAccessReviewSchedules",
    responses(
        (status = 200, description = "The access reviews that repeat, the next to start first", body = AccessReviewSchedules),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Schedules could not be read", body = ApiError)
    )
)]
pub async fn list_schedules(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AccessReviewSchedules>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let schedules = read_schedules(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(schedules))
}

#[utoipa::path(
    post,
    path = "/api/access-reviews/schedules/{id}/stop",
    operation_id = "stopAccessReviewSchedule",
    params(("id" = String, Path, description = "Access review schedule ID")),
    request_body = StopAccessReviewSchedule,
    responses(
        (status = 200, description = "The review no longer repeats; the ones that still do", body = AccessReviewSchedules),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Schedule unavailable in this scope, or already stopped", body = ApiError),
        (status = 500, description = "Schedule could not be stopped", body = ApiError)
    )
)]
pub async fn stop_schedule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<StopAccessReviewSchedule>, JsonRejection>,
) -> Result<Json<AccessReviewSchedules>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let stopped = sqlx::query(
        "UPDATE access_review_schedules
         SET ended_at = statement_timestamp(), ended_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND ended_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    if stopped == 0 {
        return Err(errors::not_found());
    }
    // A repeat is set up together with its first review, so there is always one to name.
    let latest_review: i64 = sqlx::query_scalar(
        "SELECT max(id) FROM access_reviews WHERE workspace_id = $1 AND schedule_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let kind = "access_review_repeat_stopped";
    record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        kind,
        latest_review,
    )
    .await?;
    let schedules = read_schedules(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(schedules))
}

/// Sets up the repeat of a review that starts today. A review due before today has no length to
/// repeat and is refused.
pub(super) async fn create(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    valid: &ValidStart,
    interval: EvidenceInterval,
) -> Result<i64, AppError> {
    let today = today(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let due_days = i32::try_from((valid.due_on - today).num_days())
        .ok()
        .filter(|days| *days >= 0)
        .ok_or_else(errors::invalid)?;
    sqlx::query_scalar(
        "INSERT INTO access_review_schedules (
             workspace_id, system_name, source, providers, reviewer_member_id, system_reviewers,
             repeat_interval, due_days, first_on, next_on, created_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&valid.system_name)
    .bind(valid.source)
    .bind(&valid.providers)
    .bind(&valid.reviewer_member_id)
    .bind(sqlx::types::Json(&valid.system_reviewers))
    .bind(interval.as_str())
    .bind(due_days)
    .bind(today)
    .bind(next_start(today, interval, today).ok_or_else(errors::invalid)?)
    .bind(member)
    .fetch_one(connection)
    .await
    .map_err(errors::database_input)
}

async fn today(connection: &mut PgConnection) -> Result<NaiveDate, sqlx::Error> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
}

/// The first start after `today`, whole intervals after `first`. Counting from the first start
/// keeps the 31st from drifting to the 28th, and starts one review after a long outage, not one
/// for each interval missed.
fn next_start(first: NaiveDate, interval: EvidenceInterval, today: NaiveDate) -> Option<NaiveDate> {
    (1..)
        .map(|count| first.checked_add_months(Months::new(interval.months() * count)))
        .find(|start| start.is_none_or(|start| start > today))
        .flatten()
}

#[derive(FromRow)]
struct DueSchedule {
    workspace_id: String,
    id: i64,
    system_name: String,
    source: AccessReviewSource,
    providers: Vec<String>,
    reviewer_member_id: String,
    #[sqlx(json)]
    system_reviewers: BTreeMap<String, String>,
    #[sqlx(json)]
    interval: EvidenceInterval,
    due_days: i32,
    first_on: NaiveDate,
    next_on: NaiveDate,
    created_by_member_id: String,
}

/// The schedules whose next review should have started by now.
const DUE: &str = "SELECT workspace_id, id, system_name, source, providers, reviewer_member_id,
            system_reviewers, to_jsonb(repeat_interval) AS interval, due_days, first_on, next_on,
            created_by_member_id
     FROM access_review_schedules
     WHERE ended_at IS NULL
       AND next_on <= (statement_timestamp() AT TIME ZONE 'UTC')::date
       AND (failed_at IS NULL OR failed_at <= statement_timestamp() - make_interval(secs => $1))";

/// Starts the scheduled reviews that are due, every ten minutes. `extensions` holds the server's
/// connector configurations.
pub async fn run(state: AppState, registry: accounts::Registry, extensions: Extensions) {
    let connections = live::Connections::of(registry, &extensions);
    let mut tick = tokio::time::interval(TICK);
    loop {
        tick.tick().await;
        if let Err(error) = start_due(&state, &connections, None).await {
            tracing::warn!(?error, "Scheduled access reviews could not be started");
        }
    }
}

/// One pass of [`run`], in one workspace when it is given. One schedule that fails does not hold
/// back the others.
pub async fn start_due(
    state: &AppState,
    connections: &live::Connections,
    workspace: Option<&str>,
) -> Result<(), AppError> {
    let due = sqlx::query_as::<_, DueSchedule>(sqlx::AssertSqlSafe(format!(
        "{DUE} AND ($2::text IS NULL OR workspace_id = $2) ORDER BY next_on, id"
    )))
    .bind(RETRY_AFTER_SECONDS)
    .bind(workspace)
    .fetch_all(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    for schedule in due {
        if let Err(error) = start_one(state, connections, &schedule).await {
            tracing::warn!(
                ?error,
                schedule = schedule.id,
                "A scheduled access review did not start"
            );
            if let Err(error) = record_other_failure(&state.pool, &schedule).await {
                tracing::warn!(
                    ?error,
                    schedule = schedule.id,
                    "A failed start of an access review could not be recorded"
                );
            }
        }
    }
    Ok(())
}

async fn start_one(
    state: &AppState,
    connections: &live::Connections,
    due: &DueSchedule,
) -> Result<(), AppError> {
    // The accounts are read with no transaction open, as for a review a member starts.
    let (reads, failed) = if due.providers.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if open_compliance_core::installation_identity::is_paused_held(&mut connection)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Ok(());
        }
        drop(connection);
        connections
            .fetch(state, &due.workspace_id, &due.providers)
            .await?
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    match start_locked(&mut tx, due, reads, failed).await {
        Ok(()) => tx.commit().await.map_err(errors::database_unavailable),
        Err(error) => {
            // Awaited, so that the schedule's row is free when the failure is recorded on it.
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// Starts the review that is due, or records the systems that could not be read, unless another
/// server or a member got to the schedule first.
async fn start_locked(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    due: &DueSchedule,
    reads: Vec<live::Snapshot>,
    mut failed: Vec<String>,
) -> Result<(), AppError> {
    if !lock_due(&mut *tx, due).await? {
        return Ok(());
    }
    if !due.providers.is_empty() {
        require_collection(&mut *tx).await?;
    }
    for read in &reads {
        read.check(&mut *tx, &due.workspace_id, &mut failed).await?;
    }
    if !failed.is_empty() {
        failed.sort();
        return record_failure(&mut *tx, due, &failed).await;
    }
    if live::nobody_listed(&reads) {
        return record_failure(&mut *tx, due, &due.providers).await;
    }

    let today = today(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let next_on = next_start(due.first_on, due.interval, today).ok_or_else(errors::invalid)?;
    let valid = ValidStart {
        providers: due.providers.clone(),
        request_id: format!("schedule-{}-{}", due.id, due.next_on),
        system_name: due.system_name.clone(),
        source: due.source,
        source_note: (!due.providers.is_empty()).then(|| due.providers.join(", ")),
        accounts: Vec::new(),
        reviewer_member_id: due.reviewer_member_id.clone(),
        system_reviewers: due.system_reviewers.clone(),
        repeat: Some(due.interval),
        due_on: today + chrono::Days::new(due.due_days.unsigned_abs().into()),
    };
    // A reviewer who left stays named: their accounts then wait on program management.
    let review = open_review(
        &mut *tx,
        &due.workspace_id,
        &due.created_by_member_id,
        valid,
        reads,
        Some(due.id),
        work::Started::BySchedule,
    )
    .await?;
    let kind = "access_review_started";
    record_activity(&mut *tx, &due.workspace_id, SYSTEM_MEMBER_ID, kind, review).await?;
    sqlx::query(
        "UPDATE access_review_schedules SET next_on = $3, failed_providers = NULL, failed_at = NULL
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&due.workspace_id)
    .bind(due.id)
    .bind(next_on)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Records a start that failed for a reason other than an unreadable system, unless the schedule
/// was stopped or started elsewhere in the meantime.
async fn record_other_failure(pool: &sqlx::PgPool, due: &DueSchedule) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    if lock_due(&mut tx, due).await? {
        record_failure(&mut tx, due, &[]).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)
}

/// Locks a schedule that is still due; false when another server started or holds it, or a member
/// stopped it.
async fn lock_due(connection: &mut PgConnection, due: &DueSchedule) -> Result<bool, AppError> {
    let still_due: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM access_review_schedules
         WHERE workspace_id = $1 AND id = $2 AND ended_at IS NULL AND next_on = $3
         FOR UPDATE SKIP LOCKED",
    )
    .bind(&due.workspace_id)
    .bind(due.id)
    .bind(due.next_on)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(still_due.is_some())
}

/// Keeps the systems that could not be read, or that list nobody, on the schedule and tells program management, once
/// for each review that should have started.
async fn record_failure(
    connection: &mut PgConnection,
    due: &DueSchedule,
    failed: &[String],
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE access_review_schedules
         SET failed_providers = $3, failed_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&due.workspace_id)
    .bind(due.id)
    .bind(failed)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let kind = NotificationEventKind::AccessReviewNotStarted;
    let event = NewNotificationEvent::new(
        &due.workspace_id,
        kind,
        format!("{}:{}:{}", kind.as_str(), due.id, due.next_on),
        NotificationTarget::new(
            "access_review_schedule",
            due.id.to_string(),
            due.system_name.clone(),
            "/access-reviews?status=repeating".to_owned(),
        ),
        RecipientScope::capability(Capability::ProgramManagement),
    );
    notification_events::emit_in_connection(connection, event)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}
