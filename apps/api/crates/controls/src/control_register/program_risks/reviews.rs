//! The periodic review of a risk: the day its next review is due, and a record of each review.
//!
//! A review never revises the risk, so an acceptance of its current revision stays in force. While
//! such an acceptance is approved, its own review date governs instead of the risk's.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{ProgramRiskResponse, closure, revisions::current_revision};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{TODAY_UTC, reviews::stated},
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    limits,
    people::{PersonRef, person_sql},
    valid_id,
    validation::{optional_text, positive_id},
};

/// SQL: the review date the risk `risk` had at the revision `snapshot.revision`, or NULL for none.
macro_rules! own_review_on_sql {
    ($as_of_filter:expr) => {
        concat!(
            "(SELECT review.next_review_on FROM program_risk_reviews review
              WHERE (review.workspace_id, review.risk_id) = (risk.workspace_id, risk.id)
                AND review.risk_revision <= snapshot.revision",
            $as_of_filter,
            " ORDER BY review.id DESC LIMIT 1)"
        )
    };
}

/// SQL: the review date of the approved acceptance of `risk` at exactly `snapshot.revision`, or
/// NULL when that revision has none.
macro_rules! accepted_review_on_sql {
    () => {
        "(SELECT CASE WHEN decision.decision = 'approved' THEN acceptance.review_on END
          FROM program_risk_acceptances acceptance
          LEFT JOIN program_risk_acceptance_decisions decision
            ON (decision.workspace_id, decision.risk_id, decision.acceptance_id)
             = (acceptance.workspace_id, acceptance.risk_id, acceptance.id)
          WHERE (acceptance.workspace_id, acceptance.risk_id, acceptance.risk_revision)
              = (risk.workspace_id, risk.id, snapshot.revision)
          ORDER BY acceptance.id DESC LIMIT 1)"
    };
}

/// SQL: the [`RiskReviewSchedule`] of `risk` at the revision `snapshot.revision`, as JSON.
macro_rules! review_schedule_sql {
    ($as_of_filter:expr) => {
        concat!(
            "jsonb_build_object('nextReviewOn', ",
            $crate::control_register::program_risks::reviews::own_review_on_sql!($as_of_filter),
            ", 'dueOn', COALESCE(",
            $crate::control_register::program_risks::reviews::accepted_review_on_sql!(),
            ", ",
            $crate::control_register::program_risks::reviews::own_review_on_sql!($as_of_filter),
            "), 'lastReview', (
                SELECT jsonb_build_object(
                    'reviewedAt', review.recorded_at,
                    'reviewedByMemberId', review.recorded_by_member_id,
                    'reviewedBy', ",
            $crate::people::person_sql!("review.workspace_id", "review.recorded_by_member_id"),
            ", 'note', review.note)
                FROM program_risk_reviews review
                WHERE (review.workspace_id, review.risk_id) = (risk.workspace_id, risk.id)
                  AND review.risk_revision <= snapshot.revision AND review.kind = 'reviewed'",
            $as_of_filter,
            " ORDER BY review.id DESC LIMIT 1))"
        )
    };
}

pub(super) use {accepted_review_on_sql, own_review_on_sql, review_schedule_sql};

/// The risk's own review date for other modules: `risk` at the revision `snapshot.revision`.
pub const OWN_REVIEW_ON_SQL: &str = own_review_on_sql!("");

/// The review date an approved acceptance sets instead: `risk` at the revision `snapshot.revision`.
pub const ACCEPTED_REVIEW_ON_SQL: &str = accepted_review_on_sql!();

/// When a risk is reviewed next and when it last was.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskReviewSchedule {
    /// The UTC date set on the risk itself; null when none is set.
    #[schema(required = true)]
    next_review_on: Option<NaiveDate>,
    /// The date that counts: the review date of the approved acceptance of this revision, otherwise
    /// `nextReviewOn`. A closed risk keeps it, but nothing is due on a closed risk.
    #[schema(required = true)]
    pub(super) due_on: Option<NaiveDate>,
    /// The latest review; null when none was recorded.
    #[schema(required = true)]
    pub(super) last_review: Option<LastRiskReview>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LastRiskReview {
    pub(super) reviewed_at: DateTime<Utc>,
    reviewed_by_member_id: String,
    reviewed_by: PersonRef,
    /// What the reviewer found, up to 2,000 characters.
    #[schema(required = true)]
    note: Option<String>,
}

/// What one record in a risk's review history says happened.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum RiskReviewKind {
    /// Someone reviewed the risk.
    Reviewed,
    /// Only the date of the next review changed.
    Scheduled,
}

/// One review, or one change of the review date, in a risk's history.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskReviewRecord {
    id: String,
    /// The risk's revision when it was recorded.
    risk_revision: i32,
    kind: RiskReviewKind,
    #[schema(required = true)]
    note: Option<String>,
    /// The date it set for the next review; null when it left none planned.
    #[schema(required = true)]
    next_review_on: Option<NaiveDate>,
    recorded_at: DateTime<Utc>,
    recorded_by_member_id: String,
    #[sqlx(json)]
    recorded_by: PersonRef,
    /// Whether it was saved together with the risk or its reassessment, not on its own.
    with_revision: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordProgramRiskReview {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The risk's current revision.
    #[schema(minimum = 1)]
    expected_revision: i32,
    kind: RiskReviewKind,
    /// What the reviewer found, up to 2,000 characters after trimming. Only for `reviewed`.
    #[serde(default)]
    #[schema(max_length = 2000)]
    note: Option<String>,
    /// UTC date after today on which the risk is reviewed next, or null for no planned review.
    /// The key is required.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>, required = true)]
    next_review_on: Option<Option<NaiveDate>>,
}

/// Refuses a next review date that is not after today in UTC.
pub(super) async fn require_future(
    connection: &mut PgConnection,
    next_review_on: Option<NaiveDate>,
) -> Result<(), AppError> {
    let Some(next_review_on) = next_review_on else {
        return Ok(());
    };
    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?;
    if !(1..=9999).contains(&next_review_on.year()) || next_review_on <= today {
        return Err(invalid_code(ErrorCode::InvalidReviewDate));
    }
    Ok(())
}

/// What one review row records about a risk the caller has locked.
#[derive(Debug, PartialEq, FromRow)]
pub(super) struct Entry {
    pub(super) risk_revision: i32,
    pub(super) kind: RiskReviewKind,
    pub(super) note: Option<String>,
    pub(super) next_review_on: Option<NaiveDate>,
}

pub(super) async fn insert(
    connection: &mut PgConnection,
    member: &Member,
    risk_id: i64,
    request_id: &str,
    entry: &Entry,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO program_risk_reviews
             (workspace_id, risk_id, risk_revision, kind, note, next_review_on,
              recorded_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(entry.risk_revision)
    .bind(entry.kind)
    .bind(&entry.note)
    .bind(entry.next_review_on)
    .bind(&member.member_id)
    .bind(request_id)
    .execute(connection)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|db| db.is_unique_violation())
        {
            conflict(ErrorCode::RequestIdReused)
        } else {
            errors::database_input(error)
        }
    })?;
    Ok(())
}

/// The review date set on a risk the caller has locked; `None` when none is set.
pub(super) async fn scheduled(
    connection: &mut PgConnection,
    member: &Member,
    risk_id: i64,
) -> Result<Option<NaiveDate>, AppError> {
    let latest: Option<Option<NaiveDate>> = sqlx::query_scalar(
        "SELECT next_review_on FROM program_risk_reviews
         WHERE workspace_id = $1 AND risk_id = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(latest.flatten())
}

/// The review row the member's request wrote on this risk, if it wrote one.
pub(super) async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    risk_id: i64,
    request_id: &str,
) -> Result<Option<Entry>, AppError> {
    sqlx::query_as(
        "SELECT risk_revision, kind, note, next_review_on FROM program_risk_reviews
         WHERE workspace_id = $1 AND risk_id = $2 AND recorded_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Reviews and date changes recorded on the revisions in the requested history window, newest
/// first.
pub(super) async fn list(
    connection: &mut PgConnection,
    workspace_id: &str,
    risk_id: i64,
    min_revision: Option<i32>,
    before_revision: Option<i32>,
) -> Result<Vec<RiskReviewRecord>, AppError> {
    sqlx::query_as(concat!(
        "SELECT review.id::text AS id, review.risk_revision, review.kind, review.note,
                review.next_review_on, review.recorded_at, review.recorded_by_member_id, ",
        person_sql!("review.workspace_id", "review.recorded_by_member_id"),
        " AS recorded_by,
                EXISTS (
                    SELECT 1 FROM program_risks risk
                    WHERE review.risk_revision = 1
                      AND (risk.workspace_id, risk.id, risk.created_by_member_id, risk.request_id)
                        = (review.workspace_id, review.risk_id, review.recorded_by_member_id, review.request_id)
                    UNION ALL
                    SELECT 1 FROM program_risk_revisions revision
                    WHERE (revision.workspace_id, revision.risk_id, revision.revision,
                           revision.revised_by_member_id, revision.request_id)
                        = (review.workspace_id, review.risk_id, review.risk_revision,
                           review.recorded_by_member_id, review.request_id)
                ) AS with_revision
         FROM program_risk_reviews review
         WHERE review.workspace_id = $1 AND review.risk_id = $2
           AND ($3::integer IS NULL OR review.risk_revision >= $3)
           AND ($4::integer IS NULL OR review.risk_revision < $4)
         ORDER BY review.id DESC"
    ))
    .bind(workspace_id)
    .bind(risk_id)
    .bind(min_revision)
    .bind(before_revision)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/reviews", operation_id = "recordProgramRiskReview",
    params(("id" = String, Path, description = "Risk ID")),
    request_body = RecordProgramRiskReview,
    responses(
        (status = 200, description = "Review or new review date recorded without a new risk revision; an exact retry answers the same", body = ProgramRiskResponse),
        (status = 400, description = "Invalid fields, or a next review date that is not after today (invalid_review_date)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 409, description = "risk_closed, revision_changed or request_id_reused", body = ApiError),
        (status = 500, description = "The review could not be recorded", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordProgramRiskReview>, JsonRejection>,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    let next_review_on = input.next_review_on.ok_or_else(invalid)?;
    let note = optional_text(input.note.as_deref(), limits::TEXT_MAX)?;
    if !valid_id(&input.request_id)
        || input.expected_revision < 1
        || (input.kind == RiskReviewKind::Scheduled && note.is_some())
    {
        return Err(invalid());
    }
    let entry = Entry {
        risk_revision: input.expected_revision,
        kind: input.kind,
        note,
        next_review_on,
    };
    super::revisions::require_risk(&mut tx, &member, id, true).await?;
    match by_request(&mut tx, &member, id, &input.request_id).await? {
        Some(saved) if saved != entry => return Err(conflict(ErrorCode::RequestIdReused)),
        Some(_) => {}
        None => {
            closure::require_open_risk(&mut tx, &member, id).await?;
            if current_revision(&mut tx, &member, id).await? != entry.risk_revision {
                return Err(conflict(ErrorCode::RevisionChanged));
            }
            require_future(&mut tx, next_review_on).await?;
            insert(&mut tx, &member, id, &input.request_id, &entry).await?;
            sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, risk_id)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(match entry.kind {
                RiskReviewKind::Reviewed => "risk_reviewed",
                RiskReviewKind::Scheduled => "risk_review_date_changed",
            })
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
    }
    let risk = closure::read_current_risk(&state, &mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramRiskResponse {
        access: member,
        risk,
    }))
}
