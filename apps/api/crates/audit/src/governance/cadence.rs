//! Workspace governance cadences for internal audits, management reviews and corrective-action
//! effectiveness checks. Every interval stays null until an operator sets it.

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Days, Months, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{bind_session, due_soon_days, record_event, today_utc, valid_date, valid_opt_date};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, invalid},
    people::{PersonRef, person_json},
    validation::stated,
};

/// Time state of a governance review schedule against the UTC calendar and deployment due-soon setting.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CadenceState {
    NotSet,
    Overdue,
    DueSoon,
    Upcoming,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleCadence {
    #[schema(required = true)]
    pub interval_months: Option<i32>,
    #[schema(required = true)]
    pub next_due_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub last_completed_on: Option<NaiveDate>,
    pub state: CadenceState,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceCadence {
    pub internal_audit: ScheduleCadence,
    pub management_review: ScheduleCadence,
    #[schema(required = true)]
    pub effectiveness_check_days: Option<i32>,
    #[schema(required = true)]
    pub due_soon_days: Option<i32>,
    pub as_of: NaiveDate,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_by: Option<PersonRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceCadenceResponse {
    pub access: Member,
    pub cadence: GovernanceCadence,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateGovernanceCadence {
    pub workspace_id: String,
    pub member_id: String,
    #[serde(default)]
    pub internal_audit_interval_months: Option<i32>,
    #[serde(default)]
    pub internal_audit_next_due_on: Option<NaiveDate>,
    #[serde(default)]
    pub management_review_interval_months: Option<i32>,
    #[serde(default)]
    pub management_review_next_due_on: Option<NaiveDate>,
    #[serde(default)]
    pub effectiveness_check_days: Option<i32>,
    /// The cadences' `updatedAt` as the member read it, null when nobody had set any. If they changed since, nothing
    /// is saved and the answer is `revision_changed`.
    #[serde(
        default,
        deserialize_with = "stated",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<DateTime<Utc>>, required = false)]
    pub expected_updated_at: Option<Option<DateTime<Utc>>>,
}

impl UpdateGovernanceCadence {
    fn validate(&self, today: NaiveDate) -> Result<(), AppError> {
        let valid_months = |months: i32| months >= 1 && add_months(today, months).is_some();
        let valid_days = |days: i32| days >= 1 && add_days(today, days).is_some();
        if self
            .internal_audit_interval_months
            .is_some_and(|months| !valid_months(months))
            || self
                .management_review_interval_months
                .is_some_and(|months| !valid_months(months))
            || self
                .effectiveness_check_days
                .is_some_and(|days| !valid_days(days))
            || !valid_opt_date(self.internal_audit_next_due_on)
            || !valid_opt_date(self.management_review_next_due_on)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(FromRow)]
struct CadenceRow {
    internal_audit_interval_months: Option<i32>,
    internal_audit_next_due_on: Option<NaiveDate>,
    management_review_interval_months: Option<i32>,
    management_review_next_due_on: Option<NaiveDate>,
    effectiveness_check_days: Option<i32>,
    updated_at: DateTime<Utc>,
    #[sqlx(json)]
    updated_by: PersonRef,
}

pub(crate) fn compute_state(
    next_due_on: Option<NaiveDate>,
    today: NaiveDate,
    due_soon: Option<i32>,
) -> CadenceState {
    let Some(due) = next_due_on else {
        return CadenceState::NotSet;
    };
    if due < today {
        return CadenceState::Overdue;
    }
    if let Some(days) = due_soon.and_then(|d| u64::try_from(d).ok())
        && let Some(limit) = today.checked_add_days(Days::new(days))
        && due <= limit
    {
        return CadenceState::DueSoon;
    }
    CadenceState::Upcoming
}

pub(crate) fn add_months(from: NaiveDate, months: i32) -> Option<NaiveDate> {
    let months = u32::try_from(months).ok()?;
    let next = from.checked_add_months(Months::new(months))?;
    valid_date(next).then_some(next)
}

pub(crate) fn add_days(from: NaiveDate, days: i32) -> Option<NaiveDate> {
    let days = u64::try_from(days).ok()?;
    let next = from.checked_add_days(Days::new(days))?;
    valid_date(next).then_some(next)
}

async fn load_cadence(
    connection: &mut PgConnection,
    workspace_id: &str,
    due_soon: Option<i32>,
) -> Result<GovernanceCadence, AppError> {
    let today = today_utc(connection).await?;
    let row = sqlx::query_as::<_, CadenceRow>(sqlx::AssertSqlSafe(format!(
        "SELECT c.internal_audit_interval_months, c.internal_audit_next_due_on,
                c.management_review_interval_months, c.management_review_next_due_on,
                c.effectiveness_check_days, c.updated_at,
                {updated_by} AS updated_by
         FROM program_governance_cadences c
         WHERE c.workspace_id = $1",
        updated_by = person_json("c.workspace_id", "c.updated_by_member_id"),
    )))
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let last_audit_completed_on = sqlx::query_scalar::<_, Option<NaiveDate>>(
        "SELECT max(latest.audit_date)
         FROM internal_audits a
         JOIN LATERAL (
             SELECT status, audit_date FROM internal_audit_revisions r
             WHERE (r.workspace_id, r.audit_id) = (a.workspace_id, a.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON true
         WHERE a.workspace_id = $1 AND latest.status = 'completed'",
    )
    .bind(workspace_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let last_review_completed_on = sqlx::query_scalar::<_, Option<NaiveDate>>(
        "SELECT max(latest.review_date)
         FROM management_reviews m
         JOIN LATERAL (
             SELECT status, review_date FROM management_review_revisions r
             WHERE (r.workspace_id, r.review_id) = (m.workspace_id, m.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON true
         WHERE m.workspace_id = $1 AND latest.status = 'completed'",
    )
    .bind(workspace_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let (
        ia_interval,
        ia_next,
        mr_interval,
        mr_next,
        effectiveness_check_days,
        updated_at,
        updated_by,
    ) = match row {
        Some(row) => (
            row.internal_audit_interval_months,
            row.internal_audit_next_due_on,
            row.management_review_interval_months,
            row.management_review_next_due_on,
            row.effectiveness_check_days,
            Some(row.updated_at),
            Some(row.updated_by),
        ),
        None => (None, None, None, None, None, None, None),
    };

    let ia_effective_next = ia_next.or_else(|| {
        ia_interval
            .zip(last_audit_completed_on)
            .and_then(|(months, completed)| add_months(completed, months))
    });
    let mr_effective_next = mr_next.or_else(|| {
        mr_interval
            .zip(last_review_completed_on)
            .and_then(|(months, completed)| add_months(completed, months))
    });

    Ok(GovernanceCadence {
        internal_audit: ScheduleCadence {
            interval_months: ia_interval,
            next_due_on: ia_effective_next,
            last_completed_on: last_audit_completed_on,
            state: compute_state(ia_effective_next, today, due_soon),
        },
        management_review: ScheduleCadence {
            interval_months: mr_interval,
            next_due_on: mr_effective_next,
            last_completed_on: last_review_completed_on,
            state: compute_state(mr_effective_next, today, due_soon),
        },
        effectiveness_check_days,
        due_soon_days: due_soon,
        as_of: today,
        updated_at,
        updated_by,
    })
}

/// Advances the workspace's internal audit next due date when an audit completes and an interval
/// is configured. Leaves unset intervals alone.
pub(crate) async fn advance_internal_audit_next_due(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    completed_on: NaiveDate,
) -> Result<(), AppError> {
    let row = sqlx::query_as::<_, (Option<i32>, Option<NaiveDate>)>(
        "SELECT internal_audit_interval_months, internal_audit_next_due_on
         FROM program_governance_cadences
         WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((Some(months), current_next)) = row else {
        return Ok(());
    };
    let Some(candidate) = add_months(completed_on, months) else {
        return Ok(());
    };
    let next_due = current_next.map_or(candidate, |cur| cur.max(candidate));
    sqlx::query(
        "UPDATE program_governance_cadences
         SET internal_audit_next_due_on = $2,
             updated_by_member_id = $3,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .bind(next_due)
    .bind(actor_member_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Advances the workspace's management review next due date when a review completes and an interval
/// is configured. Leaves unset intervals alone.
pub(crate) async fn advance_management_review_next_due(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    review_date: NaiveDate,
) -> Result<(), AppError> {
    let row = sqlx::query_as::<_, (Option<i32>, Option<NaiveDate>)>(
        "SELECT management_review_interval_months, management_review_next_due_on
         FROM program_governance_cadences
         WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((Some(months), current_next)) = row else {
        return Ok(());
    };
    let Some(candidate) = add_months(review_date, months) else {
        return Ok(());
    };
    let next_due = current_next.map_or(candidate, |cur| cur.max(candidate));
    sqlx::query(
        "UPDATE program_governance_cadences
         SET management_review_next_due_on = $2,
             updated_by_member_id = $3,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .bind(next_due)
    .bind(actor_member_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[utoipa::path(
    get, path = "/api/governance/cadence", operation_id = "getGovernanceCadence",
    responses(
        (status = 200, description = "Operator-configured governance review cadences and computed due states", body = GovernanceCadenceResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability required", body = ApiError),
        (status = 500, description = "Governance cadence unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<GovernanceCadenceResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cadence = load_cadence(&mut tx, &member.workspace_id, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(GovernanceCadenceResponse {
        access: member,
        cadence,
    }))
}

#[utoipa::path(
    put, path = "/api/governance/cadence", operation_id = "updateGovernanceCadence",
    request_body = UpdateGovernanceCadence,
    responses(
        (status = 200, description = "Governance cadences updated", body = GovernanceCadenceResponse),
        (status = 400, description = "Invalid cadence values or dates", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or program management refused", body = ApiError),
        (status = 404, description = "Workspace unavailable", body = ApiError),
        (status = 409, description = "The cadences changed since expectedUpdatedAt (revision_changed)", body = ApiError),
        (status = 500, description = "Governance cadence could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<UpdateGovernanceCadence>, JsonRejection>,
) -> Result<Json<GovernanceCadenceResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let today = today_utc(&mut tx).await?;
    input.validate(today)?;
    // A repeat of a save whose answer got lost finds its own values, not a colleague's.
    let saved = sqlx::query(
        "INSERT INTO program_governance_cadences AS cadence
             (workspace_id, internal_audit_interval_months, internal_audit_next_due_on,
              management_review_interval_months, management_review_next_due_on,
              effectiveness_check_days, updated_by_member_id, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE SET
             internal_audit_interval_months = EXCLUDED.internal_audit_interval_months,
             internal_audit_next_due_on = EXCLUDED.internal_audit_next_due_on,
             management_review_interval_months = EXCLUDED.management_review_interval_months,
             management_review_next_due_on = EXCLUDED.management_review_next_due_on,
             effectiveness_check_days = EXCLUDED.effectiveness_check_days,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()
         WHERE NOT $8 OR cadence.updated_at IS NOT DISTINCT FROM $9
            OR (cadence.internal_audit_interval_months, cadence.internal_audit_next_due_on,
                cadence.management_review_interval_months, cadence.management_review_next_due_on,
                cadence.effectiveness_check_days)
               IS NOT DISTINCT FROM ($2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(input.internal_audit_interval_months)
    .bind(input.internal_audit_next_due_on)
    .bind(input.management_review_interval_months)
    .bind(input.management_review_next_due_on)
    .bind(input.effectiveness_check_days)
    .bind(&member.member_id)
    .bind(input.expected_updated_at.is_some())
    .bind(input.expected_updated_at.flatten())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if saved.rows_affected() == 0 {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    record_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "governance_cadence_updated",
        None,
    )
    .await?;
    let cadence = load_cadence(&mut tx, &member.workspace_id, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(GovernanceCadenceResponse {
        access: member,
        cadence,
    }))
}
