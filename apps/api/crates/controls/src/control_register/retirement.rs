//! Control retirement: retiring a control records who retired it, when, and an optional reason,
//! logs a `control_retired` activity event, stops further mutations, and removes it from default
//! register, readiness, and recurring-request queues while keeping its full history readable.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::invalid_field::{InField, refused_body};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    Control, ControlActivity, ControlResponse, LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION,
    TEXT_MAX, control_derived_joins, control_fields, due_soon_days, record_activity,
    revisions::current_revision,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, forbidden, invalid, not_found},
    people::PersonRef,
    valid_id,
    validation::{positive_id, text},
};

/// SQL expression building the control's retirement JSONB object (`NULL` while active).
macro_rules! retirement_sql {
    () => {
        concat!(
            "CASE WHEN c.retired_at IS NULL THEN NULL ELSE jsonb_build_object(
                'retiredAt', c.retired_at,
                'retiredByMemberId', c.retired_by_member_id,
                'retiredBy', ",
            crate::people::person_sql!("c.workspace_id", "c.retired_by_member_id"),
            ", 'reason', c.retired_reason
            ) END"
        )
    };
}

pub(super) use retirement_sql;

/// Retirement metadata recorded on a retired control.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlRetirement {
    pub retired_at: DateTime<Utc>,
    pub retired_by_member_id: String,
    pub retired_by: PersonRef,
    #[schema(required = true)]
    pub reason: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetireControl {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// Optional reason why the control is being retired, up to 2,000 characters after trimming.
    #[serde(default)]
    pub reason: Option<String>,
}

impl RetireControl {
    fn validate(&mut self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        self.reason = self
            .reason
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| text(value, TEXT_MAX))
            .transpose()
            .in_field("reason")?;
        Ok(())
    }
}

/// Refuses with `409 control_retired` when the control has already been retired. Caller must have
/// verified the control exists in the workspace (typically via `require_control(..., true)`).
pub async fn require_not_retired(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let retired: Option<bool> = sqlx::query_scalar(
        "SELECT retired_at IS NOT NULL FROM program_controls WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match retired {
        None => Err(not_found()),
        Some(true) => Err(conflict(ErrorCode::ControlRetired)),
        Some(false) => Ok(()),
    }
}

/// Locks the control row `FOR UPDATE`, returning `404` when absent or `409 control_retired` when
/// retired.
pub(crate) async fn require_active_control(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let retired: Option<bool> = sqlx::query_scalar(
        "SELECT retired_at IS NOT NULL FROM program_controls
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match retired {
        None => Err(not_found()),
        Some(true) => Err(conflict(ErrorCode::ControlRetired)),
        Some(false) => Ok(()),
    }
}

async fn read_current_control(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    due_soon: Option<i32>,
) -> Result<Control, AppError> {
    let fields = control_fields("$3::int");
    let derived = control_derived_joins();
    sqlx::query_as::<_, Control>(sqlx::AssertSqlSafe(format!(
        "{fields}
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition,
                    COALESCE(latest.revision, 1) AS revision,
                    COALESCE(latest.revised_by_member_id, c.created_by_member_id) AS revised_by_member_id,
                    COALESCE(latest.revised_at, c.created_at) AS revised_at
         ) snapshot
         {derived}
         WHERE c.workspace_id = $1 AND c.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(due_soon)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    post, path = "/api/controls/{id}/retire", operation_id = "retireControl",
    params(("id" = String, Path, description = "Control ID")),
    request_body = RetireControl,
    responses(
        (status = 200, description = "Original retirement for an exact retry", body = ControlResponse),
        (status = 201, description = "Control retired; history remains readable and it leaves default register and active queues", body = ControlResponse),
        (status = 400, description = "Invalid control ID, request ID, or reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "Control already retired or request ID reused", body = ApiError),
        (status = 500, description = "Control could not be retired", body = ApiError)
    )
)]
pub async fn retire(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<RetireControl>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon = due_soon_days(window);
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.validate(&member)?;

    let existing_row: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT retired_by_member_id, retirement_request_id, retired_reason
         FROM program_controls
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((retired_by, retirement_request_id, retired_reason)) = existing_row else {
        return Err(not_found());
    };

    let status = match (retired_by, retirement_request_id) {
        (Some(by), Some(request)) if by == member.member_id && request == input.request_id => {
            if retired_reason != input.reason {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            StatusCode::OK
        }
        (Some(_), _) => return Err(conflict(ErrorCode::ControlRetired)),
        _ => {
            let reused: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM program_controls
                    WHERE workspace_id = $1
                      AND retired_by_member_id = $2
                      AND retirement_request_id = $3
                )",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if reused {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            sqlx::query(
                "UPDATE program_controls
                 SET retired_at = statement_timestamp(),
                     retired_by_member_id = $3,
                     retired_reason = $4,
                     retirement_request_id = $5
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .bind(&input.reason)
            .bind(&input.request_id)
            .execute(&mut *tx)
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
            let revision = current_revision(&mut tx, &member, id).await?;
            record_activity(&mut tx, &member, id, revision, ControlActivity::Retired).await?;
            StatusCode::CREATED
        }
    };

    let control = read_current_control(&mut tx, &member, id, due_soon).await?;
    open_compliance_core::route_guard::record_writes::finish(
        &mut tx,
        &control.id,
        control.revision,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ControlResponse {
            access: member,
            control,
        }),
    ))
}
