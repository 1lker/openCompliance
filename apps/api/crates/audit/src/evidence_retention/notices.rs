//! How long a workspace keeps the notices of its members. Nothing is deleted until the workspace
//! chooses a period. The record of what was sent stays either way: it proves a reminder went out
//! and keeps the same notice from being sent again.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgConnection;

use super::{
    activity::{
        EVENT_RETENTION_RULE_UPDATED, LifecycleEvent, TARGET_RETENTION_RULE, record_lifecycle_event,
    },
    types::{
        MIN_RETENTION_DAYS, NoticeRetention, NoticeRetentionResponse, UpdateNoticeRetentionRequest,
    },
};
use crate::{
    ApiError, AppError, AppState, access,
    errors::{database_unavailable, invalid},
    limits::TEXT_MAX,
    people::{PersonRef, person_sql},
    validation::optional_text,
};

/// The longest period the database accepts (one hundred years).
const LONGEST_DAYS: i32 = 36_500;

/// What the Activity event of a change names as its rule.
const NOTICES: &str = "notices";

#[derive(sqlx::FromRow)]
struct Row {
    retention_days: Option<i32>,
    #[sqlx(json(nullable))]
    updated_by: Option<PersonRef>,
    updated_at: Option<DateTime<Utc>>,
    record_count: i64,
}

/// The workspace's choice, and how many inbox items it holds.
pub(super) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<NoticeRetention, sqlx::Error> {
    let row: Row = sqlx::query_as(concat!(
        "SELECT own.retention_days, own.updated_at,
                CASE WHEN own.workspace_id IS NOT NULL THEN ",
        person_sql!("own.workspace_id", "own.updated_by_member_id"),
        " END AS updated_by,
                (SELECT count(*) FROM in_app_notifications WHERE workspace_id = $1) AS record_count
         FROM (SELECT $1::text AS id) asked
         LEFT JOIN workspace_notice_retention own ON own.workspace_id = asked.id"
    ))
    .bind(workspace)
    .fetch_one(connection)
    .await?;
    Ok(NoticeRetention {
        retention_days: row.retention_days,
        record_count: row.record_count,
        updated_by: row.updated_by,
        updated_at: row.updated_at,
    })
}

#[utoipa::path(
    put,
    path = "/api/retention/notices",
    operation_id = "updateNoticeRetention",
    request_body = UpdateNoticeRetentionRequest,
    responses(
        (status = 200, description = "The saved choice; older notices are removed in the background", body = NoticeRetentionResponse),
        (status = 400, description = "The period is out of range", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability is required", body = ApiError),
        (status = 500, description = "The choice could not be saved", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateNoticeRetentionRequest>, JsonRejection>,
) -> Result<Json<NoticeRetentionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input
        .retention_days
        .is_some_and(|days| !(MIN_RETENTION_DAYS..=LONGEST_DAYS).contains(&days))
    {
        return Err(invalid());
    }
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let workspace = &member.workspace_id;
    let changed = sqlx::query(
        "INSERT INTO workspace_notice_retention (workspace_id, retention_days, updated_by_member_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO UPDATE SET
             retention_days = EXCLUDED.retention_days,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()
         WHERE workspace_notice_retention.retention_days IS DISTINCT FROM EXCLUDED.retention_days",
    )
    .bind(workspace)
    .bind(input.retention_days)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .rows_affected();
    if changed > 0 {
        record_lifecycle_event(
            &mut tx,
            LifecycleEvent {
                workspace_id: workspace,
                actor_member_id: &member.member_id,
                kind: EVENT_RETENTION_RULE_UPDATED,
                evidence_class: None,
                target_kind: Some(TARGET_RETENTION_RULE),
                target_ref: Some(NOTICES),
                reason: reason.as_deref(),
                audit_engagement_id: None,
                metadata: json!({ "retentionDays": input.retention_days }),
            },
        )
        .await
        .map_err(database_unavailable)?;
    }
    let notices = read(&mut tx, workspace)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(NoticeRetentionResponse {
        access: member,
        notices,
    }))
}
