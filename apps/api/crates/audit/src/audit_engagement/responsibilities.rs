//! The program responsibilities shared with an audit engagement: who held each one on the last
//! day of the engagement's period and every change of holder inside it. The audit team reads
//! them and nothing else: it takes no disposition and never changes a holder.
//!
//! Sharing stores only that the engagement shows them. What is shown is read from the dated
//! holder history each time, bounded by the period, so it stops changing once the period ends.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{AuditEngagement, EngagementActor, engagement_in_scope, team};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::responsibilities::period::{self, PeriodResponsibilities},
    errors::{self, invalid, not_found},
    people,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareEngagementResponsibilities {
    #[serde(flatten)]
    actor: EngagementActor,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementResponsibilitiesResponse {
    access: Member,
    responsibilities: PeriodResponsibilities,
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    engagement_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Whether the engagement shows the program responsibilities to its audit team.
pub(super) async fn shared(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_responsibilities
             WHERE workspace_id = $1 AND engagement_id = $2
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn view(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    member: &Member,
) -> Result<PeriodResponsibilities, AppError> {
    let mut responsibilities = period::read(
        connection,
        &engagement.workspace_id,
        engagement.period_from,
        engagement.period_until,
    )
    .await?;
    people::as_seen_by(member.role, std::iter::once(&mut responsibilities));
    Ok(responsibilities)
}

#[utoipa::path(
    put,
    path = "/api/audit-engagements/{id}/responsibilities",
    operation_id = "shareEngagementResponsibilities",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = ShareEngagementResponsibilities,
    responses(
        (status = 201, description = "Program responsibilities shared with the engagement's audit team", body = EngagementResponsibilitiesResponse),
        (status = 200, description = "The engagement already shared them", body = EngagementResponsibilitiesResponse),
        (status = 400, description = "Invalid payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is closed or revoked", body = ApiError),
        (status = 500, description = "The responsibilities could not be shared", body = ApiError)
    )
)]
pub async fn share(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ShareEngagementResponsibilities>, JsonRejection>,
) -> Result<(StatusCode, Json<EngagementResponsibilitiesResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let status = if shared(&mut tx, &engagement).await? {
        StatusCode::OK
    } else {
        sqlx::query(
            "INSERT INTO audit_engagement_responsibilities
                (workspace_id, engagement_id, selected_by_member_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_event(
            &mut tx,
            &member,
            "audit_responsibilities_selected",
            &engagement.id,
        )
        .await?;
        StatusCode::CREATED
    };
    let responsibilities = view(&mut tx, &engagement, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(EngagementResponsibilitiesResponse {
            access: member,
            responsibilities,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/audit-engagements/{id}/responsibilities",
    operation_id = "unshareEngagementResponsibilities",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 204, description = "The engagement no longer shows the program responsibilities"),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope, or it does not share them", body = ApiError),
        (status = 409, description = "Engagement is closed or revoked", body = ApiError),
        (status = 500, description = "The responsibilities could not be removed", body = ApiError)
    )
)]
pub async fn unshare(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let removed = sqlx::query(
        "DELETE FROM audit_engagement_responsibilities
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    if removed == 0 {
        return Err(not_found());
    }
    record_event(
        &mut tx,
        &member,
        "audit_responsibilities_removed",
        &engagement.id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/responsibilities",
    operation_id = "getEngagementResponsibilities",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Who held each program responsibility on the last day of the engagement's period (today while it runs), and every change of holder inside the period", body = EngagementResponsibilitiesResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope, or it does not share them", body = ApiError),
        (status = 500, description = "The responsibilities could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngagementResponsibilitiesResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    if !shared(&mut tx, &engagement).await? {
        return Err(not_found());
    }
    let responsibilities = view(&mut tx, &engagement, &member).await?;
    record_event(
        &mut tx,
        &member,
        "audit_responsibilities_read",
        &engagement.id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EngagementResponsibilitiesResponse {
        access: member,
        responsibilities,
    }))
}
