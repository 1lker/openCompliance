//! Target dates are inclusive planning dates, independent of the evidence and access windows.
use axum::{Json, extract::State, http::HeaderMap};
use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{ApiError, AppError, AppState, ErrorCode, access, errors, valid_id};

#[derive(Deserialize, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlannedAudit {
    id: String,
    /// Zero creates a plan. Edits must supply the last revision read.
    revision: i32,
    framework: String,
    scope: String,
    audit_type: String,
    target_start: NaiveDate,
    target_end: NaiveDate,
    engagement_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SavePlannedAudit {
    workspace_id: String,
    member_id: String,
    audit: PlannedAudit,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditProgramme {
    access: access::Member,
    audits: Vec<PlannedAudit>,
}

#[utoipa::path(
    get, path = "/api/audit-programme", operation_id = "listAuditProgramme",
    responses(
        (status = 200, description = "Workspace audits in target start order", body = AuditProgramme),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Programme unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuditProgramme>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let audits = sqlx::query_as(
        "SELECT id, revision, framework, scope, audit_type, target_start, target_end, engagement_id
         FROM audit_programme WHERE workspace_id = $1 ORDER BY target_start, target_end, id",
    )
    .bind(&access.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditProgramme { access, audits }))
}

#[utoipa::path(
    post, path = "/api/audit-programme", operation_id = "savePlannedAudit",
    request_body = SavePlannedAudit,
    responses(
        (status = 200, description = "Saved audit and current revision", body = PlannedAudit),
        (status = 400, description = "Invalid audit or dates", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Audit or engagement not found", body = ApiError),
        (status = 409, description = "Revision changed", body = ApiError),
        (status = 500, description = "Programme unavailable", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SavePlannedAudit>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<PlannedAudit>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| AppError::invalid())?;
    if member.workspace_id != input.workspace_id || member.member_id != input.member_id {
        return Err(AppError::not_found());
    }
    let mut plan = input.audit;
    if !valid_id(&plan.id)
        || plan.revision < 0
        || plan.target_start.year() < 1
        || plan.target_end.year() > 9999
        || plan.target_start > plan.target_end
    {
        return Err(AppError::invalid());
    }
    for (field, limit) in [
        (&mut plan.framework, 256),
        (&mut plan.scope, 500),
        (&mut plan.audit_type, 100),
    ] {
        *field = field.trim().to_owned();
        if field.is_empty() || field.contains('\0') || field.chars().count() > limit {
            return Err(AppError::invalid());
        }
    }
    if let Some(id) = &plan.engagement_id {
        if !valid_id(id) {
            return Err(AppError::invalid());
        }
        sqlx::query("SELECT 1 FROM audit_engagements WHERE workspace_id = $1 AND id = $2 FOR KEY SHARE")
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(AppError::not_found)?;
    }
    let statement = if plan.revision == 0 {
        "INSERT INTO audit_programme
         (workspace_id, id, framework, scope, audit_type, target_start, target_end, engagement_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING RETURNING revision"
    } else {
        let current: i32 = sqlx::query_scalar(
            "SELECT revision FROM audit_programme WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(&plan.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(AppError::not_found)?;
        if current != plan.revision {
            return Err(AppError::conflict(ErrorCode::StaleRevision));
        }
        "UPDATE audit_programme SET framework=$3, scope=$4, audit_type=$5, target_start=$6,
         target_end=$7, engagement_id=$8, revision=revision+1
         WHERE workspace_id=$1 AND id=$2 RETURNING revision"
    };
    plan.revision = sqlx::query_scalar(statement)
        .bind(&member.workspace_id)
        .bind(&plan.id)
        .bind(&plan.framework)
        .bind(&plan.scope)
        .bind(&plan.audit_type)
        .bind(plan.target_start)
        .bind(plan.target_end)
        .bind(&plan.engagement_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?
        .ok_or_else(|| AppError::conflict(ErrorCode::StaleRevision))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(plan))
}
