//! Approved ISO/IEC 27001:2022 Statement of Applicability version selected for an audit
//! engagement. At most one approved version may be selected per engagement; draft versions are
//! refused, and a reviewed selection cannot be replaced or removed.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AuditEngagement, EngagementActor, MAX_ENGAGEMENT_RECORDS, engagement_in_scope, pinned_records,
    team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::iso27001_soa::{
        self, Iso27001SoaDetail, Iso27001SoaExport, Iso27001SoaHeader, Iso27001SoaStatus,
    },
    errors::{self, conflict, invalid, not_found},
    people,
    validation::positive_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectEngagementIso27001Soa {
    #[serde(flatten)]
    actor: EngagementActor,
    soa_version_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementIso27001SoaResponse {
    access: Member,
    iso27001_soa: Iso27001SoaHeader,
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    engagement_id: &str,
    soa_version_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement_id)
    .bind(soa_version_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn require_approved_header(
    connection: &mut PgConnection,
    workspace_id: &str,
    soa_version_id: i64,
) -> Result<Iso27001SoaHeader, AppError> {
    let header = iso27001_soa::read_header(connection, workspace_id, soa_version_id).await?;
    if header.status != Iso27001SoaStatus::Approved {
        return Err(conflict(ErrorCode::Iso27001SoaNotApproved));
    }
    Ok(header)
}

async fn has_feedback(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    soa_version_id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_feedback
             WHERE workspace_id = $1 AND engagement_id = $2
               AND iso27001_soa_version_id = $3
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(soa_version_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Attaches an approved ISO 27001 SoA version during engagement creation.
pub(super) async fn attach(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    soa_version_id: i64,
) -> Result<(), AppError> {
    require_approved_header(connection, &engagement.workspace_id, soa_version_id).await?;
    sqlx::query(
        "INSERT INTO audit_engagement_iso27001_soa
            (workspace_id, engagement_id, soa_version_id, selected_by_member_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(soa_version_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_event(
        connection,
        member,
        "audit_iso27001_soa_selected",
        &engagement.id,
        soa_version_id,
    )
    .await
}

pub(super) async fn selection_id(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Option<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT soa_version_id FROM audit_engagement_iso27001_soa
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn header(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Option<Iso27001SoaHeader>, AppError> {
    match selection_id(connection, engagement).await? {
        Some(id) => Ok(Some(
            require_approved_header(connection, &engagement.workspace_id, id).await?,
        )),
        None => Ok(None),
    }
}

pub(super) async fn export_for_handoff(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Option<Iso27001SoaExport>, AppError> {
    let Some(id) = selection_id(connection, engagement).await? else {
        return Ok(None);
    };
    let mut export =
        iso27001_soa::read_approved_export(connection, &engagement.workspace_id, id).await?;
    people::as_seen_by(Role::Reviewer, std::slice::from_mut(&mut export));
    Ok(Some(export))
}

pub(super) async fn verify_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    soa_version_id: i64,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM audit_engagement_iso27001_soa
         WHERE workspace_id = $1 AND engagement_id = $2 AND soa_version_id = $3",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(soa_version_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

#[utoipa::path(
    put,
    path = "/api/audit-engagements/{id}/iso-27001-soa",
    operation_id = "selectEngagementIso27001Soa",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = SelectEngagementIso27001Soa,
    responses(
        (status = 201, description = "Approved ISO 27001 SoA version selected for the engagement", body = EngagementIso27001SoaResponse),
        (status = 200, description = "Selected ISO 27001 SoA version replaced or already selected", body = EngagementIso27001SoaResponse),
        (status = 400, description = "Invalid SoA version ID or payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or SoA version unavailable in this scope", body = ApiError),
        (status = 409, description = "SoA version is a draft, engagement is closed/revoked, selection already has feedback, or engagement exceeds 300 selections", body = ApiError),
        (status = 500, description = "Selection could not be recorded", body = ApiError)
    )
)]
pub async fn select(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SelectEngagementIso27001Soa>, JsonRejection>,
) -> Result<(StatusCode, Json<EngagementIso27001SoaResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let soa_version_id = positive_id(&input.soa_version_id)?;

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let header = require_approved_header(&mut tx, &member.workspace_id, soa_version_id).await?;

    let status = match selection_id(&mut tx, &engagement).await? {
        Some(existing_id) if existing_id == soa_version_id => StatusCode::OK,
        Some(existing_id) => {
            if has_feedback(&mut tx, &engagement, existing_id).await? {
                return Err(conflict(ErrorCode::Conflict));
            }
            sqlx::query(
                "UPDATE audit_engagement_iso27001_soa
                 SET soa_version_id = $3,
                     selected_by_member_id = $4,
                     selected_at = statement_timestamp()
                 WHERE workspace_id = $1 AND engagement_id = $2",
            )
            .bind(&member.workspace_id)
            .bind(&engagement.id)
            .bind(soa_version_id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            record_event(
                &mut tx,
                &member,
                "audit_iso27001_soa_selected",
                &engagement.id,
                soa_version_id,
            )
            .await?;
            StatusCode::OK
        }
        None => {
            if pinned_records(&mut tx, &engagement).await? + 1 > MAX_ENGAGEMENT_RECORDS {
                return Err(conflict(ErrorCode::AuditSelectionLimit));
            }
            sqlx::query(
                "INSERT INTO audit_engagement_iso27001_soa
                    (workspace_id, engagement_id, soa_version_id, selected_by_member_id)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&member.workspace_id)
            .bind(&engagement.id)
            .bind(soa_version_id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            record_event(
                &mut tx,
                &member,
                "audit_iso27001_soa_selected",
                &engagement.id,
                soa_version_id,
            )
            .await?;
            StatusCode::CREATED
        }
    };

    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(EngagementIso27001SoaResponse {
            access: member,
            iso27001_soa: header,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/audit-engagements/{id}/iso-27001-soa",
    operation_id = "removeEngagementIso27001Soa",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 204, description = "Selected ISO 27001 SoA version removed from the engagement"),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Engagement or selected SoA version unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is closed/revoked or selected SoA already has feedback", body = ApiError),
        (status = 500, description = "Selection could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let existing_id = selection_id(&mut tx, &engagement)
        .await?
        .ok_or_else(not_found)?;
    if has_feedback(&mut tx, &engagement, existing_id).await? {
        return Err(conflict(ErrorCode::Conflict));
    }
    sqlx::query(
        "DELETE FROM audit_engagement_iso27001_soa
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(
        &mut tx,
        &member,
        "audit_iso27001_soa_removed",
        &engagement.id,
        existing_id,
    )
    .await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/iso-27001-soa",
    operation_id = "getAuditEngagementIso27001Soa",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Frozen approved ISO/IEC 27001:2022 Statement of Applicability selected for the engagement", body = Iso27001SoaDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Engagement or selected ISO 27001 SoA unavailable in this scope", body = ApiError),
        (status = 500, description = "Selected SoA could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Iso27001SoaDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let soa_version_id = selection_id(&mut tx, &engagement)
        .await?
        .ok_or_else(not_found)?;
    let role = member.role;
    let mut detail =
        iso27001_soa::read_approved_detail(&mut tx, member.clone(), soa_version_id).await?;
    record_event(
        &mut tx,
        &member,
        "audit_iso27001_soa_read",
        &engagement.id,
        soa_version_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(role, std::slice::from_mut(&mut detail));
    Ok(Json(detail))
}
