//! Frozen Risk Assessment Snapshots selected for an audit engagement. Reviewers may read ONLY
//! snapshots explicitly selected in an open engagement assigned to them, with internal person
//! membership status stripped across header and nested frozen entries.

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
    control_register::program_risks::snapshots::{
        self as risk_snapshot_store, RiskAssessmentSnapshot, RiskAssessmentSnapshotHeader,
        RiskAssessmentSnapshotResponse,
    },
    errors::{self, conflict, invalid, not_found},
    validation::positive_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectEngagementRiskSnapshot {
    #[serde(flatten)]
    actor: EngagementActor,
    snapshot_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementRiskSnapshotResponse {
    access: Member,
    snapshot: RiskAssessmentSnapshotHeader,
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    engagement_id: &str,
    snapshot_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement_id)
    .bind(snapshot_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn is_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    snapshot_id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_risk_snapshots
             WHERE workspace_id = $1 AND engagement_id = $2 AND snapshot_id = $3
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(snapshot_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn has_feedback(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    snapshot_id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_feedback
             WHERE workspace_id = $1 AND engagement_id = $2 AND risk_snapshot_id = $3
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(snapshot_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Attaches frozen risk snapshots during engagement creation. Returns `false` if any snapshot ID
/// does not exist in `engagement.workspace_id`.
pub(super) async fn attach_many(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    snapshot_ids: &[i64],
) -> Result<bool, AppError> {
    if snapshot_ids.is_empty() {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_risk_snapshots
            (workspace_id, engagement_id, snapshot_id, selected_by_member_id)
         SELECT snap.workspace_id, $2, snap.id, $4
         FROM program_risk_assessment_snapshots snap
         WHERE snap.workspace_id = $1 AND snap.id = ANY($3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(snapshot_ids)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    if inserted != snapshot_ids.len() as u64 {
        return Ok(false);
    }
    for &snapshot_id in snapshot_ids {
        record_event(
            connection,
            member,
            "audit_risk_snapshot_selected",
            &engagement.id,
            snapshot_id,
        )
        .await?;
    }
    Ok(true)
}

pub(super) async fn selected_ids(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT snapshot_id FROM audit_engagement_risk_snapshots
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY snapshot_id DESC",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn selected_headers(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    viewer_role: Role,
) -> Result<Vec<RiskAssessmentSnapshotHeader>, AppError> {
    let ids = selected_ids(connection, engagement).await?;
    risk_snapshot_store::list_snapshot_headers_by_ids(
        connection,
        &engagement.workspace_id,
        &ids,
        viewer_role,
    )
    .await
}

pub(super) async fn selected_for_handoff(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<RiskAssessmentSnapshot>, AppError> {
    let ids = selected_ids(connection, engagement).await?;
    let mut snapshots = Vec::with_capacity(ids.len());
    for id in ids {
        snapshots.push(
            risk_snapshot_store::read_snapshot_for_engagement(
                connection,
                &engagement.workspace_id,
                id,
                Role::Reviewer,
            )
            .await?,
        );
    }
    Ok(snapshots)
}

pub(super) async fn verify_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    snapshot_id: i64,
) -> Result<(), AppError> {
    if !is_selected(connection, engagement, snapshot_id).await? {
        return Err(not_found());
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/audit-engagements/{id}/risk-snapshots",
    operation_id = "selectEngagementRiskSnapshot",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = SelectEngagementRiskSnapshot,
    responses(
        (status = 201, description = "Frozen risk assessment snapshot selected for the engagement", body = EngagementRiskSnapshotResponse),
        (status = 200, description = "Snapshot was already selected for the engagement", body = EngagementRiskSnapshotResponse),
        (status = 400, description = "Invalid snapshot ID or payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or snapshot unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is closed/revoked or would exceed 300 selections", body = ApiError),
        (status = 500, description = "Selection could not be recorded", body = ApiError)
    )
)]
pub async fn select(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SelectEngagementRiskSnapshot>, JsonRejection>,
) -> Result<(StatusCode, Json<EngagementRiskSnapshotResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let snapshot_id = positive_id(&input.snapshot_id)?;

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let snapshot =
        risk_snapshot_store::read_snapshot_header(&mut tx, &member.workspace_id, snapshot_id)
            .await?;

    let status = if is_selected(&mut tx, &engagement, snapshot_id).await? {
        StatusCode::OK
    } else {
        if pinned_records(&mut tx, &engagement).await? + 1 > MAX_ENGAGEMENT_RECORDS {
            return Err(conflict(ErrorCode::AuditSelectionLimit));
        }
        sqlx::query(
            "INSERT INTO audit_engagement_risk_snapshots
                (workspace_id, engagement_id, snapshot_id, selected_by_member_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(snapshot_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_event(
            &mut tx,
            &member,
            "audit_risk_snapshot_selected",
            &engagement.id,
            snapshot_id,
        )
        .await?;
        StatusCode::CREATED
    };

    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(EngagementRiskSnapshotResponse {
            access: member,
            snapshot,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/audit-engagements/{id}/risk-snapshots/{snapshot_id}",
    operation_id = "removeEngagementRiskSnapshot",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("snapshot_id" = String, Path, description = "Selected risk snapshot ID")
    ),
    responses(
        (status = 204, description = "Selected risk snapshot removed from the engagement"),
        (status = 400, description = "Invalid snapshot ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Engagement or selected snapshot unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is closed/revoked or selected snapshot already has feedback", body = ApiError),
        (status = 500, description = "Selection could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, snapshot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let snapshot_id = positive_id(&snapshot_id)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    if !is_selected(&mut tx, &engagement, snapshot_id).await? {
        return Err(not_found());
    }
    if has_feedback(&mut tx, &engagement, snapshot_id).await? {
        return Err(conflict(ErrorCode::Conflict));
    }
    sqlx::query(
        "DELETE FROM audit_engagement_risk_snapshots
         WHERE workspace_id = $1 AND engagement_id = $2 AND snapshot_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(snapshot_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(
        &mut tx,
        &member,
        "audit_risk_snapshot_removed",
        &engagement.id,
        snapshot_id,
    )
    .await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/risk-snapshots/{snapshot_id}",
    operation_id = "getAuditEngagementRiskSnapshot",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("snapshot_id" = String, Path, description = "Selected risk snapshot ID")
    ),
    responses(
        (status = 200, description = "Frozen risk assessment snapshot selected for the engagement", body = RiskAssessmentSnapshotResponse),
        (status = 400, description = "Invalid snapshot ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Engagement or selected snapshot unavailable in this scope", body = ApiError),
        (status = 500, description = "Selected snapshot could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path((id, snapshot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<RiskAssessmentSnapshotResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let snapshot_id = positive_id(&snapshot_id)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    verify_selected(&mut tx, &engagement, snapshot_id).await?;
    let snapshot = risk_snapshot_store::read_snapshot_for_engagement(
        &mut tx,
        &member.workspace_id,
        snapshot_id,
        member.role,
    )
    .await?;
    record_event(
        &mut tx,
        &member,
        "audit_risk_snapshot_read",
        &engagement.id,
        snapshot_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssessmentSnapshotResponse {
        access: member,
        snapshot,
    }))
}
