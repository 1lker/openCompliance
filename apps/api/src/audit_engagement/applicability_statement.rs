use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use sqlx::PgConnection;

use super::{
    AccessMode, AuditEngagement, AuditTarget, actor, engagement_in_scope, event, invalid, not_found,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    control_register::{
        ControlQuery,
        applicability_statements::{
            StatementDetail, StatementHeader,
            export::{ApplicabilityStatementExport, read_snapshot, require_complete_header},
            read_header, read_page,
        },
        positive_id,
    },
};

pub(super) async fn attach(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    statement_id: i64,
) -> Result<(), ApiFailure> {
    selected_header(connection, member, statement_id).await?;
    sqlx::query(
        "INSERT INTO audit_engagement_applicability_statements (workspace_id,engagement_id,statement_id)
         VALUES ($1,$2,$3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(statement_id)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

pub(super) async fn selection_id(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Option<i64>, ApiFailure> {
    sqlx::query_scalar(
        "SELECT statement_id FROM audit_engagement_applicability_statements
         WHERE workspace_id=$1 AND engagement_id=$2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

async fn selected_header(
    connection: &mut PgConnection,
    member: &Member,
    statement_id: i64,
) -> Result<StatementHeader, ApiFailure> {
    let header = read_header(connection, member, statement_id).await?;
    require_complete_header(&header)?;
    Ok(header)
}

pub(super) async fn header(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
) -> Result<Option<StatementHeader>, ApiFailure> {
    match selection_id(connection, engagement).await? {
        Some(id) => selected_header(connection, member, id).await.map(Some),
        None => Ok(None),
    }
}

pub(super) async fn snapshot(
    connection: &mut PgConnection,
    member: &Member,
    statement_id: Option<i64>,
) -> Result<Option<ApplicabilityStatementExport>, ApiFailure> {
    match statement_id {
        Some(id) => read_snapshot(connection, member, id).await.map(Some),
        None => Ok(None),
    }
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/applicability-statement", operation_id = "getAuditApplicabilityStatement",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding entry page")
    ),
    responses(
        (status = 200, description = "The selected statement and up to 30 pinned controls", body = StatementDetail),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement or selected statement unavailable in this scope", body = ApiError),
        (status = 422, description = "The selected statement exceeds 250 entries", body = ApiError),
        (status = 500, description = "The selected statement could not be read", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<StatementDetail>, ApiFailure> {
    let (mut tx, member) = actor(&state, &headers, AccessMode::Read).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let statement_id = selection_id(&mut tx, &engagement)
        .await?
        .ok_or_else(not_found)?;
    let header = selected_header(&mut tx, &member, statement_id).await?;
    event(
        &mut tx,
        &member,
        "audit_applicability_statement_read",
        AuditTarget::ApplicabilityStatement(&engagement.id, statement_id),
    )
    .await?;
    let detail = read_page(&mut tx, member, statement_id, header, before).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(detail))
}
