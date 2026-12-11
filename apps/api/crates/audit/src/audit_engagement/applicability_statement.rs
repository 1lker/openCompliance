use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{AuditEngagement, AuditTarget, engagement_in_scope, event};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlQuery,
        applicability_statements::{
            MAX_STATEMENT_RECEIPT_LINKS, StatementDetail, StatementHeader,
            export::{ApplicabilityStatementExport, read_snapshot, require_complete_header},
            read_header, read_page,
        },
    },
    errors::{self, conflict, invalid, not_found},
    validation::positive_id,
};

pub(super) async fn attach(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    statement_id: i64,
) -> Result<(), AppError> {
    selected_header(connection, member, statement_id).await?;
    let tombstoned_checks: Vec<bool> = sqlx::query_scalar(
        "SELECT c.tombstoned_at IS NOT NULL
         FROM checks c
         WHERE c.workspace_id = $1
           AND c.id IN (
               SELECT asrl.check_id
               FROM applicability_statement_receipt_links asrl
               WHERE asrl.workspace_id = $1 AND asrl.statement_id = $2
           )
         ORDER BY c.id COLLATE \"C\" ASC
         FOR SHARE OF c",
    )
    .bind(&engagement.workspace_id)
    .bind(statement_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if tombstoned_checks.into_iter().any(|tombstoned| tombstoned) {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    sqlx::query(
        "INSERT INTO audit_engagement_applicability_statements (workspace_id,engagement_id,statement_id)
         VALUES ($1,$2,$3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(statement_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

pub(super) async fn selection_id(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Option<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT statement_id FROM audit_engagement_applicability_statements
         WHERE workspace_id=$1 AND engagement_id=$2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Verifies that `statement_id` is pinned to `engagement` for feedback targeting.
pub(super) async fn verify_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    statement_id: i64,
) -> Result<(), AppError> {
    if selection_id(connection, engagement).await? != Some(statement_id) {
        return Err(not_found());
    }
    Ok(())
}

async fn selected_header(
    connection: &mut PgConnection,
    member: &Member,
    statement_id: i64,
) -> Result<StatementHeader, AppError> {
    let header = read_header(connection, member, statement_id, true).await?;
    require_complete_header(&header)?;
    Ok(header)
}

pub(super) async fn header(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
) -> Result<Option<StatementHeader>, AppError> {
    match selection_id(connection, engagement).await? {
        Some(id) => Ok(Some(selected_header(connection, member, id).await?)),
        None => Ok(None),
    }
}

pub(super) async fn snapshot(
    connection: &mut PgConnection,
    member: &Member,
    statement_id: Option<i64>,
) -> Result<Option<ApplicabilityStatementExport>, AppError> {
    match statement_id {
        Some(id) => Ok(Some(read_snapshot(connection, member, id).await?)),
        None => Ok(None),
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct StatementReceiptLink {
    control_id: String,
    control_revision: i32,
    link_id: String,
    check_id: String,
    evidence_revision_digest: String,
}

pub(super) async fn selected_receipt_links(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<StatementReceiptLink>, AppError> {
    let links = sqlx::query_as(
        "SELECT frozen.control_id::text,entry.control_revision,frozen.link_id::text,
                frozen.check_id,frozen.evidence_revision_digest
         FROM audit_engagement_applicability_statements statement
         JOIN applicability_statement_receipt_links frozen USING (workspace_id,statement_id)
         JOIN applicability_statement_entries entry USING (workspace_id,statement_id,control_id)
         JOIN audit_engagement_checks selected
           ON (selected.workspace_id,selected.engagement_id,selected.check_id,selected.evidence_revision_digest)
            = (statement.workspace_id,statement.engagement_id,frozen.check_id,frozen.evidence_revision_digest)
         WHERE statement.workspace_id=$1 AND statement.engagement_id=$2
           AND selected.withdrawn_at IS NULL
         ORDER BY frozen.control_id,frozen.link_id LIMIT $3",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(MAX_STATEMENT_RECEIPT_LINKS + 1)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if links.len() > MAX_STATEMENT_RECEIPT_LINKS as usize {
        return Err(super::handoff::too_large());
    }
    Ok(links)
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
        (status = 500, description = "The selected statement could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<StatementDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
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
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
