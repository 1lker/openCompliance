//! Live and historical platform counts. No workspace records leave the server.
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use open_compliance_core::platform::Call;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode,
    connector_inventory_routes::connected_count,
    errors::{self, database_unavailable as db},
    valid_id,
};

fn unavailable() -> AppError {
    AppError::internal(ErrorCode::AccessUnavailable)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct DailyWorkspaceUsage {
    active_members: Option<i64>,
    connected_connectors: Option<i64>,
    api_requests: i64,
    stored_evidence_bytes: Option<i64>,
    requests_per_minute: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageQuery {
    #[serde(default)]
    days_ago: u16,
}

#[utoipa::path(get,path="/api/platform/v1/workspaces/{id}/usage",tag="platform::usage",operation_id="workspaceUsage",
    params(("id"=String,Path),("daysAgo"=Option<u16>,Query,description="UTC days before today, default 0")),
    responses((status=200,body=DailyWorkspaceUsage)))]
pub async fn read(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<DailyWorkspaceUsage>, AppError> {
    if !valid_id(&id) {
        return Err(errors::not_found());
    }
    let mut usage: DailyWorkspaceUsage = sqlx::query_as(
        "SELECT CASE WHEN $2=0 THEN c.active_members ELSE d.active_members END active_members,
                d.connected_connectors,
                d.stored_evidence_bytes,
                coalesce(d.api_requests,0) api_requests, coalesce(l.requests_per_minute,$3) requests_per_minute
         FROM workspace_usage_counts c JOIN workspace_lifecycle l USING (workspace_id)
         LEFT JOIN workspace_daily_usage d ON d.workspace_id=c.workspace_id
             AND d.day=(statement_timestamp() AT TIME ZONE 'UTC')::date - $2::integer
         WHERE c.workspace_id=$1 AND ($2=0 OR d.day IS NOT NULL)")
        .bind(&id).bind(i32::from(query.days_ago)).bind(state.access.workspace_requests_per_minute)
        .fetch_optional(&state.pool).await.map_err(db)?.ok_or_else(errors::not_found)?;
    if query.days_ago == 0 {
        usage.connected_connectors = Some(connected_count(&state, &id).await?);
        usage.stored_evidence_bytes = Some(stored_bytes(&state, &id).await?);
    }
    Ok(Json(usage))
}

async fn stored_bytes(state: &AppState, id: &str) -> Result<i64, AppError> {
    let digests = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT digest FROM evidence_object_references WHERE workspace_id=$1 AND live",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await
    .map_err(db)?;
    if digests.is_empty() {
        return Ok(0);
    }
    state
        .evidence_store
        .as_ref()
        .ok_or_else(unavailable)?
        .referenced_bytes(digests)
        .await
        .map_err(|_| unavailable())
}

// Keep the day's latest observation, even for a workspace without API traffic.
// The independent request counter is never overwritten by a sample.
async fn sample(state: &AppState, id: &str) -> Result<(), AppError> {
    let connectors = connected_count(state, id).await?;
    let bytes = stored_bytes(state, id).await?;
    sqlx::query(
        "INSERT INTO workspace_daily_usage(workspace_id,day,active_members,connected_connectors,stored_evidence_bytes)
         SELECT workspace_id,(statement_timestamp() AT TIME ZONE 'UTC')::date,
                active_members,$3,$2 FROM workspace_usage_counts WHERE workspace_id=$1
         ON CONFLICT (workspace_id,day) DO UPDATE SET active_members=excluded.active_members,
            connected_connectors=excluded.connected_connectors,stored_evidence_bytes=excluded.stored_evidence_bytes")
        .bind(id).bind(bytes).bind(connectors).execute(&state.pool).await.map_err(db)?;
    Ok(())
}

pub async fn run(state: AppState) {
    loop {
        match sqlx::query_scalar::<_, String>("SELECT workspace_id FROM workspace_usage_counts")
            .fetch_all(&state.pool)
            .await
        {
            Ok(ids) => {
                for id in ids {
                    if sample(&state, &id).await.is_err() {
                        tracing::error!("Could not record daily workspace usage");
                    }
                }
            }
            Err(_) => tracing::error!("Could not list workspaces for daily usage"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
