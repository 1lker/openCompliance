//! Daily platform totals. No workspace records leave the database.
use super::*;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceBudget {
    /// A positive override, or null to restore the deployment default.
    #[schema(required = true)]
    requests_per_minute: Option<i32>,
}

#[utoipa::path(put,path="/api/platform/v1/workspaces/{id}/budget",operation_id="setWorkspaceBudget",
    params(("id"=String,Path)), request_body=WorkspaceBudget,
    responses((status=204,description="Budget updated"),(status=400,description="Invalid budget")))]
pub async fn set_budget(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
    Json(input): Json<WorkspaceBudget>,
) -> Result<StatusCode, AppError> {
    if input.requests_per_minute.is_some_and(|n| n <= 0) {
        return Err(errors::invalid());
    }
    let (mut tx, _) = lock(&state, &id).await?;
    sqlx::query("UPDATE workspace_lifecycle SET requests_per_minute=$2 WHERE workspace_id=$1")
        .bind(&id).bind(input.requests_per_minute).execute(&mut *tx).await.map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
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

#[utoipa::path(get,path="/api/platform/v1/workspaces/{id}/usage",operation_id="workspaceUsage",
    params(("id"=String,Path),("daysAgo"=Option<u16>,Query,description="UTC days before today, default 0")),
    responses((status=200,body=DailyWorkspaceUsage)))]
pub async fn read(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<DailyWorkspaceUsage>, AppError> {
    if !private_id(&id) {
        return Err(errors::not_found());
    }
    sqlx::query_as(
        "SELECT CASE WHEN $2=0 THEN c.active_members ELSE d.active_members END active_members,
                CASE WHEN $2=0 THEN c.connected_connectors ELSE d.connected_connectors END connected_connectors,
                CASE WHEN $2=0 THEN c.stored_evidence_bytes ELSE d.stored_evidence_bytes END stored_evidence_bytes,
                coalesce(d.api_requests,0) api_requests, coalesce(l.requests_per_minute,$3) requests_per_minute
         FROM workspace_usage_counts c JOIN workspace_lifecycle l USING (workspace_id)
         LEFT JOIN workspace_daily_usage d ON d.workspace_id=c.workspace_id
             AND d.day=(statement_timestamp() AT TIME ZONE 'UTC')::date - $2::integer
         WHERE c.workspace_id=$1 AND ($2=0 OR d.day IS NOT NULL)")
        .bind(id).bind(i32::from(query.days_ago)).bind(state.access.workspace_requests_per_minute)
        .fetch_optional(&state.pool).await.map_err(db)?.map(Json).ok_or_else(errors::not_found)
}

// Keep the day's latest observation, even for a workspace without API traffic.
// The independent request counter is never overwritten by a sample.
pub async fn sample(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO workspace_daily_usage(workspace_id,day,active_members,connected_connectors,stored_evidence_bytes)
         SELECT workspace_id,(statement_timestamp() AT TIME ZONE 'UTC')::date,
                active_members,connected_connectors,stored_evidence_bytes FROM workspace_usage_counts
         ORDER BY workspace_id
         ON CONFLICT (workspace_id,day) DO UPDATE SET active_members=excluded.active_members,
            connected_connectors=excluded.connected_connectors,stored_evidence_bytes=excluded.stored_evidence_bytes")
        .execute(pool).await?;
    Ok(())
}

pub async fn run(pool: sqlx::PgPool) {
    loop {
        if sample(&pool).await.is_err() {
            tracing::error!("Could not record daily workspace usage");
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
