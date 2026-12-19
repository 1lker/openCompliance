//! Multi-workspace recovery requests. Only a future worker can advance a queued job.
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
};
use open_compliance_core::{
    AppError, AppState, access,
    errors::{self, database_unavailable as db},
    platform::Call,
    valid_id,
};
use sqlx::{Postgres, Transaction};

#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceExportJob {
    job_id: String,
    state: String,
}

#[utoipa::path(post, path="/api/workspace-exports", operation_id="startWorkspaceExport",
    responses((status=200, description="New or outstanding job", body=WorkspaceExportJob)))]
pub async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceExportJob>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    access::personal_session(&state, &headers)?;
    enqueue(tx, &member.workspace_id, Some(&member.member_id), None).await
}

#[utoipa::path(get, path="/api/workspace-exports/{job_id}", operation_id="workspaceExportStatus",
    params(("job_id"=String,Path)), responses((status=200, body=WorkspaceExportJob),
    (status=404, description="Job not found")))]
pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Result<Json<WorkspaceExportJob>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    access::personal_session(&state, &headers)?;
    read(tx, &member.workspace_id, &job_id).await
}

#[utoipa::path(post, path="/api/platform/v1/workspaces/{id}/exports", operation_id="startPlatformWorkspaceExport",
    params(("id"=String,Path)), responses((status=200, description="New or outstanding job", body=WorkspaceExportJob),
    (status=404, description="Workspace not found")))]
pub async fn platform_start(
    State(state): State<AppState>,
    Extension(call): Extension<Call>,
    Path(id): Path<String>,
) -> Result<Json<WorkspaceExportJob>, AppError> {
    let tx = platform_workspace(&state, &id).await?;
    enqueue(tx, &id, None, Some(call.id())).await
}

#[utoipa::path(get, path="/api/platform/v1/workspaces/{id}/exports/{job_id}", operation_id="platformWorkspaceExportStatus",
    params(("id"=String,Path),("job_id"=String,Path)), responses((status=200, body=WorkspaceExportJob),
    (status=404, description="Job not found")))]
pub async fn platform_status(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path((id, job_id)): Path<(String, String)>,
) -> Result<Json<WorkspaceExportJob>, AppError> {
    let tx = platform_workspace(&state, &id).await?;
    read(tx, &id, &job_id).await
}

// Match the platform workspace list, including suspended companies. Take the
// same shared lifecycle lock that access::guard holds for an active member.
async fn platform_workspace(
    state: &AppState,
    id: &str,
) -> Result<Transaction<'static, Postgres>, AppError> {
    if !valid_id(id) || matches!(id, access::DEMO_WORKSPACE | access::WORKSPACE) {
        return Err(errors::not_found());
    }
    let mut tx = state.pool.begin().await.map_err(db)?;
    sqlx::query(
        "SELECT 1 FROM workspace_lifecycle WHERE workspace_id=$1
        AND ($1 <> 'default' OR EXISTS (SELECT FROM workspace_members WHERE workspace_id=$1))
        FOR SHARE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    .ok_or_else(errors::not_found)?;
    Ok(tx)
}

async fn enqueue(
    mut tx: Transaction<'_, Postgres>,
    workspace: &str,
    member: Option<&str>,
    call: Option<i64>,
) -> Result<Json<WorkspaceExportJob>, AppError> {
    access::lock_workspace(&mut tx, workspace)
        .await
        .map_err(db)?;
    let existing = sqlx::query_as::<_, WorkspaceExportJob>(
        "SELECT id AS job_id, state FROM workspace_export_jobs
         WHERE workspace_id=$1 AND state IN ('queued','running')",
    )
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    if let Some(job) = existing {
        tx.commit().await.map_err(db)?;
        return Ok(Json(job));
    }

    let job = sqlx::query_as::<_, WorkspaceExportJob>(
        "INSERT INTO workspace_export_jobs(workspace_id,requested_by_member_id,platform_call_id)
         VALUES ($1,$2,$3) RETURNING id AS job_id, state",
    )
    .bind(workspace)
    .bind(member)
    .bind(call)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    sqlx::query(
        "INSERT INTO access_events(workspace_id,member_id,kind,export_job_id,export_initiator)
         VALUES ($1,coalesce($2,'system'),'workspace_export_queued',$3,
                 CASE WHEN $2 IS NULL THEN 'platform' ELSE 'administrator' END) RETURNING id",
    )
    .bind(workspace)
    .bind(member)
    .bind(&job.job_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    sqlx::query(
        "INSERT INTO platform_calls(operation,authorized,target,export_job_id,export_request_id)
         VALUES ('workspace_export_queued',true,$1,$2,$3) RETURNING id",
    )
    .bind(workspace)
    .bind(&job.job_id)
    .bind(call)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(job))
}

async fn read(
    mut tx: Transaction<'_, Postgres>,
    workspace: &str,
    job_id: &str,
) -> Result<Json<WorkspaceExportJob>, AppError> {
    let job = sqlx::query_as(
        "SELECT id AS job_id, state FROM workspace_export_jobs WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace)
    .bind(job_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(job))
}
