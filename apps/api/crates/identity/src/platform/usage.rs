//! Platform overrides for the shared request window.
use super::*;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceBudget {
    /// A positive override, or null to restore the deployment default.
    #[serde(deserialize_with = "Deserialize::deserialize")]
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
        .bind(&id)
        .bind(input.requests_per_minute)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
}
