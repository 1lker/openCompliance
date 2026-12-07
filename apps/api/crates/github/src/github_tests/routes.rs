//! Operator routes to read the latest settings test results and to run every test now.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{report, run};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    github_inventory::{Gate, gate, record_settings_run_health},
    github_repositories,
    github_routes::{self, denied},
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubSettingsTests)]
pub struct SettingsTests {
    workspace_id: String,
    member_id: String,
    /// The GitHub App installation, as a decimal string, to link to its settings.
    installation_id: String,
    #[serde(flatten)]
    report: report::Report,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RunGitHubSettingsTestsRequest)]
pub struct RunRequest {
    workspace_id: String,
    member_id: String,
}

fn respond(member: Member, installation: String, report: report::Report) -> SettingsTests {
    SettingsTests {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        installation_id: installation,
        report,
    }
}

#[utoipa::path(
    get,
    path = "/api/connectors/github/tests",
    operation_id = "listGitHubSettingsTests",
    responses(
        (status = 200, description = "The latest result of each settings test per selected repository and for the organization, and the permissions to accept in GitHub", body = SettingsTests),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "No GitHub connection in this workspace", body = ApiError),
        (status = 500, description = "Results could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SettingsTests>, ApiFailure> {
    let member = access::current_member(&state, &headers).await?;
    let workspace = member.workspace_id.clone();
    let connection = github_routes::connection_for(&state, &member, &workspace).await?;
    let installation = connection.installation_id();
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let selected = github_repositories::selected(&mut tx, &workspace, installation)
        .await
        .map_err(access::unavailable)?;
    let report = report::read(&mut tx, &workspace, installation, &selected)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(respond(member, installation.to_string(), report)))
}

/// Refuses a run once GitHub is disconnected, or while the selection leaves out the deployment's
/// repository. The inventory row stays held until the transaction ends.
async fn require_collecting(
    tx: &mut sqlx::PgConnection,
    connection: &crate::github_routes::Connection,
) -> Result<(), ApiFailure> {
    match gate(tx, connection).await.map_err(access::unavailable)? {
        Gate::Collect => Ok(()),
        Gate::Disconnected => Err(api_error(StatusCode::CONFLICT, "connector_disconnected")),
        Gate::NotSelected => Err(api_error(
            StatusCode::CONFLICT,
            "connector_repository_not_selected",
        )),
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/tests/run",
    operation_id = "runGitHubSettingsTests",
    request_body = RunRequest,
    responses(
        (status = 200, description = "Every settings test ran for each selected repository and the organization; what could not be read is recorded as insufficient evidence", body = SettingsTests),
        (status = 400, description = "Invalid run request", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "No GitHub connection in this workspace", body = ApiError),
        (status = 409, description = "The GitHub connector is disconnected, or no repository is selected", body = ApiError),
        (status = 500, description = "The results could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RunRequest>, JsonRejection>,
) -> Result<Json<SettingsTests>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if member.member_id != payload.member_id {
        return Err(denied());
    }
    let connection = github_routes::connection_for(&state, &member, &payload.workspace_id).await?;
    let installation = connection.installation_id();
    let (selected, settings, roster) = {
        let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        require_collecting(&mut tx, connection).await?;
        let selected = github_repositories::selected(&mut tx, &member.workspace_id, installation)
            .await
            .map_err(access::unavailable)?;
        let settings = run::RunSettings::resolve(&mut tx, &member.workspace_id)
            .await
            .map_err(access::unavailable)?;
        let roster = crate::hr_roster::latest(&mut tx, &member.workspace_id)
            .await
            .map_err(access::unavailable)?;
        tx.commit().await.map_err(access::unavailable)?;
        (selected, settings, roster)
    };
    if selected.is_empty() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "connector_repository_not_selected",
        ));
    }
    let (health, results) =
        run::collect_with_status(connection, &selected, &settings, roster.as_ref()).await;

    // Recheck the operator and the connection, then record in the same transaction, so a sign-in
    // mode change or a disconnect waits for the write, and one made while GitHub was read refuses
    // it.
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    require_collecting(&mut tx, connection).await?;
    run::record(&mut tx, &member.workspace_id, installation, &results)
        .await
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "storage_unavailable"))?;
    record_settings_run_health(
        &mut tx,
        &member.workspace_id,
        health.installation_error,
        &health.issues,
        health.reached,
    )
    .await
    .map_err(access::unavailable)?;
    let report = report::read(&mut tx, &member.workspace_id, installation, &selected)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(respond(member, installation.to_string(), report)))
}
