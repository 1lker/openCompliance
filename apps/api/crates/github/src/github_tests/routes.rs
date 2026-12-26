//! Operator routes to read the latest settings test results and to run every test now.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use open_compliance_connectors::vulnerability_feed_setting::{self, FeedSetting, FeedSource};

use super::{dependabot_feed, report, run};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connection_wait, errors,
    github_inventory::{Gate, gate, record_settings_run_health},
    github_repositories,
    github_routes::{self, denied},
    github_schedule, github_schedule_store as schedules,
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubSettingsTests)]
pub struct SettingsTests {
    workspace_id: String,
    member_id: String,
    /// The GitHub App installation, as a decimal string, to link to its settings.
    installation_id: String,
    /// The GitHub the App is installed on, such as `https://github.com`.
    github_url: String,
    /// Whether Dependabot's alerts enter the vulnerability register.
    dependabot_feed: FeedSetting,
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

fn respond(
    member: Member,
    connection: &github_routes::Connection,
    report: report::Report,
    dependabot_feed: FeedSetting,
) -> SettingsTests {
    SettingsTests {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        installation_id: connection.installation_id().to_string(),
        github_url: connection.transport().server().web().to_owned(),
        dependabot_feed,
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
) -> Result<Json<SettingsTests>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let workspace = member.workspace_id.clone();
    let connection = github_routes::connection_for(&state, &member, &workspace).await?;
    let installation = connection.installation_id();
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let selected = github_repositories::selected(&mut tx, &workspace, installation)
        .await
        .map_err(errors::database_unavailable)?;
    let report = report::read(&mut tx, &workspace, installation, &selected)
        .await
        .map_err(errors::database_unavailable)?;
    let feed =
        vulnerability_feed_setting::read(&mut tx, &member.workspace_id, FeedSource::Dependabot)
            .await
            .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(respond(member, connection, report, feed)))
}

/// Refuses a run once GitHub is disconnected, or while the selection leaves out the deployment's
/// repository. The inventory row stays held until the transaction ends.
async fn require_collecting(
    tx: &mut sqlx::PgConnection,
    connection: &crate::github_routes::Connection,
) -> Result<(), AppError> {
    match gate(tx, connection)
        .await
        .map_err(errors::database_unavailable)?
    {
        Gate::Collect => Ok(()),
        Gate::Disconnected => Err(errors::conflict(ErrorCode::ConnectorDisconnected)),
        Gate::NotSelected => Err(errors::conflict(ErrorCode::ConnectorRepositoryNotSelected)),
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/tests/run",
    operation_id = "runGitHubSettingsTests",
    request_body = RunRequest,
    responses(
        (status = 200, description = "Every settings test ran for each selected repository and the organization; what could not be read is recorded as insufficient evidence. Pull requests merged since the last collection are read after the answer; the schedule reports `running` until then", body = SettingsTests),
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
) -> Result<Json<SettingsTests>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id {
        return Err(denied());
    }
    let connection = github_routes::connection_for(&state, &member, &payload.workspace_id).await?;
    let installation = connection.installation_id();
    let (selected, settings, roster, job) = {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        require_collecting(&mut tx, connection).await?;
        let selected = github_repositories::selected(&mut tx, &member.workspace_id, installation)
            .await
            .map_err(errors::database_unavailable)?;
        if selected.is_empty() {
            return Err(errors::conflict(ErrorCode::ConnectorRepositoryNotSelected));
        }
        let settings = run::RunSettings::resolve(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        let roster =
            crate::hr_roster::latest_for_checks(&mut tx, &member.workspace_id, chrono::Utc::now())
                .await
                .map_err(errors::database_unavailable)?;
        let job = schedules::claim_now(&mut tx, &member.workspace_id, installation)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        (selected, settings, roster, job)
    };
    // Pull requests can take minutes to read, longer than a request may last. Without a job, a run
    // that is already under way reads them.
    if let Some(job) = job {
        let (state, repositories) = (state.clone(), selected.clone());
        tokio::spawn(async move {
            github_schedule::collect_claimed(&state, &job, &repositories).await;
        });
    }
    let (health, results, feed) =
        run::collect_with_status(connection, &selected, &settings, &roster).await;

    // Recheck the operator and the connection, then record in the same transaction, so a sign-in
    // mode change or a disconnect waits for the write, and one made while GitHub was read refuses
    // it.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    require_collecting(&mut tx, connection).await?;
    run::record(&mut tx, &member.workspace_id, installation, &results)
        .await
        .map_err(|_| AppError::internal(ErrorCode::StorageUnavailable))?;
    record_settings_run_health(
        &mut tx,
        &member.workspace_id,
        health.installation_error,
        &health.issues,
        health.reached,
    )
    .await
    .map_err(errors::database_unavailable)?;
    dependabot_feed::store(
        &mut tx,
        &member.workspace_id,
        Some(&member.member_id),
        &feed,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let report = report::read(&mut tx, &member.workspace_id, installation, &selected)
        .await
        .map_err(errors::database_unavailable)?;
    let feed =
        vulnerability_feed_setting::read(&mut tx, &member.workspace_id, FeedSource::Dependabot)
            .await
            .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(respond(member, connection, report, feed)))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitHubDependabotFeedRequest)]
pub struct DependabotFeedRequest {
    workspace_id: String,
    member_id: String,
    enabled: bool,
}

/// Turns Dependabot's alerts in the vulnerability register on or off. The next run adds them.
/// Turning them off leaves what is in the register as it is.
#[utoipa::path(
    post,
    path = "/api/connectors/github/dependabot-feed",
    operation_id = "setGitHubDependabotFeed",
    request_body = DependabotFeedRequest,
    responses(
        (status = 200, description = "The saved choice", body = FeedSetting),
        (status = 400, description = "The request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "No GitHub connection in this workspace", body = ApiError),
        (status = 500, description = "The choice could not be saved", body = ApiError)
    )
)]
pub async fn set_dependabot_feed(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<DependabotFeedRequest>, JsonRejection>,
) -> Result<Json<FeedSetting>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id {
        return Err(denied());
    }
    if member.workspace_id != payload.workspace_id {
        return Err(denied());
    }
    github_routes::connection(&state)
        .filter(|connection| connection.workspace() == member.workspace_id)
        .ok_or_else(errors::not_found)?;
    let source = FeedSource::Dependabot;
    vulnerability_feed_setting::set(
        &mut tx,
        &member.workspace_id,
        source,
        payload.enabled,
        &member.member_id,
    )
    .await
    .map_err(errors::database_input)?;
    let feed = vulnerability_feed_setting::read(&mut tx, &member.workspace_id, source)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(feed))
}
