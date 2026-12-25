//! Operator routes to verify which repositories the installation reaches, decide each one,
//! and read coverage per repository with its roll-up.

use std::num::NonZeroU64;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Decision, Refusal, Report, decide, reconcile_assets, record_listing, report, select_at_upgrade,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connection_wait, errors,
    github_inventory::{self, Gate},
    github_routes::{self, denied, source_error},
    github_schedule::PREPARE_TIMEOUT,
};

const SELECTED: &str = "github_repository_selected";
const OUT_OF_SCOPE: &str = "github_repository_out_of_scope";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepositories)]
pub struct Repositories {
    workspace_id: String,
    member_id: String,
    #[serde(flatten)]
    report: Report,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = VerifyGitHubRepositoriesRequest)]
pub struct VerifyRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GitHubRepositoryDecisionKind)]
enum DecisionKind {
    Selected,
    OutOfScope,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitHubRepositoryDecision)]
pub(crate) struct DecisionItem {
    /// GitHub's immutable repository ID, as a decimal string.
    repository_id: String,
    decision: DecisionKind,
    /// Program scope entry ID, as a decimal string. Required to select.
    scope_entry_id: Option<String>,
    /// Required to mark a repository out of scope.
    reason: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitHubRepositoryDecisions)]
pub struct DecisionsRequest {
    workspace_id: String,
    member_id: String,
    decisions: Vec<DecisionItem>,
}

fn decimal_id(value: &str) -> Option<u64> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
        .filter(|id| *id > 0)
}

impl DecisionItem {
    fn parse(self) -> Result<(NonZeroU64, Decision), AppError> {
        let repository = decimal_id(&self.repository_id)
            .and_then(NonZeroU64::new)
            .ok_or_else(errors::invalid)?;
        let decision = match (self.decision, self.scope_entry_id, self.reason) {
            (DecisionKind::Selected, Some(entry), None) => Decision::Selected {
                scope_entry_id: decimal_id(&entry)
                    .and_then(|id| i64::try_from(id).ok())
                    .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidScopeEntry))?,
            },
            (DecisionKind::OutOfScope, None, Some(reason)) => Decision::OutOfScope { reason },
            _ => return Err(errors::invalid()),
        };
        Ok((repository, decision))
    }
}

fn refused(refusal: Refusal) -> AppError {
    match refusal {
        Refusal::UnknownRepository => errors::not_found(),
        Refusal::NotAccessible => errors::conflict(ErrorCode::RepositoryNotAccessible),
        Refusal::OnAnotherServer => errors::conflict(ErrorCode::GithubRepositoryOnAnotherServer),
        Refusal::UnknownScopeEntry => errors::invalid_code(ErrorCode::InvalidScopeEntry),
        Refusal::Invalid => errors::invalid(),
    }
}

#[utoipa::path(
    get,
    path = "/api/connectors/github/repositories",
    operation_id = "listGitHubRepositories",
    responses(
        (status = 200, description = "Every repository the installation reached at the last verification, its decision, coverage and health, what is not covered, and N of M selected repositories complete", body = Repositories),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "No GitHub connection in this workspace", body = ApiError),
        (status = 500, description = "Repositories could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Repositories>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let workspace = member.workspace_id.clone();
    let connection = github_routes::connection_for(&state, &member, &workspace).await?;
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let report = report(&mut tx, &member.workspace_id, connection.installation_id())
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(respond(member, report)))
}

fn respond(member: Member, report: Report) -> Repositories {
    Repositories {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        report,
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/repositories/verify",
    operation_id = "verifyGitHubRepositories",
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "The installation's repositories were listed; a repository no longer listed is not accessible, and the bootstrap repository of an upgraded deployment is selected", body = Repositories),
        (status = 400, description = "Invalid verification request", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "No GitHub connection in this workspace", body = ApiError),
        (status = 409, description = "The GitHub connector is disconnected", body = ApiError),
        (status = 429, description = "GitHub rate limited the listing", body = ApiError),
        (status = 502, description = "GitHub could not list the installation's repositories", body = ApiError),
        (status = 500, description = "The listing could not be recorded", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<VerifyRequest>, JsonRejection>,
) -> Result<Json<Repositories>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id {
        return Err(denied());
    }
    let connection = github_routes::connection_for(&state, &member, &payload.workspace_id).await?;
    {
        let mut database = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if github_inventory::disconnected(&mut database, connection)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
    }
    let listed = tokio::time::timeout(PREPARE_TIMEOUT, connection.list_installation())
        .await
        .map_err(|_| None)
        .and_then(|result| result.map_err(Some));

    // Recheck the operator before disclosing even a provider error or recording health.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    if github_inventory::gate(&mut tx, connection)
        .await
        .map_err(errors::database_unavailable)?
        == Gate::Disconnected
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let listed = match listed {
        Ok(listed) => listed,
        Err(error) => {
            let (change, failure) = match error {
                Some(error) => (github_inventory::source_health(error), source_error(error)),
                None => (
                    github_inventory::timeout_health(),
                    AppError::bad_gateway(ErrorCode::SourceTimeout),
                ),
            };
            github_inventory::record_health(&mut tx, &member.workspace_id, change)
                .await
                .map_err(errors::database_unavailable)?;
            reconcile_assets(
                &mut tx,
                &member.workspace_id,
                connection.installation_id(),
                None,
            )
            .await
            .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(failure);
        }
    };
    let installation = connection.installation_id();
    record_listing(&mut tx, &member.workspace_id, installation, &listed)
        .await
        .map_err(errors::database_unavailable)?;
    if let Some(bootstrap) = connection.bootstrap_name()
        && let Some(repository) = listed
            .iter()
            .find(|item| item.full_name.eq_ignore_ascii_case(&bootstrap))
    {
        select_at_upgrade(
            &mut tx,
            &member.workspace_id,
            installation,
            repository.id,
            &repository.full_name,
            Some(&member.member_id),
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    github_inventory::record_health(
        &mut tx,
        &member.workspace_id,
        github_inventory::verified_health(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    let report = report(&mut tx, &member.workspace_id, installation)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(respond(member, report)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/repositories/decisions",
    operation_id = "decideGitHubRepositories",
    request_body = DecisionsRequest,
    responses(
        (status = 200, description = "Every decision was recorded, each with an Activity entry", body = Repositories),
        (status = 400, description = "Invalid decision, reason or scope entry", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "No GitHub connection in this workspace, or a repository its installation never listed", body = ApiError),
        (status = 409, description = "The last verification did not list a repository to select, or its number already names a repository of another GitHub (`github_repository_on_another_server`)", body = ApiError),
        (status = 500, description = "The decisions could not be recorded", body = ApiError)
    )
)]
pub async fn decisions(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<DecisionsRequest>, JsonRejection>,
) -> Result<Json<Repositories>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id {
        return Err(denied());
    }
    let connection = github_routes::connection_for(&state, &member, &payload.workspace_id).await?;
    if payload.decisions.is_empty() {
        return Err(errors::invalid());
    }
    let decisions = payload
        .decisions
        .into_iter()
        .map(DecisionItem::parse)
        .collect::<Result<Vec<_>, _>>()?;

    let installation = connection.installation_id();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    for (repository, decision) in &decisions {
        decide(
            &mut tx,
            &member.workspace_id,
            installation,
            &member.member_id,
            *repository,
            decision,
        )
        .await
        .map_err(errors::database_input)?
        .map_err(refused)?;
        let kind = match decision {
            Decision::Selected { .. } => SELECTED,
            Decision::OutOfScope { .. } => OUT_OF_SCOPE,
        };
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id)
             VALUES ($1, $2, $3, $4::text::numeric)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(kind)
        .bind(repository.to_string())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    crate::github_schedule_store::schedule_selected(&mut tx, &member.workspace_id, installation)
        .await
        .map_err(errors::database_unavailable)?;
    let report = report(&mut tx, &member.workspace_id, installation)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(respond(member, report)))
}
