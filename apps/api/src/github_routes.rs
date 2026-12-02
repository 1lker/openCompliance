use std::{fs, io, num::NonZeroU64, time::Duration};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, AccessPolicy, Member, Role},
    api_error,
    github_approval::Outcome,
    github_store,
    github_transport::{AppCredentials, GitHubTransport, Repository, SourceError},
    oidc_routes::setting,
};

#[cfg(test)]
mod tests;

pub(crate) struct Connection {
    workspace: String,
    owner: String,
    name: String,
    credentials: AppCredentials,
    transport: GitHubTransport,
}

impl Connection {
    fn repository(&self) -> Repository<'_> {
        Repository {
            owner: &self.owner,
            name: &self.name,
        }
    }
}

pub(crate) fn configure(policy: &AccessPolicy) -> io::Result<Option<Connection>> {
    let workspace = setting("OPEN_COMPLIANCE_GITHUB_WORKSPACE");
    let repo = setting("OPEN_COMPLIANCE_GITHUB_REPOSITORY");
    let app_id = setting("OPEN_COMPLIANCE_GITHUB_APP_ID");
    let installation_id = setting("OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID");
    let pem = setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY");
    let file = setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE");

    if workspace.is_none()
        && repo.is_none()
        && app_id.is_none()
        && installation_id.is_none()
        && pem.is_none()
        && file.is_none()
    {
        return Ok(None);
    }
    if policy.public_demo {
        return Err(io::Error::other(
            "GitHub capture is unavailable in public demo mode",
        ));
    }
    if policy.oidc.is_none() {
        return Err(io::Error::other(
            "configure shared OIDC sign-in before enabling GitHub capture",
        ));
    }

    let invalid = || {
        io::Error::other(
            "configure the GitHub workspace, repository, App ID, installation ID, and one private key source",
        )
    };
    let workspace = workspace
        .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
        .ok_or_else(invalid)?;
    let repo = repo.ok_or_else(invalid)?;
    let (owner, name) = repo.split_once('/').ok_or_else(invalid)?;
    if !(Repository { owner, name }).valid() {
        return Err(invalid());
    }
    let app_id = app_id.and_then(|id| id.parse().ok()).ok_or_else(invalid)?;
    let installation_id = installation_id
        .and_then(|id| id.parse().ok())
        .ok_or_else(invalid)?;
    let key = match (pem, file) {
        (Some(pem), None) => pem.into_bytes(),
        (None, Some(file)) => fs::read(file).map_err(|_| {
            io::Error::other("could not read the configured GitHub App private key file")
        })?,
        _ => return Err(invalid()),
    };

    Ok(Some(Connection {
        workspace,
        owner: owner.to_owned(),
        name: name.to_owned(),
        credentials: AppCredentials::new(app_id, installation_id, &key)
            .map_err(io::Error::other)?,
        transport: GitHubTransport::new().map_err(io::Error::other)?,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnectionStatus {
    workspace_id: String,
    configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    repository: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CaptureRequest {
    workspace_id: String,
    pull_request: u32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CaptureResult {
    check_id: String,
    outcome: Outcome,
}

fn denied() -> ApiFailure {
    api_error(StatusCode::FORBIDDEN, "permission_denied")
}

async fn operator(state: &AppState, headers: &HeaderMap) -> Result<Member, ApiFailure> {
    state.access.require_private_mode()?;
    let mut connection = state.pool.acquire().await.map_err(access::unavailable)?;
    let member = access::member(&mut connection, &state.access, headers)
        .await?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "sign_in_required"))?;
    if member.role != Role::Operator {
        return Err(denied());
    }
    Ok(member)
}

#[utoipa::path(
    get,
    path = "/api/connectors/github",
    responses(
        (status = 200, description = "GitHub connector status for the operator's workspace", body = ConnectionStatus),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
pub(crate) async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ConnectionStatus>, ApiFailure> {
    let member = operator(&state, &headers).await?;
    let repository = state
        .github
        .as_ref()
        .filter(|item| item.workspace == member.workspace_id)
        .map(|item| format!("{}/{}", item.owner, item.name));
    Ok(Json(ConnectionStatus {
        workspace_id: member.workspace_id,
        configured: repository.is_some(),
        repository,
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/capture",
    request_body = CaptureRequest,
    responses(
        (status = 200, description = "Stored or existing evidence for the captured change", body = CaptureResult),
        (status = 400, description = "Invalid capture request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No connection in the workspace", body = ApiError),
        (status = 429, description = "GitHub rate limited the call", body = ApiError),
        (status = 502, description = "GitHub could not supply the pull request", body = ApiError)
    )
)]
pub(crate) async fn capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CaptureRequest>, JsonRejection>,
) -> Result<Json<CaptureResult>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let Json(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let number = NonZeroU64::new(u64::from(payload.pull_request))
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "invalid_pull_request"))?;
    let member = operator(&state, &headers).await?;
    if member.workspace_id != payload.workspace_id {
        return Err(denied());
    }
    let connection = state
        .github
        .as_ref()
        .filter(|item| item.workspace == member.workspace_id)
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    let repository = connection.repository();
    let captured = tokio::time::timeout(
        Duration::from_secs(30),
        connection
            .transport
            .capture(&connection.credentials, connection.repository(), number),
    )
    .await
    .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "source_timeout"))?
    .map_err(|error| match error {
        SourceError::RateLimited => api_error(StatusCode::TOO_MANY_REQUESTS, "source_rate_limited"),
        SourceError::ScopeDenied => api_error(StatusCode::BAD_GATEWAY, "source_scope_unavailable"),
        SourceError::Authentication => {
            api_error(StatusCode::BAD_GATEWAY, "source_authentication_failed")
        }
        _ => api_error(StatusCode::BAD_GATEWAY, "source_unavailable"),
    })?;

    // The upstream request runs without a DB lock. Recheck the same session when storing.
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let active = access::member(&mut tx, &state.access, &headers)
        .await?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "sign_in_required"))?;
    if active.role != Role::Operator
        || active.workspace_id != member.workspace_id
        || active.member_id != member.member_id
    {
        return Err(denied());
    }
    let stored =
        github_store::store_capture(&mut tx, &active.workspace_id, &repository, number, captured)
            .await
            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "capture_unavailable"))?;
    access::event(
        &mut tx,
        &active.workspace_id,
        &active.member_id,
        "github_evidence_captured",
        Some(&stored.check_id),
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(CaptureResult {
        check_id: stored.check_id,
        outcome: stored.outcome,
    }))
}
