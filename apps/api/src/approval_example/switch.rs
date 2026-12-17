use axum::{
    Json,
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    WORKSPACE,
    roster::{self, ROSTER, RosterMember},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, AccessPolicy, SESSION_MAX_AGE_SECONDS, SessionError},
    errors, limits, oidc_store,
    route_guard::{self, ApiRoutes, Requirement},
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExampleRoster {
    workspace_id: &'static str,
    members: Vec<RosterMember>,
    /// The example is served to the public: it refuses every change except a role switch and
    /// sign-out, with `example_read_only`.
    read_only: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SwitchRole {
    member_id: String,
}

/// Roster discovery is public. Only the example registers the session switch.
pub(crate) fn routes(access: &AccessPolicy) -> ApiRoutes {
    let routes = ApiRoutes::new().route(
        "/example/roster",
        route_guard::get(
            Requirement::Public("the sign-in page checks for synthetic members before sign-in"),
            roster_list,
        ),
    );
    if !available(access) {
        return routes;
    }
    routes.route(
        "/example/session",
        route_guard::post(
            Requirement::Public("the approval example switches between its synthetic members"),
            switch,
        )
        .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
    )
}

fn available(access: &AccessPolicy) -> bool {
    access.approval_example && access.oidc.is_none() && !access.public_demo
}

fn require_available(access: &AccessPolicy) -> Result<(), AppError> {
    if available(access) {
        Ok(())
    } else {
        Err(errors::not_found())
    }
}

#[utoipa::path(
    get, path = "/api/example/roster", operation_id = "getExampleRoster",
    responses(
        (status = 200, description = "Synthetic members of the example workspace, one per role", body = ExampleRoster),
        (status = 204, description = "No example role switch is available")
    )
)]
pub(crate) async fn roster_list(
    State(state): State<AppState>,
) -> Result<Json<ExampleRoster>, StatusCode> {
    if !available(&state.access) {
        return Err(StatusCode::NO_CONTENT);
    }
    Ok(Json(ExampleRoster {
        workspace_id: WORKSPACE,
        members: ROSTER.to_vec(),
        read_only: state.access.read_only,
    }))
}

#[utoipa::path(
    post, path = "/api/example/session", operation_id = "switchExampleRole",
    request_body = SwitchRole,
    responses(
        (status = 204, description = "The previous session ended and a session for the chosen roster member was issued"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "The member is not in the example roster or the switch is unavailable", body = ApiError),
        (status = 500, description = "The session could not be switched", body = ApiError)
    )
)]
pub(crate) async fn switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SwitchRole>, JsonRejection>,
) -> Result<(StatusCode, HeaderMap), AppError> {
    require_available(&state.access)?;
    state.access.require_origin(&headers)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let target = roster::find(&payload.member_id).ok_or_else(errors::not_found)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !oidc_store::require_preview_policy(&mut tx)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    access::require_workspace_role(&mut tx, WORKSPACE, target.member_id, target.role).await?;
    if let Some(digest) = state.access.embed_digest(&headers) {
        access::end_session(&mut tx, &digest)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let previous = match state.access.normal_digest(&headers) {
        Some(digest) => access::end_session(&mut tx, &digest)
            .await
            .map_err(errors::database_unavailable)?
            .filter(|(workspace, _)| workspace == WORKSPACE)
            .map(|(_, member)| member),
        None => None,
    };
    let token = access::open_preview_session(&mut tx, WORKSPACE, target.member_id)
        .await
        .map_err(|error| match error {
            SessionError::Database(error) => errors::database_unavailable(error),
            SessionError::Token => AppError::internal(ErrorCode::AccessUnavailable),
        })?
        .ok_or_else(errors::not_found)?;
    switched_event(&mut tx, previous.as_deref(), target.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::NO_CONTENT,
        state
            .access
            .session_cookies(&token, SESSION_MAX_AGE_SECONDS),
    ))
}

async fn switched_event(
    connection: &mut PgConnection,
    from: Option<&str>,
    to: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, previous_member_id, kind)
         VALUES ($1, $2, $3, 'example_role_switched')",
    )
    .bind(WORKSPACE)
    .bind(to)
    .bind(from)
    .execute(connection)
    .await?;
    Ok(())
}
