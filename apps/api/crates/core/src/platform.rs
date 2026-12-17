//! A platform credential is independent of both workspace tokens and browser sessions.
use axum::{
    extract::{ConnectInfo, Request},
    http::{HeaderValue, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sqlx::PgConnection;
use std::net::SocketAddr;

use crate::{
    AppError, AppState, ErrorCode, api_tokens, errors,
    signin_throttle::{PeerAddr, Settings, SignInThrottle},
};

#[derive(Clone)]
pub struct Platform {
    digest: Vec<u8>,
    throttle: SignInThrottle,
}

impl Platform {
    pub fn new(key: &str, settings: Settings) -> Self {
        Self {
            digest: api_tokens::digest(key),
            throttle: SignInThrottle::new(settings),
        }
    }

    fn authorize(&self, request: &Request) -> Result<(), AppError> {
        let peer = PeerAddr(
            request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|addr| addr.0),
        );
        let headers = request.headers();
        self.throttle
            .admit_platform(self.throttle.source_ip(peer, headers))?;
        let mut authorization = headers.get_all(header::AUTHORIZATION).iter();
        if headers.contains_key(header::COOKIE)
            || headers.contains_key(header::ORIGIN)
            || !authorization
                .next()
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .is_some_and(|value| api_tokens::proves(value, &self.digest))
            || authorization.next().is_some()
        {
            return Err(errors::unauthorized(ErrorCode::ApiTokenRequired));
        }
        Ok(())
    }
}

/// Only the guard can construct this proof. The log entry precedes input extraction.
#[derive(Clone)]
pub struct Call(i64);
impl Call {
    pub fn id(&self) -> i64 {
        self.0
    }
}

pub(crate) async fn enforce(operation: &'static str, mut request: Request, next: Next) -> Response {
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        return errors::not_found().into_response();
    };
    let Some(platform) = state
        .access
        .platform
        .as_ref()
        .filter(|_| state.access.multi_workspace)
    else {
        return errors::not_found().into_response();
    };
    let auth = platform.authorize(&request);
    let target = request
        .uri()
        .path()
        .split_once("/workspaces/")
        .and_then(|(_, rest)| rest.split('/').next())
        .filter(|s| crate::valid_id(s))
        .map(str::to_owned);
    tracing::info!(operation, authorized = auth.is_ok(), "Platform request");
    let id = match sqlx::query_scalar::<_, i64>(
        "INSERT INTO platform_calls(operation,authorized,target) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(operation)
    .bind(auth.is_ok())
    .bind(target.as_deref().filter(|_| auth.is_ok()))
    .fetch_one(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(error) => return errors::database_unavailable(error).into_response(),
    };
    let authorized = auth.is_ok();
    let mut response = match auth {
        Err(error) => error.into_response(),
        Ok(()) => {
            request.extensions_mut().insert(Call(id));
            next.run(request).await
        }
    };
    let status = response.status();
    if sqlx::query("UPDATE platform_calls SET status=$2 WHERE id=$1")
        .bind(id)
        .bind(i32::from(status.as_u16()))
        .execute(&state.pool)
        .await
        .is_err()
    {
        tracing::error!(id, "Platform outcome could not be recorded");
    }
    if authorized
        && !status.is_success()
        && let Some(target) = target
    {
        let result = sqlx::query(
            "INSERT INTO access_events(workspace_id,member_id,kind)
            SELECT id,'system','platform_request_refused' FROM workspaces
            WHERE id=$1 AND id NOT IN ('demo','approval-example')",
        )
        .bind(target)
        .execute(&state.pool)
        .await;
        if result.is_err() {
            tracing::error!(id, "Platform refusal could not be recorded");
        }
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Shared through commit in sign-in and write transactions. A suspension waits for already
/// admitted work and a competing transaction rechecks the row after the wait.
pub async fn require_active(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM workspace_lifecycle
        WHERE workspace_id=$1 AND suspended_at IS NULL FOR SHARE",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| errors::unauthorized(ErrorCode::SignInRequired))?;
    Ok(())
}
