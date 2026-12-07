//! Operators see the workspace's handoff signing keys and rotate the active one.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::signing::{self, RotateError, SigningKey, SigningSecret};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::PAGE_SIZE,
    errors::{self, conflict, invalid},
    members::types::OperatorRequest,
    page_cursor::{AfterQuery, after_cursor},
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SigningKeys {
    access: Member,
    /// Whether this server has the secret that protects signing keys. Without it no package can be exported.
    configured: bool,
    /// The active key first, then retired keys, newest first.
    keys: Vec<SigningKey>,
    #[schema(required = true)]
    next_after: Option<String>,
}

/// One page of keys and the cursor of the next.
async fn page(
    connection: &mut PgConnection,
    workspace: &str,
    after: Option<i64>,
) -> Result<(Vec<SigningKey>, Option<String>), AppError> {
    let mut keys = signing::list(connection, workspace, after, PAGE_SIZE as i64 + 1)
        .await
        .map_err(errors::database_unavailable)?;
    let next_after = if keys.len() > PAGE_SIZE {
        keys.truncate(PAGE_SIZE);
        keys.last().map(|key| key.id.clone())
    } else {
        None
    };
    Ok((keys, next_after))
}

pub(crate) fn not_configured() -> AppError {
    conflict(ErrorCode::HandoffSigningNotConfigured)
}

fn rotate_failure(error: RotateError) -> AppError {
    match error {
        RotateError::InputDatabase(error) => errors::database_input(error),
        RotateError::Database(error) => errors::database_unavailable(error),
        RotateError::Unavailable => AppError::internal(ErrorCode::HandoffSigningUnavailable),
    }
}

pub(crate) fn active_failure(error: RotateError) -> AppError {
    match error {
        RotateError::InputDatabase(error) | RotateError::Database(error) => {
            errors::database_unavailable(error)
        }
        RotateError::Unavailable => AppError::internal(ErrorCode::HandoffSigningUnavailable),
    }
}

#[utoipa::path(
    get, path = "/api/handoff-signing-keys", operation_id = "listHandoffSigningKeys",
    params(("after" = Option<String>, Query, description = "nextAfter of the previous page")),
    responses(
        (status = 200, description = "The workspace's handoff signing keys with their fingerprints and active dates; never a private key", body = SigningKeys),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "Keys unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    secret: Option<Extension<Arc<SigningSecret>>>,
    cursor: Result<Query<AfterQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<SigningKeys>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let after = after_cursor(cursor)?
        .map(|after| after.parse::<i64>().map_err(|_| invalid()))
        .transpose()?;
    let (keys, next_after) = page(&mut tx, &member.workspace_id, after).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SigningKeys {
        access: member,
        configured: secret.is_some(),
        keys,
        next_after,
    }))
}

#[utoipa::path(
    post, path = "/api/handoff-signing-keys/rotate", operation_id = "rotateHandoffSigningKey",
    request_body = OperatorRequest,
    responses(
        (status = 200, description = "A new key signs from now on; the previous key is retired and still listed, so packages it signed still verify. Activity records the rotation. Repeating a request ID returns the keys without rotating again.", body = SigningKeys),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access, the request origin or the session binding was refused", body = ApiError),
        (status = 404, description = "Unavailable in this scope", body = ApiError),
        (status = 409, description = "Signing is not set up on this server", body = ApiError),
        (status = 500, description = "The key could not be rotated", body = ApiError)
    )
)]
pub async fn rotate(
    State(state): State<AppState>,
    secret: Option<Extension<Arc<SigningSecret>>>,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<Json<SigningKeys>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(request) = payload.map_err(|_| invalid())?;
    let request_id = request.check(&member)?;
    let Some(Extension(secret)) = secret else {
        return Err(not_configured());
    };
    let replayed = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM handoff_signing_keys
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !replayed {
        signing::rotate(&mut tx, &secret, &member, &request_id)
            .await
            .map_err(rotate_failure)?;
    }
    let (keys, next_after) = page(&mut tx, &member.workspace_id, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SigningKeys {
        access: member,
        configured: true,
        keys,
        next_after,
    }))
}
