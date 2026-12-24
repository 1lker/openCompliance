//! AI assistant access: a member connects an AI assistant (Claude, ChatGPT, Cursor) to the
//! workspace through its MCP server. A workspace administrator turns the server on and off; it
//! starts off. Each member creates their own AI assistant tokens, which read as that member: the
//! assistant sees what the member sees in the browser. A token changes nothing unless its member
//! allowed changes when making it; then it may also call the tools that change the workspace,
//! as the member. Every tool call is recorded in Activity under the token's name.

mod catalog;
pub mod mcp;
pub mod oauth;
mod tools;
mod write_tools;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use open_compliance_core::route_guard::Requirement;

    /// Each tool that changes the workspace: its name, the route under `/api` it calls,
    /// and whom it says that route admits, for the check that the route is registered so.
    pub fn write_tool_routes()
    -> impl Iterator<Item = (&'static str, &'static str, axum::http::Method, Requirement)> {
        super::write_tools::all().map(|tool| {
            (
                tool.name,
                tool.path,
                if tool.put {
                    axum::http::Method::PUT
                } else {
                    axum::http::Method::POST
                },
                if tool.direct_only() {
                    Requirement::DirectMembers(*tool.admits)
                } else {
                    Requirement::Members(*tool.admits)
                },
            )
        })
    }
}

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use open_compliance_core::api_tokens::{self, Scope, Settings};

use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    api_tokens::{
        ApiTokenRow, ExpiryAt, ExpiryChoice, StoredRow, expiry_choice, record, row, row_statement,
        settings, token_id,
    },
    errors, limits,
    people::{PersonRef, person_json},
    valid_id, validation,
};

/// Where the MCP server answers, under the deployment's own address.
pub const SERVER_PATH: &str = "/api/v1/mcp";
/// The most AI assistant tokens of one member the settings list.
const TOKENS_LISTED: i64 = 50;
/// The most active (not revoked, not expired) AI assistant tokens one member may hold. It stays
/// below [`TOKENS_LISTED`], and the list puts active tokens first, so every token that still works
/// is always listed and can be revoked.
pub const MAX_ACTIVE_TOKENS: i64 = 20;
const _: () = assert!(MAX_ACTIVE_TOKENS < TOKENS_LISTED);

/// AI assistant access as a member sees it in Settings.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiAssistantAccess {
    access: Member,
    /// Whether the workspace's MCP server answers. It starts off.
    enabled: bool,
    /// Who last turned it on or off; null until someone has.
    #[schema(required = true)]
    changed_by: Option<PersonRef>,
    #[schema(required = true)]
    changed_at: Option<DateTime<Utc>>,
    /// The MCP server's path on this deployment, to join to the address the browser uses.
    server_path: &'static str,
    /// The member's own AI assistant tokens: every active one first, newest first, then the newest
    /// expired and revoked ones.
    tokens: Vec<ApiTokenRow>,
    expiry: ExpiryChoice,
    /// How many requests one token may make in a minute before it is refused with 429.
    requests_per_minute: i32,
    /// Whether the member's role may use at least one of the MCP server's tools that change the
    /// workspace, and so may allow a connection to make changes.
    may_allow_changes: bool,
}

#[derive(sqlx::FromRow)]
struct Switch {
    enabled: bool,
    #[sqlx(json(nullable))]
    changed_by: Option<PersonRef>,
    changed_at: Option<DateTime<Utc>>,
}

async fn switch(connection: &mut PgConnection, workspace: &str) -> Result<Switch, sqlx::Error> {
    Ok(sqlx::query_as::<_, Switch>(sqlx::AssertSqlSafe(format!(
        "SELECT enabled, {changed_by} AS changed_by, changed_at
         FROM workspace_ai_assistant_access a WHERE workspace_id = $1",
        changed_by = person_json("a.workspace_id", "a.changed_by_member_id"),
    )))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .unwrap_or(Switch {
        enabled: false,
        changed_by: None,
        changed_at: None,
    }))
}

/// Whether the workspace's MCP server answers.
pub(crate) async fn enabled(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT enabled FROM workspace_ai_assistant_access WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .unwrap_or(false))
}

/// SQL filter: the member `$2`'s own AI assistant tokens, read-only or allowed to change.
const OWN_TOKENS: &str = "AND t.created_by_member_id = $2
     AND t.scopes IN (ARRAY['ai_assistant']::text[], ARRAY['ai_assistant', 'ai_assistant_write']::text[])";

/// The scopes of a new AI assistant token: the AI assistant scope, and the write grant when its
/// member allowed changes.
pub(crate) fn token_scopes(allows_changes: bool) -> Vec<&'static str> {
    let mut scopes = vec![Scope::AiAssistant.as_str()];
    if allows_changes {
        scopes.push(Scope::AiAssistantWrite.as_str());
    }
    scopes
}

async fn view(
    connection: &mut PgConnection,
    member: Member,
    settings: Settings,
) -> Result<AiAssistantAccess, sqlx::Error> {
    let switch = switch(connection, &member.workspace_id).await?;
    let tokens = sqlx::query_as::<_, StoredRow>(sqlx::AssertSqlSafe(
        &(row_statement(&format!(
            "{OWN_TOKENS}
             ORDER BY (t.revoked_at IS NULL AND t.expires_at > statement_timestamp()) DESC, t.id DESC
             LIMIT $3"
        )))[..],
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(TOKENS_LISTED)
    .fetch_all(&mut *connection)
    .await?
    .into_iter()
    .map(ApiTokenRow::from)
    .collect();
    let expiry = expiry_choice(connection, &member.workspace_id, settings)
        .await?
        .choice;
    let may_allow_changes = write_tools::may_change(&member);
    Ok(AiAssistantAccess {
        access: member,
        enabled: switch.enabled,
        changed_by: switch.changed_by,
        changed_at: switch.changed_at,
        server_path: SERVER_PATH,
        tokens,
        expiry,
        requests_per_minute: settings.requests_per_minute,
        may_allow_changes,
    })
}

#[utoipa::path(
    get, path = "/api/ai-assistant", operation_id = "readAiAssistantAccess",
    responses(
        (status = 200, description = "Whether the workspace's MCP server is on, its path, and the member's own AI assistant tokens without their values", body = AiAssistantAccess),
        (status = 404, description = "AI assistant access is unavailable in this mode", body = crate::ApiError),
        (status = 500, description = "AI assistant access could not be read", body = crate::ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
) -> Result<Json<AiAssistantAccess>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let view = view(&mut tx, member, settings(extension))
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetAiAssistantAccess {
    /// Turns the workspace's MCP server on or off. Off, it refuses every call; the tokens stay
    /// and work again once it is back on.
    enabled: bool,
}

#[utoipa::path(
    put, path = "/api/ai-assistant", operation_id = "setAiAssistantAccess",
    request_body = SetAiAssistantAccess,
    responses(
        (status = 200, description = "The MCP server is on or off as asked. A change is recorded in Activity; asking for the current state changes nothing", body = AiAssistantAccess),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 403, description = "Request origin is not allowed", body = crate::ApiError),
        (status = 404, description = "AI assistant access is unavailable in this mode", body = crate::ApiError),
        (status = 500, description = "AI assistant access could not be changed", body = crate::ApiError)
    )
)]
pub async fn set(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
    payload: Result<Json<SetAiAssistantAccess>, JsonRejection>,
) -> Result<Json<AiAssistantAccess>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let changed = sqlx::query_scalar::<_, bool>(
        "INSERT INTO workspace_ai_assistant_access (workspace_id, enabled, changed_by_member_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO UPDATE
             SET enabled = EXCLUDED.enabled, changed_by_member_id = EXCLUDED.changed_by_member_id,
                 changed_at = statement_timestamp()
             WHERE workspace_ai_assistant_access.enabled <> EXCLUDED.enabled
         RETURNING true",
    )
    .bind(&actor.workspace_id)
    .bind(input.enabled)
    .bind(&actor.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .is_some();
    if changed {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind) VALUES ($1, $2, $3)",
        )
        .bind(&actor.workspace_id)
        .bind(&actor.member_id)
        .bind(if input.enabled {
            "ai_assistant_access_on"
        } else {
            "ai_assistant_access_off"
        })
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let view = view(&mut tx, actor, settings(extension))
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAiAssistantToken {
    request_id: String,
    /// Which assistant the token is for, as the member will recognise it in Activity.
    name: String,
    /// The UTC date the token stops working, from its start: after today, and no later than the
    /// deployment allows.
    expires_on: NaiveDate,
    /// Whether the assistant may also call the MCP server's tools that change the workspace, as
    /// the member and only where the member's role may. False unless set: the token only reads.
    /// Refused as an invalid request when the member's role may make no change through them (a
    /// reviewer's or a tester's).
    #[serde(default)]
    allow_changes: bool,
    /// Also allow record creation, edits and status changes. Requires allowChanges and fresh consent.
    #[serde(default)]
    allow_record_changes: bool,
    /// Include the additional registers. Requires allowRecordChanges and fresh consent.
    #[serde(default)]
    allow_extended_records: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedAiAssistantToken {
    access: Member,
    token: ApiTokenRow,
    /// The token's value, present once. Repeating the request ID with the same request replaces it
    /// with a new value while the token has never been used and is not revoked; after that, it is
    /// null and the value cannot be shown again.
    #[schema(required = true)]
    value: Option<String>,
}

#[utoipa::path(
    post, path = "/api/ai-assistant/tokens", operation_id = "createAiAssistantToken",
    request_body = CreateAiAssistantToken,
    responses(
        (status = 200, description = "Token created for the signed-in member: it reads the workspace through the MCP server as that member, and changes nothing unless allowChanges was set. Its value is in this response once. Recorded in Activity. Repeating the request ID with the same request returns the token; while it has never been used and is not revoked its value is replaced by a new one, and after that no value is returned", body = CreatedAiAssistantToken),
        (status = 400, description = "Invalid name, request ID or expiry: the expiry must be after today. Or allowChanges from a member whose role may make no change through the MCP server", body = crate::ApiError),
        (status = 403, description = "Request origin is not allowed", body = crate::ApiError),
        (status = 404, description = "AI assistant access is unavailable in this mode", body = crate::ApiError),
        (status = 409, description = "The workspace's MCP server is off (ai_assistant_access_off), the member already holds the most active AI assistant tokens (ai_assistant_token_limit: revoke one first), or the request ID was used for a different request", body = crate::ApiError),
        (status = 422, description = "The expiry is later than the deployment allows", body = crate::ApiError),
        (status = 500, description = "The token could not be created", body = crate::ApiError)
    )
)]
pub async fn create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
    payload: Result<Json<CreateAiAssistantToken>, JsonRejection>,
) -> Result<Json<CreatedAiAssistantToken>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if !valid_id(&input.request_id) {
        return Err(errors::invalid());
    }
    let name =
        validation::single_line_text(&input.name, limits::TITLE_MAX).ok_or_else(errors::invalid)?;
    if (input.allow_extended_records && !input.allow_record_changes)
        || (input.allow_record_changes && !input.allow_changes)
        || (input.allow_changes && !write_tools::may_change(&actor))
    {
        return Err(errors::invalid());
    }
    let ExpiryAt { at, choice: expiry } =
        expiry_choice(&mut tx, &actor.workspace_id, settings(extension))
            .await
            .map_err(errors::database_unavailable)?;
    if input.expires_on < expiry.earliest_expires_on {
        return Err(errors::invalid_code(ErrorCode::InvalidExpiry));
    }
    if input.expires_on > expiry.latest_expires_on {
        return Err(errors::unprocessable(ErrorCode::ExpiryTooLate));
    }
    if !enabled(&mut tx, &actor.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::AiAssistantAccessOff));
    }
    let scopes = token_scopes(input.allow_changes);
    let earlier = sqlx::query_as::<_, (i64, bool, bool)>(
        "SELECT t.id,
                t.name = $4 AND t.scopes = $5::text[] AND t.allows_record_changes = $7 AND t.allows_extended_records = $8
                    AND t.expires_at = ($6::date)::timestamp AT TIME ZONE 'UTC',
                t.last_used_at IS NULL AND t.revoked_at IS NULL
         FROM api_tokens t
         WHERE t.workspace_id = $1 AND t.created_by_member_id = $2 AND t.request_id = $3
         FOR UPDATE OF t",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&name)
    .bind(&scopes[..])
    .bind(input.expires_on)
    .bind(input.allow_record_changes)
    .bind(input.allow_extended_records)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (id, value) = match earlier {
        Some((_, false, _)) => return Err(errors::conflict(ErrorCode::RequestIdReused)),
        Some((id, true, true)) => {
            let minted = api_tokens::mint()?;
            sqlx::query(
                "UPDATE api_tokens SET public_id = $3, secret_digest = $4
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&actor.workspace_id)
            .bind(id)
            .bind(&minted.public_id)
            .bind(&minted.secret_digest)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            (id, Some(minted.value))
        }
        Some((id, true, false)) => (id, None),
        None => {
            // The guard locked the workspace row, so creates run one at a time; count what still works.
            let active = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM api_tokens t
                 WHERE t.workspace_id = $1 {OWN_TOKENS}
                   AND t.revoked_at IS NULL AND t.expires_at > statement_timestamp()"
            )))
            .bind(&actor.workspace_id)
            .bind(&actor.member_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if active >= MAX_ACTIVE_TOKENS {
                return Err(errors::conflict(ErrorCode::AiAssistantTokenLimit));
            }
            let minted = api_tokens::mint()?;
            let id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                         created_by_member_id, expires_at, request_id, created_at, allows_record_changes, allows_extended_records)
                 VALUES ($1, $2, $3, $4, $5::text[], $6, ($7::date)::timestamp AT TIME ZONE 'UTC', $8,
                         $9, $10, $11)
                 RETURNING id",
            )
            .bind(&actor.workspace_id)
            .bind(&minted.public_id)
            .bind(&minted.secret_digest)
            .bind(&name)
            .bind(&scopes[..])
            .bind(&actor.member_id)
            .bind(input.expires_on)
            .bind(&input.request_id)
            .bind(at)
            .bind(input.allow_record_changes)
            .bind(input.allow_extended_records)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            record(&mut tx, &actor, id, "api_token_created")
                .await
                .map_err(errors::database_unavailable)?;
            (id, Some(minted.value))
        }
    };
    let token = row(&mut tx, &actor.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(CreatedAiAssistantToken {
        access: actor,
        token,
        value,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevokedAiAssistantToken {
    access: Member,
    token: ApiTokenRow,
}

#[utoipa::path(
    post, path = "/api/ai-assistant/tokens/{token_id}/revoke", operation_id = "revokeAiAssistantToken",
    params(("token_id" = String, Path, description = "One of the signed-in member's own AI assistant tokens")),
    responses(
        (status = 200, description = "The token is revoked: every later call with it is refused with 401. Recorded in Activity. Revoking a revoked token changes nothing", body = RevokedAiAssistantToken),
        (status = 403, description = "Request origin is not allowed", body = crate::ApiError),
        (status = 404, description = "No such AI assistant token of the member's", body = crate::ApiError),
        (status = 500, description = "The token could not be revoked", body = crate::ApiError)
    )
)]
pub async fn revoke_token(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RevokedAiAssistantToken>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let id = token_id(&id)?;
    let own = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT t.revoked_at IS NULL FROM api_tokens t
         WHERE t.workspace_id = $1 {OWN_TOKENS} AND t.id = $3
         FOR UPDATE OF t"
    )))
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if own {
        sqlx::query(
            "UPDATE api_tokens SET revoked_at = statement_timestamp(), revoked_by_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&actor.workspace_id)
        .bind(id)
        .bind(&actor.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        record(&mut tx, &actor, id, "api_token_revoked")
            .await
            .map_err(errors::database_unavailable)?;
    }
    let token = row(&mut tx, &actor.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RevokedAiAssistantToken {
        access: actor,
        token,
    }))
}
