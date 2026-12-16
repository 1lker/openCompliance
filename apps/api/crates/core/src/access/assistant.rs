//! An AI assistant reading, and when its member allowed it changing, the workspace through the
//! MCP server. The MCP route proves the member's AI assistant token, then calls the workspace's
//! own routes inside [`Assistant::reading`] or [`Assistant::changing`]. While it does, the guard
//! takes the token's member in place of a session: the same routes, the same role checks and the
//! same narrowing apply, so the assistant reads and changes exactly what the member may in the
//! browser. Every route that changes state refuses it with `route_guard::WRONG_ROLE` unless it is
//! changing: a call of one of the MCP server's tools that change the workspace, with a token
//! whose member allowed changes. A change's transaction is marked with the token and the tool, and
//! every Activity event it records names them (`access_events_mark_ai_assistant_change`), so a
//! change is recorded as the assistant's in the same commit, or not made at all.

use std::future::Future;

use sqlx::PgConnection;

use super::Member;
use crate::{
    AppError,
    api_tokens::{self, ApiToken},
    errors, route_guard,
};

/// The member an AI assistant token reads as. Made only from a token that proved itself and
/// holds the AI assistant scope, alone or with the write grant.
#[derive(Clone, Debug)]
pub struct Assistant {
    workspace_id: String,
    member_id: String,
    token_id: i64,
    /// The token holds the write grant: its member allowed it to change the workspace.
    allows_changes: bool,
    /// The tool whose call changes the workspace, when the token allows it.
    changing: Option<&'static str>,
}

tokio::task_local! {
    static ASSISTANT: Assistant;
}

impl Assistant {
    /// The member `token` reads as, when it is an AI assistant token.
    pub fn for_token(token: &ApiToken) -> Option<Self> {
        let allows_changes = api_tokens::ai_assistant_allows_changes(&token.scopes)?;
        Some(Self {
            workspace_id: token.workspace_id.clone(),
            member_id: token.created_by_member_id.clone(),
            token_id: token.id,
            allows_changes,
            changing: None,
        })
    }

    /// Whether the token's member allowed it to change the workspace.
    pub fn allows_changes(&self) -> bool {
        self.allows_changes
    }

    /// Runs `read`, in which the guard admits this member to read routes in place of a session.
    pub async fn reading<F: Future>(mut self, read: F) -> F::Output {
        self.changing = None;
        ASSISTANT.scope(self, read).await
    }

    /// Runs `change`, the call of `tool`, in which the guard also admits this member to routes
    /// that change state, when the token allows changes. Without the grant it runs as `reading`
    /// does, and every route that changes state refuses it.
    pub async fn changing<F: Future>(mut self, tool: &'static str, change: F) -> F::Output {
        self.changing = self.allows_changes.then_some(tool);
        ASSISTANT.scope(self, change).await
    }
}

/// The assistant being served, when the current request is an assistant's read.
pub(super) fn current() -> Option<Assistant> {
    ASSISTANT.try_with(Clone::clone).ok()
}

/// Whether a read is running with an MCP token instead of a browser session.
pub fn is_token_read() -> bool {
    ASSISTANT.try_with(|_| ()).is_ok()
}

/// Refuses an assistant on a route that changes state, unless it is changing.
pub(super) fn refuse_write(write: bool) -> Result<(), AppError> {
    if write && current().is_some_and(|assistant| assistant.changing.is_none()) {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

/// Whether the request is an assistant's change. It carries no session cookie and no browser
/// origin: the MCP server sends it from inside the token's own request.
pub(super) fn is_change() -> bool {
    current().is_some_and(|assistant| assistant.changing.is_some())
}

/// The assistant's member as a session would read them, holding the membership row until the
/// transaction ends. A member who left the workspace reads as no member; `session_member` refuses
/// a reviewer whose audit access has ended, as it refuses their session. For a change it also
/// holds the token's row, and reads as no member once the token is revoked, has expired or no
/// longer allows changes, so a revocation cannot commit between this check and the change. While
/// the token is current it marks the transaction with the token and the tool, and every Activity
/// event the transaction records names them.
pub(super) async fn member(
    connection: &mut PgConnection,
    assistant: &Assistant,
) -> Result<Option<Member>, AppError> {
    let member = sqlx::query_as::<_, Member>(concat!(
        "SELECT m.*, ",
        crate::profile_display_name_sql!("p"),
        " AS display_name, w.display_name AS workspace_name
         FROM effective_workspace_members m
         LEFT JOIN workspace_member_profiles p
           ON p.workspace_id = m.workspace_id AND p.member_id = m.member_id
         JOIN workspaces w ON w.id = m.workspace_id
         WHERE m.workspace_id = $1 AND m.member_id = $2
         FOR SHARE OF m"
    ))
    .bind(&assistant.workspace_id)
    .bind(&assistant.member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let (Some(_), Some(tool)) = (&member, assistant.changing) else {
        return Ok(member);
    };
    let current = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM api_tokens
         WHERE workspace_id = $1 AND id = $2 AND created_by_member_id = $3
           AND revoked_at IS NULL AND expires_at > statement_timestamp()
           AND $4 = ANY (scopes)
         FOR SHARE",
    )
    .bind(&assistant.workspace_id)
    .bind(assistant.token_id)
    .bind(&assistant.member_id)
    .bind(api_tokens::Scope::AiAssistantWrite.as_str())
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .is_some();
    if !current {
        return Ok(None);
    }
    sqlx::query(
        "SELECT set_config('app.ai_assistant_token', $1, true),
                set_config('app.ai_assistant_tool', $2, true)",
    )
    .bind(assistant.token_id.to_string())
    .bind(tool)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(member)
}
