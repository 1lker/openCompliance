//! An AI assistant reading the workspace through the MCP server. The MCP route proves the
//! member's AI assistant token, then calls the workspace's own read routes inside
//! [`Assistant::reading`]. While it does, the guard takes the token's member in place of a
//! session: the same routes, the same role checks and the same narrowing apply, so the assistant
//! reads exactly what the member reads in the browser. Every route that changes state refuses it
//! with `route_guard::WRONG_ROLE`, so it changes nothing.

use std::future::Future;

use sqlx::PgConnection;

use super::Member;
use crate::{
    AppError,
    api_tokens::{ApiToken, Scope},
    errors, route_guard,
};

/// The member an AI assistant token reads as. Made only from a token that proved itself and
/// holds the AI assistant scope alone.
#[derive(Clone, Debug)]
pub struct Assistant {
    workspace_id: String,
    member_id: String,
}

tokio::task_local! {
    static ASSISTANT: Assistant;
}

impl Assistant {
    /// The member `token` reads as, when it is an AI assistant token.
    pub fn for_token(token: &ApiToken) -> Option<Self> {
        (token.scopes == [Scope::AiAssistant]).then(|| Self {
            workspace_id: token.workspace_id.clone(),
            member_id: token.created_by_member_id.clone(),
        })
    }

    /// Runs `read`, in which the guard admits this member to read routes in place of a session.
    pub async fn reading<F: Future>(self, read: F) -> F::Output {
        ASSISTANT.scope(self, read).await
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

/// Refuses an assistant on a route that changes state.
pub(super) fn refuse_write(write: bool) -> Result<(), AppError> {
    if write && current().is_some() {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

/// The assistant's member as a session would read them, holding the membership row until the
/// transaction ends. A member who left the workspace reads as no member; `session_member` refuses
/// a reviewer whose audit access has ended, as it refuses their session.
pub(super) async fn member(
    connection: &mut PgConnection,
    assistant: &Assistant,
) -> Result<Option<Member>, AppError> {
    sqlx::query_as::<_, Member>(concat!(
        "SELECT m.workspace_id, m.member_id, m.role, m.presets, ",
        crate::profile_display_name_sql!("p"),
        " AS display_name, w.display_name AS workspace_name
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p
           ON p.workspace_id = m.workspace_id AND p.member_id = m.member_id
         JOIN workspaces w ON w.id = m.workspace_id
         WHERE m.workspace_id = $1 AND m.member_id = $2
         FOR SHARE OF m"
    ))
    .bind(&assistant.workspace_id)
    .bind(&assistant.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}
