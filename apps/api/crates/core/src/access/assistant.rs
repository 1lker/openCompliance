//! An AI assistant reading, and when its member allowed it changing, the workspace through the
//! MCP server. The MCP route proves the member's AI assistant token, then calls the workspace's
//! own routes inside [`Assistant::reading`] or [`Assistant::changing`]. While it does, the guard
//! takes the token's member in place of a session: the same routes, the same role checks and the
//! same narrowing apply, so the assistant reads and changes exactly what the member may in the
//! browser. Every route that changes state refuses it with `route_guard::WRONG_ROLE` unless it is
//! changing: a call of one of the MCP server's tools that change the workspace, with a token
//! whose member allowed changes. The guard records the call of such a tool in the route's own
//! transaction (`mark_change`), so the call and the change commit together or not at all.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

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
    allows_record_changes: bool,
    allows_extended_records: bool,
    /// The tool whose call changes the workspace, when the token allows it.
    changing: Option<&'static str>,
    receipt: Option<Arc<Receipt>>,
}

#[derive(Debug)]
pub struct Receipt {
    key_digest: String,
    request_digest: String,
    replayed: AtomicBool,
}

impl Receipt {
    pub fn replayed(&self) -> bool {
        self.replayed.load(Ordering::Relaxed)
    }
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
            member_id: token.actor_id.clone(),
            token_id: token.id,
            allows_changes,
            allows_record_changes: token.allows_record_changes,
            allows_extended_records: token.allows_extended_records,
            changing: None,
            receipt: None,
        })
    }

    /// Attach a retry identity to this call only. The key is already scoped to
    /// the token and tool. Bind it to the resolved path and validated request.
    pub fn protect_retry(
        &mut self,
        key_digest: String,
        path: &str,
        body: &serde_json::Value,
    ) -> Arc<Receipt> {
        let request_digest =
            crate::canonical_json::sha256_hex(format!("{path}\n{body}").as_bytes());
        let receipt = Arc::new(Receipt {
            key_digest,
            request_digest,
            replayed: AtomicBool::new(false),
        });
        self.receipt = Some(receipt.clone());
        receipt
    }

    /// Personal fields require the explicit extended grant, including on reads.
    pub fn extended(&self) -> bool {
        self.allows_changes && self.allows_record_changes && self.allows_extended_records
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

/// Browser and extended assistant calls still require the route's own role
/// checks. Delegated REST reads never gain the assistant's contact grant.
pub fn withhold_contacts() -> bool {
    api_tokens::delegated()
        || ASSISTANT
            .try_with(|assistant| !assistant.extended())
            .unwrap_or(false)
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
/// longer allows changes, so a revocation cannot commit between this check and the change.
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
    if member.is_none() || assistant.changing.is_none() {
        return Ok(member);
    }
    // A member can have lost the ability to delegate writes since tools/list.
    if !member
        .as_ref()
        .is_some_and(|m| route_guard::COMMENTERS.admits(m))
    {
        return Err(route_guard::wrong_role_error());
    }
    let current = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM api_tokens
         WHERE workspace_id = $1 AND id = $2 AND created_by_member_id = $3
           AND revoked_at IS NULL AND expires_at > statement_timestamp()
           AND $4 = ANY (scopes) AND (NOT $5 OR allows_record_changes)
           AND (NOT $6 OR allows_extended_records)
         FOR SHARE",
    )
    .bind(&assistant.workspace_id)
    .bind(assistant.token_id)
    .bind(&assistant.member_id)
    .bind(api_tokens::Scope::AiAssistantWrite.as_str())
    .bind(assistant.allows_record_changes)
    .bind(assistant.allows_extended_records)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .is_some();
    Ok(member.filter(|_| current))
}

/// Records an assistant's change in the route's own transaction, once `member` has held the
/// token's row in it and found the token current. The call is recorded under the token as a read
/// naming the tool, and the transaction is marked with the token, the tool and that record. Every
/// Activity event the transaction then records names the token and the tool, and the first one
/// takes the record's place (`access_events_mark_ai_assistant_change`). So a change the route
/// records is recorded once, as the assistant's; a call that changes nothing, such as resolving a
/// thread already resolved, stays recorded as a read; and either commits with the route's
/// transaction, or neither does.
pub(super) async fn mark_change(connection: &mut PgConnection) -> Result<(), AppError> {
    let Some(assistant) = current() else {
        return Ok(());
    };
    let Some(tool) = assistant.changing else {
        return Ok(());
    };
    if let Some(receipt) = &assistant.receipt {
        // Reclaim an expired key atomically, even before the hourly cleanup.
        // A live conflict locks the receipt through the digest check. A failed
        // mutation rolls back its reservation, including any expiry refresh.
        let inserted = sqlx::query(
            "INSERT INTO ai_assistant_write_receipts
                (workspace_id, api_token_id, key_digest, request_digest)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, api_token_id, key_digest) DO UPDATE
             SET request_digest = EXCLUDED.request_digest, expires_at = EXCLUDED.expires_at
             WHERE ai_assistant_write_receipts.expires_at <= statement_timestamp()",
        )
        .bind(&assistant.workspace_id)
        .bind(assistant.token_id)
        .bind(&receipt.key_digest)
        .bind(&receipt.request_digest)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if inserted.rows_affected() == 0 {
            let saved: String = sqlx::query_scalar(
                "SELECT request_digest FROM ai_assistant_write_receipts
                 WHERE workspace_id=$1 AND api_token_id=$2 AND key_digest=$3",
            )
            .bind(&assistant.workspace_id)
            .bind(assistant.token_id)
            .bind(&receipt.key_digest)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            receipt
                .replayed
                .store(saved == receipt.request_digest, Ordering::Relaxed);
            return Err(errors::conflict(crate::ErrorCode::IdempotencyKeyReused));
        }
    }
    sqlx::query(
        "WITH call AS (
             INSERT INTO access_events
                 (workspace_id, member_id, kind, api_token_id, ai_assistant_tool)
             VALUES ($1, $2, 'ai_assistant_read', $3, $4)
             RETURNING id, api_token_id, ai_assistant_tool
         )
         SELECT set_config('app.ai_assistant_call', id::text, true),
                set_config('app.ai_assistant_token', api_token_id::text, true),
                set_config('app.ai_assistant_tool', ai_assistant_tool, true)
         FROM call",
    )
    .bind(&assistant.workspace_id)
    .bind(&assistant.member_id)
    .bind(assistant.token_id)
    .bind(tool)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}
