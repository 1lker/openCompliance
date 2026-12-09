//! Request-ID replay for member writes, as the other workspace writers do it: the same ID
//! with the same request returns the current state of the member, and the same ID with a
//! different request is refused. Callers hold the workspace lock, so a lookup and the insert
//! that follows it cannot interleave with another write.

use open_compliance_core::canonical_json::canonical_sha256_prefixed;
use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;

use super::types::MemberError;
use crate::{
    access::{Member, Role},
    capabilities::Preset,
};

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Request<'a> {
    Add {
        member_id: &'a str,
        display_name: &'a str,
        contact_email: Option<&'a str>,
        role: Role,
        #[serde(skip_serializing_if = "<[_]>::is_empty")]
        presets: &'a [Preset],
        oidc_subject: Option<&'a str>,
    },
    IssueCode {
        member_id: &'a str,
    },
    ChangeRole {
        member_id: &'a str,
        role: Role,
        #[serde(skip_serializing_if = "<[_]>::is_empty")]
        presets: &'a [Preset],
    },
    Deactivate {
        member_id: &'a str,
    },
}

/// True when this actor already made exactly this request under `request_id`.
pub async fn is_replay(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
    request: &Request<'_>,
) -> Result<bool, MemberError> {
    let saved: Option<Value> = sqlx::query_scalar(
        "SELECT request FROM workspace_member_requests
         WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await?;
    match saved {
        None => Ok(false),
        Some(saved) => {
            let incoming = request_value(request)?;
            let matched = if saved.get("redacted") == Some(&Value::Bool(true)) {
                saved
                    .get("request_digest")
                    .and_then(Value::as_str)
                    .is_some_and(|digest| digest == canonical_sha256_prefixed(&incoming))
            } else {
                saved == incoming
            };
            if matched {
                Ok(true)
            } else {
                Err(MemberError::RequestReused)
            }
        }
    }
}

/// Remembers a request in the transaction that carried it out.
pub async fn record(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
    request: &Request<'_>,
) -> Result<(), MemberError> {
    sqlx::query(
        "INSERT INTO workspace_member_requests (workspace_id, actor_member_id, request_id, request)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .bind(request_value(request)?)
    .execute(connection)
    .await
    .map_err(MemberError::InputDatabase)?;
    Ok(())
}

fn request_value(request: &Request<'_>) -> Result<Value, sqlx::Error> {
    serde_json::to_value(request).map_err(|error| sqlx::Error::Encode(Box::new(error)))
}
