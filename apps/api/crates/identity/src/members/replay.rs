//! Request-ID replay for member writes, as the other workspace writers do it: the same ID
//! with the same request returns the current state of the member, and the same ID with a
//! different request is refused. Callers hold the workspace lock, so a lookup and the insert
//! that follows it cannot interleave with another write.

use open_compliance_core::canonical_json::canonical_sha256_prefixed;
use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;

use super::types::{MemberError, ValidAdd};
use crate::{
    access::{Member, Role},
    capabilities::Preset,
};

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Request<'a> {
    ScimMapping {
        group_id: i64,
        preset: Option<Preset>,
    },
    CustomRole {
        change: &'a crate::roles::CustomRoleChange,
    },
    Add {
        member_id: &'a str,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        generated_member_id: bool,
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
    ChangeEmail {
        member_id: &'a str,
        contact_email: &'a str,
    },
    Deactivate {
        member_id: &'a str,
    },
}

async fn fetch_saved(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
) -> Result<Option<Value>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT request FROM workspace_member_requests
         WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
}

fn matches_saved(saved: &Value, request: &Request<'_>) -> Result<bool, sqlx::Error> {
    let incoming = request_value(request)?;
    Ok(if saved.get("redacted") == Some(&Value::Bool(true)) {
        saved
            .get("request_digest")
            .and_then(Value::as_str)
            .is_some_and(|digest| digest == canonical_sha256_prefixed(&incoming))
    } else {
        *saved == incoming
    })
}

/// True when this actor already made exactly this request under `request_id`.
pub async fn is_replay(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
    request: &Request<'_>,
) -> Result<bool, MemberError> {
    match fetch_saved(connection, actor, request_id).await? {
        None => Ok(false),
        Some(saved) => {
            if matches_saved(&saved, request)? {
                Ok(true)
            } else {
                Err(MemberError::RequestReused)
            }
        }
    }
}

/// Checks whether `request_id` already recorded an `add` request for this actor.
/// Returns `Ok(Some(member_id))` on an exact replay (carrying the resolved member ID, whether
/// explicit or server-generated), `Ok(None)` when `request_id` is unused, or
/// `Err(MemberError::RequestReused)` when `request_id` belongs to a different request.
pub async fn replayed_add(
    connection: &mut PgConnection,
    actor: &Member,
    valid: &ValidAdd,
) -> Result<Option<String>, MemberError> {
    let Some(saved) = fetch_saved(connection, actor, &valid.request_id).await? else {
        return Ok(None);
    };
    let (member_id, generated_member_id) = match valid.new_member_id.as_deref() {
        Some(id) => (id, false),
        None => match saved.get("member_id").and_then(Value::as_str) {
            Some(id) => (id, true),
            None => return Err(MemberError::RequestReused),
        },
    };
    let request = Request::Add {
        member_id,
        generated_member_id,
        display_name: &valid.display_name,
        contact_email: valid.contact_email.as_deref(),
        role: valid.role,
        presets: &valid.presets,
        oidc_subject: valid.oidc_subject.as_deref(),
    };
    if matches_saved(&saved, &request)? {
        Ok(Some(member_id.to_owned()))
    } else {
        Err(MemberError::RequestReused)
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
