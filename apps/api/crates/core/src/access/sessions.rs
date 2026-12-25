use std::io;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    Role, SESSION_MAX_AGE_SECONDS, digest_token,
    ended::{self, AccessEndedRefusal},
    event, lock_workspace, random_token, unauthorized,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, errors, oidc_store,
    signin_throttle::{self, MemberTarget, PeerAddr, SignInThrottle},
    valid_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignIn {
    code: String,
    /// Optional workspace target for per-member sign-in throttling.
    #[serde(default)]
    #[schema(required = false)]
    workspace_id: Option<String>,
    /// Optional member target for per-member sign-in throttling.
    #[serde(default)]
    #[schema(required = false)]
    member_id: Option<String>,
}

impl SignIn {
    fn explicit_target(&self) -> Result<Option<MemberTarget>, AppError> {
        match (self.workspace_id.as_deref(), self.member_id.as_deref()) {
            (None, None) => Ok(None),
            (Some(workspace_id), Some(member_id))
                if valid_id(workspace_id) && valid_id(member_id) =>
            {
                Ok(Some(MemberTarget {
                    workspace_id: workspace_id.to_owned(),
                    member_id: member_id.to_owned(),
                }))
            }
            _ => Err(errors::invalid()),
        }
    }
}

/// Refuses a reviewer whose audit access has ended, with the explanation, after ending their sessions.
pub(super) async fn refuse_ended_access(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), AppError> {
    match ended::explanation(connection, workspace, member)
        .await
        .map_err(errors::database_unavailable)?
    {
        Some(explanation) => {
            ended::end_sessions(connection, workspace, member)
                .await
                .map_err(errors::database_unavailable)?;
            Err(ended::access_ended_error(explanation))
        }
        None => Ok(()),
    }
}

#[utoipa::path(
    post,
    path = "/api/session",
    request_body = SignIn,
    responses(
        (status = 204, description = "Session cookie issued"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Code is invalid, expired, or already used, or the reviewer's audit access has ended: then the explanation is included and no session starts", body = AccessEndedRefusal),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Access-code sign-in is unavailable in this mode", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "Session could not be created", body = ApiError)
    )
)]
pub async fn sign_in(
    State(state): State<AppState>,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    headers: HeaderMap,
    payload: Result<Json<SignIn>, JsonRejection>,
) -> Result<(StatusCode, HeaderMap), AppError> {
    state.access.require_private_mode()?;
    if state.access.oidc.is_some() {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;

    let throttle = throttle.map(|Extension(throttle)| throttle);
    let source_ip = throttle
        .as_ref()
        .map(|throttle| throttle.source_ip(peer, &headers));
    if let (Some(throttle), Some(source)) = (throttle.as_ref(), source_ip)
        && let Some(retry_after) = throttle.check_source(source)
    {
        return Err(ended::rate_limited_error(retry_after));
    }

    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let explicit_target = payload.explicit_target()?;
    if let (Some(throttle), Some(target)) = (throttle.as_ref(), explicit_target.as_ref())
        && let Some(retry_after) = throttle.check_member(target)
    {
        return Err(ended::rate_limited_error(retry_after));
    }

    let record_failure = |target: Option<&MemberTarget>| {
        throttle
            .as_ref()
            .zip(source_ip)
            .and_then(|(throttle, source)| throttle.record_failure(source, target))
    };

    let Some(code) = digest_token(&payload.code) else {
        if let Some(summary) = record_failure(explicit_target.as_ref()) {
            signin_throttle::record_throttled_event(&state, &summary).await;
        }
        return Err(unauthorized());
    };
    let token = random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let digest = digest_token(&token).expect("Generated token is valid");

    let mut transaction = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !oidc_store::require_preview_policy(&mut transaction)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    // Issuance and revocation lock the membership before the dependent rows. A member's first
    // sign-in also writes the membership row (`first_signed_in_at`, set by the `signed_in`
    // event), so the row is held for that write from the start: two sign-ins that both held it
    // shared and then both wrote it would deadlock, and one of them would fail.
    let matched = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT c.workspace_id, c.member_id, c.expires_at > statement_timestamp()
         FROM access_codes c
         JOIN workspace_members m USING (workspace_id, member_id)
         WHERE c.digest = $1
         FOR NO KEY UPDATE OF m",
    )
    .bind(code.as_slice())
    .fetch_optional(&mut *transaction)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((workspace_id, member_id, active)) = matched else {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(explicit_target.as_ref()) {
            signin_throttle::record_throttled_event(&state, &summary).await;
        }
        return Err(unauthorized());
    };

    // Only shared deployments can suspend a company. Keep single-mode code
    // redemption independent of the lifecycle table, including in upgrade fixtures.
    if state.access.multi_workspace {
        crate::platform::require_active(&mut transaction, &workspace_id).await?;
    }
    let matched_target = MemberTarget {
        workspace_id,
        member_id,
    };

    // If the caller named a different member, refuse without consuming the code and attribute
    // the failure to the claimed target.
    if let Some(claimed) = explicit_target.as_ref()
        && claimed != &matched_target
    {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(claimed)) {
            signin_throttle::record_throttled_event(&state, &summary).await;
        }
        return Err(unauthorized());
    }

    // Check the per-member limit before consuming a valid code (or rejecting an expired one),
    // so a legitimate code still works once the throttle window expires.
    if let Some(throttle) = throttle.as_ref()
        && let Some(retry_after) = throttle.check_member(&matched_target)
    {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        return Err(ended::rate_limited_error(retry_after));
    }

    if !active {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(&matched_target)) {
            signin_throttle::record_throttled_event(&state, &summary).await;
        }
        return Err(unauthorized());
    }

    super::saml::check_fallback(
        &mut transaction,
        &matched_target.workspace_id,
        &matched_target.member_id,
    )
    .await?;
    let member = sqlx::query_as::<_, (String, String)>(
        "WITH consumed AS (
            DELETE FROM access_codes WHERE digest = $1 AND expires_at > statement_timestamp()
            RETURNING workspace_id, member_id
         )
         INSERT INTO sessions (digest, workspace_id, member_id)
         SELECT $2, workspace_id, member_id FROM consumed
         RETURNING workspace_id, member_id",
    )
    .bind(code.as_slice())
    .bind(digest.as_slice())
    .fetch_optional(&mut *transaction)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(member) = member else {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(&matched_target)) {
            signin_throttle::record_throttled_event(&state, &summary).await;
        }
        return Err(unauthorized());
    };

    if let Some(explanation) = ended::explanation(&mut transaction, &member.0, &member.1)
        .await
        .map_err(errors::database_unavailable)?
    {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(&matched_target)) {
            signin_throttle::record_throttled_event(&state, &summary).await;
        }
        return Err(ended::access_ended_error(explanation));
    }
    end_browser_sessions(&mut transaction, &state.access, &headers).await?;
    event(&mut transaction, &member.0, &member.1, "signed_in", None)
        .await
        .map_err(errors::database_unavailable)?;
    // A link or a code is one step: what an earlier password sign-in recorded no longer holds.
    sqlx::query("DELETE FROM member_sign_in_factors WHERE workspace_id = $1 AND member_id = $2")
        .bind(&member.0)
        .bind(&member.1)
        .execute(&mut *transaction)
        .await
        .map_err(errors::database_unavailable)?;
    // After the previous session has ended with its own record, and under the membership
    // lock, the same order as a role change or a deactivation of this member.
    oidc_store::purge_expired_member_credentials(&mut transaction, &member.0, &member.1)
        .await
        .map_err(errors::database_unavailable)?;
    transaction
        .commit()
        .await
        .map_err(errors::database_unavailable)?;

    if let Some(throttle) = throttle.as_ref() {
        throttle.clear_member(&matched_target);
    }

    Ok((
        StatusCode::NO_CONTENT,
        state
            .access
            .session_cookies(&token, SESSION_MAX_AGE_SECONDS),
    ))
}

/// How a member proved who they are on a server that signs in without an identity provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalMethod {
    /// A password and a second step: a code from the member's authenticator app or one of their
    /// one-time recovery codes.
    Password,
    /// A passkey: the member's device signed the server's challenge after checking it is them
    /// (a fingerprint, a face or the device's PIN), so one step holds both factors.
    Passkey,
    /// An identity provider a workspace administrator connected in Settings (Google, or any
    /// OpenID Connect provider). It carries what the provider said about a second factor:
    /// whether one was used, or nothing when it did not say.
    Provider(Option<bool>),
}

impl LocalMethod {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Provider(_) => "provider",
        }
    }

    /// Whether the sign-in had a second factor. A password sign-in always owes a second step
    /// and a passkey holds both; a provider keeps its own, and says so or does not.
    const fn second_factor(self) -> Option<bool> {
        match self {
            Self::Password | Self::Passkey => Some(true),
            Self::Provider(second_factor) => second_factor,
        }
    }
}

/// Whether this server signs members in itself (a link, a code, a password), which it does only
/// without an identity provider. Holds the sign-in policy until the transaction ends, like the
/// access-code sign-in, so a mode change waits for the sign-in or the sign-in sees the new mode.
pub async fn local_sign_in_is_current(
    connection: &mut PgConnection,
    policy: &super::AccessPolicy,
) -> Result<bool, AppError> {
    if policy.oidc.is_some() {
        return Ok(false);
    }
    oidc_store::require_preview_policy(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Holds a member's row the way every sign-in does before it reads or writes what depends on
/// it (codes, passwords, sessions), so a role change or a deactivation waits or goes first.
/// Answers whether the member exists.
pub async fn hold_membership(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM workspace_members
         WHERE workspace_id = $1 AND member_id = $2 FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
    .map(|held| held.is_some())
    .map_err(errors::database_unavailable)
}

/// Whether the browser's session was opened by an administrator's link or a host-issued code,
/// no longer than `minutes` ago: not by a password, an identity provider or SAML, and not inside
/// another site's frame. A session's start never moves once it is opened.
pub async fn opened_by_link_within(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    minutes: i32,
) -> Result<bool, AppError> {
    let Some(digest) = state.access.session_digest(headers) else {
        return Ok(false);
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT authentication_method = 'preview' AND local_method IS NULL
                AND embedded_origin IS NULL
                AND started_at > statement_timestamp() - make_interval(mins => $2)
         FROM sessions WHERE digest = $1",
    )
    .bind(digest.as_slice())
    .bind(minutes)
    .fetch_optional(connection)
    .await
    .map(|fresh| fresh.unwrap_or(false))
    .map_err(errors::database_unavailable)
}

/// Whether the browser's session is the member's own sign-in on this server (a link, a code, a
/// password or a passkey; not an identity provider, SAML or another site's frame) and no older
/// than `minutes`. A session's start never moves once it is opened.
pub async fn signed_in_within(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    minutes: i32,
) -> Result<bool, AppError> {
    let Some(digest) = state.access.session_digest(headers) else {
        return Ok(false);
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT authentication_method = 'preview' AND embedded_origin IS NULL
                AND local_method IS DISTINCT FROM 'provider'
                AND started_at > statement_timestamp() - make_interval(mins => $2)
         FROM sessions WHERE digest = $1",
    )
    .bind(digest.as_slice())
    .bind(minutes)
    .fetch_optional(connection)
    .await
    .map(|fresh| fresh.unwrap_or(false))
    .map_err(errors::database_unavailable)
}

/// Ends every session of a member except the browser's own: after a password change, whoever
/// else held a session signs in again.
pub async fn end_other_sessions(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Result<(), AppError> {
    let own = state.access.session_digest(headers);
    sqlx::query(
        "DELETE FROM sessions
         WHERE workspace_id = $1 AND member_id = $2 AND digest IS DISTINCT FROM $3",
    )
    .bind(workspace)
    .bind(member)
    .bind(own.as_ref().map(<[u8; 32]>::as_slice))
    .execute(connection)
    .await
    .map(|_| ())
    .map_err(errors::database_unavailable)
}

/// Opens a browser session for a member who has just proved both steps of a local sign-in, and
/// answers the cookies that carry it. The same steps, in the same order, as the access-code
/// sign-in: a suspended company and a workspace that requires SAML refuse, a reviewer whose
/// audit access has ended is told why, the browser's previous session ends with its own record,
/// and the sign-in is recorded. The caller has checked [`local_sign_in_is_current`] and holds
/// the member's row ([`hold_membership`]) in this transaction, and commits it.
pub async fn open_local_session(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    method: LocalMethod,
) -> Result<HeaderMap, AppError> {
    if state.access.multi_workspace {
        crate::platform::require_active(connection, workspace).await?;
    }
    super::saml::check_fallback(connection, workspace, member).await?;
    let token = random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let digest = digest_token(&token).expect("Generated token is valid");
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, local_method)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(method.as_str())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(explanation) = ended::explanation(connection, workspace, member)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(ended::access_ended_error(explanation));
    }
    end_browser_sessions(connection, &state.access, headers).await?;
    event(connection, workspace, member, "signed_in", None)
        .await
        .map_err(errors::database_unavailable)?;
    // What is known of the second factor of the member's latest sign-in.
    sqlx::query(
        "INSERT INTO member_sign_in_factors (workspace_id, member_id, second_factor)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id) DO UPDATE
         SET second_factor = EXCLUDED.second_factor, signed_in_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(member)
    .bind(method.second_factor())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    oidc_store::purge_expired_member_credentials(connection, workspace, member)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(state
        .access
        .session_cookies(&token, SESSION_MAX_AGE_SECONDS))
}

#[utoipa::path(
    delete,
    path = "/api/session",
    responses(
        (status = 204, description = "Session ended"),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Sessions are unavailable in demo mode", body = ApiError),
        (status = 500, description = "Session could not be ended", body = ApiError)
    )
)]
pub async fn sign_out(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    if state.access.normal_digest(&headers).is_some()
        || state.access.embed_digest(&headers).is_some()
    {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        end_browser_sessions(&mut tx, &state.access, &headers).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
    }
    Ok((StatusCode::NO_CONTENT, state.access.session_cookies("", 0)))
}

/// When the browser's session ends.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionLifetime {
    /// The session ends then unless the browser reports its reader again before.
    expires_at: DateTime<Utc>,
    /// The session ends then however much it is used: the reader signs in again.
    sign_in_again_at: DateTime<Utc>,
}

/// When the browser's session ends. Reading it is not use: it never moves the end, so a tab
/// can ask before it warns its reader, also when another tab kept the session alive.
#[utoipa::path(
    get,
    path = "/api/session/activity",
    operation_id = "readSessionLifetime",
    responses(
        (status = 200, description = "When the session ends", body = SessionLifetime),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "The session could not be read", body = ApiError)
    )
)]
pub async fn session_lifetime(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionLifetime>, AppError> {
    let (mut tx, _member) = super::guard(&state, &headers).await?;
    let digest = state
        .access
        .session_digest(&headers)
        .ok_or_else(unauthorized)?;
    let (expires_at, sign_in_again_at) = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>)>(
        "SELECT expires_at, started_at + make_interval(mins => session_max_minutes(workspace_id))
         FROM sessions WHERE digest = $1 AND expires_at > statement_timestamp()",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(unauthorized)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SessionLifetime {
        expires_at,
        sign_in_again_at,
    }))
}

/// The browser reports that its reader is there. A session ends after the workspace's time
/// without such a report, so a tab left open does not keep it alive by its own background reads.
#[utoipa::path(
    post,
    path = "/api/session/activity",
    operation_id = "recordSessionActivity",
    responses(
        (status = 200, description = "The session was extended; when it ends now", body = SessionLifetime),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 500, description = "The session could not be extended", body = ApiError)
    )
)]
pub async fn record_activity(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionLifetime>, AppError> {
    let (mut tx, _member) = super::guard(&state, &headers).await?;
    // Only the browser's own session reports activity, never a token acting for a member.
    let digest = state
        .access
        .session_digest(&headers)
        .ok_or_else(unauthorized)?;
    let (expires_at, sign_in_again_at) = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>)>(
        "UPDATE sessions SET last_active_at = statement_timestamp(),
             expires_at = session_expiry(workspace_id, started_at, statement_timestamp())
         WHERE digest = $1 AND expires_at > statement_timestamp()
         RETURNING expires_at,
             started_at + make_interval(mins => session_max_minutes(workspace_id))",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(unauthorized)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SessionLifetime {
        expires_at,
        sign_in_again_at,
    }))
}

pub async fn end_browser_sessions(
    connection: &mut PgConnection,
    policy: &super::AccessPolicy,
    headers: &HeaderMap,
) -> Result<(), AppError> {
    for digest in [policy.normal_digest(headers), policy.embed_digest(headers)]
        .into_iter()
        .flatten()
    {
        end_session(connection, &digest)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

#[derive(Debug)]
pub enum SessionError {
    Token,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for SessionError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Token => "could not generate a session token",
            Self::Database(_) => "could not open a session",
        })
    }
}

impl std::error::Error for SessionError {}

/// Opens a preview session for an existing member and returns its bearer token.
/// Returns `None` when the member does not exist.
pub async fn open_preview_session(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<String>, SessionError> {
    let token = random_token().map_err(|_| SessionError::Token)?;
    let digest = digest_token(&token).ok_or(SessionError::Token)?;
    let opened = sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id)
         SELECT $1, workspace_id, member_id FROM workspace_members
         WHERE workspace_id = $2 AND member_id = $3",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .execute(connection)
    .await?;
    Ok((opened.rows_affected() == 1).then_some(token))
}

/// Ends a session and returns the workspace and member it belonged to.
pub async fn end_session(
    connection: &mut PgConnection,
    digest: &[u8; 32],
) -> Result<Option<(String, String)>, sqlx::Error> {
    let ended = sqlx::query_as::<_, (String, String)>(
        "DELETE FROM sessions WHERE digest = $1 RETURNING workspace_id, member_id",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut *connection)
    .await?;
    if let Some((workspace, member)) = &ended {
        event(connection, workspace, member, "signed_out", None).await?;
    }
    Ok(ended)
}

/// Whether another open membership has the address kept for this member. One live membership has an
/// address: sign-in finds the member by it and refuses both when two match.
pub async fn is_address_taken(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_member_profiles closed
             JOIN workspace_member_profiles other
               ON other.workspace_id = closed.workspace_id AND other.member_id <> closed.member_id
              AND lower(btrim(other.contact_email)) = lower(btrim(closed.contact_email))
             JOIN workspace_members member
               ON (member.workspace_id, member.member_id) = (other.workspace_id, other.member_id)
             WHERE closed.workspace_id = $1 AND closed.member_id = $2)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await
}

/// Lets a member in from the host: a new one, or one whose membership ended and who is then back as
/// when they are added again under Members. Refuses the latter while somebody else has their address.
pub async fn grant(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if check.is_some() && role != Role::Reviewer {
        return Err(io::Error::other("only reviewers can receive a check grant").into());
    }
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    lock_workspace(&mut *connection, workspace).await?;
    let ended: Option<bool> = sqlx::query_scalar(
        "SELECT profile.tombstoned_at IS NOT NULL FROM workspace_member_profiles profile
             WHERE profile.workspace_id = $1 AND profile.member_id = $2
               AND (profile.deactivated_at IS NOT NULL OR NOT EXISTS (
                   SELECT 1 FROM workspace_members member
                   WHERE (member.workspace_id, member.member_id) = (profile.workspace_id, profile.member_id)))",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await?;
    if ended == Some(true) {
        return Err(io::Error::other(
            "this member's details were erased; use a new member ID for the person",
        )
        .into());
    }
    if ended.is_some() && is_address_taken(&mut *connection, workspace, member).await? {
        return Err(io::Error::other(
            "another member has this member's email address; end the other membership first",
        )
        .into());
    }
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(member)
    .bind(role)
    .execute(&mut *connection)
    .await?;
    let current = sqlx::query_scalar::<_, Role>(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await?;
    if current != Some(role) {
        return Err(
            io::Error::other("existing membership has a different role; revoke it first").into(),
        );
    }
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_by_member_id = NULL, deactivated_at = NULL, retention_due_at = NULL
         WHERE workspace_id = $1 AND member_id = $2 AND deactivated_at IS NOT NULL",
    )
    .bind(workspace)
    .bind(member)
    .execute(&mut *connection)
    .await?;
    if let Some(check_id) = check {
        super::ended::end_sessions(&mut *connection, workspace, member).await?;
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(member)
        .bind(check_id)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}
