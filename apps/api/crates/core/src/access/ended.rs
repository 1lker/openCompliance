//! What a reviewer whose audit access has ended is told at sign-in, and the end of their
//! remaining sessions, API tokens and assistant connections.

use axum::http::{HeaderValue, StatusCode, header};
use chrono::NaiveDate;
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{AppError, ErrorCode, access, people::profile_display_name_sql};

/// A reviewer's access has ended when they were on at least one audit team, none of those
/// engagements is still current for them, and they hold no other review grant. An engagement
/// is current while they are on its team, it is neither revoked nor completed, and its access
/// window has not passed on the database's UTC date. Applies to the member aliased `m`.
const ENDED: &str = "m.role = 'reviewer'
    AND EXISTS (
        SELECT 1 FROM audit_engagement_reviewers r
        WHERE r.workspace_id = m.workspace_id AND r.member_id = m.member_id
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit_engagement_reviewers r
        JOIN audit_engagements e ON (e.workspace_id, e.id) = (r.workspace_id, r.engagement_id)
        WHERE r.workspace_id = m.workspace_id AND r.member_id = m.member_id AND r.removed_at IS NULL
          AND e.revoked_at IS NULL AND e.completed_at IS NULL
          AND (e.access_ends_on IS NULL OR e.access_ends_on >= (now() AT TIME ZONE 'UTC')::date)
    )
    AND NOT EXISTS (
        SELECT 1 FROM review_grants g WHERE g.workspace_id = m.workspace_id AND g.member_id = m.member_id
    )";

#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccessEndReason {
    /// The access window's last date has passed.
    Ended,
    Completed,
    Revoked,
    /// The operator removed the reviewer from the audit team.
    Removed,
}

impl TryFrom<String> for AccessEndReason {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "ended" => Ok(Self::Ended),
            "completed" => Ok(Self::Completed),
            "revoked" => Ok(Self::Revoked),
            "removed" => Ok(Self::Removed),
            _ => Err("unknown access end reason"),
        }
    }
}

/// The most recently ended engagement of a reviewer whose access has ended.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessEnded {
    /// Title of the engagement, only when the reviewer could open it: it was released to them
    /// and they were not removed from its team.
    #[schema(required = true)]
    engagement_title: Option<String>,
    /// UTC date the access ended.
    ended_on: NaiveDate,
    #[sqlx(try_from = "String")]
    reason: AccessEndReason,
    /// Who invited the reviewer, when their profile has a name.
    #[schema(required = true)]
    invited_by_display_name: Option<String>,
}

/// Body of a sign-in refused because the reviewer's audit access has ended.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessEndedRefusal {
    /// Always `access_ended`.
    error: ErrorCode,
    access_ended: AccessEnded,
}

/// Builds the `401 access_ended` response carrying the ended-access explanation.
pub(crate) fn access_ended_error(access_ended: AccessEnded) -> AppError {
    AppError::with_payload(
        StatusCode::UNAUTHORIZED,
        ErrorCode::AccessEnded,
        AccessEndedRefusal {
            error: ErrorCode::AccessEnded,
            access_ended,
        },
    )
}

/// Builds the `429 rate_limited` response with a `Retry-After` header.
pub fn rate_limited_error(retry_after: u64) -> AppError {
    AppError::too_many_requests(ErrorCode::RateLimited)
        .with_header(header::RETRY_AFTER, HeaderValue::from(retry_after))
}

pub async fn has_ended(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM workspace_members m
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND {ENDED})"
    )))
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await
}

/// The explanation for a reviewer whose access has ended, or `None` while it continues.
pub(crate) async fn explanation(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<AccessEnded>, sqlx::Error> {
    let inviter_name = profile_display_name_sql!("inviter");
    sqlx::query_as::<_, AccessEnded>(sqlx::AssertSqlSafe(format!(
        "SELECT CASE WHEN e.released_at IS NOT NULL AND r.removed_at IS NULL THEN e.title END AS engagement_title,
                CASE WHEN r.removed_at IS NOT NULL THEN 'removed'
                     WHEN e.completed_at IS NOT NULL THEN 'completed'
                     WHEN e.revoked_at IS NOT NULL THEN 'revoked'
                     ELSE 'ended' END AS reason,
                COALESCE(
                    (r.removed_at AT TIME ZONE 'UTC')::date,
                    (e.completed_at AT TIME ZONE 'UTC')::date,
                    (e.revoked_at AT TIME ZONE 'UTC')::date,
                    e.access_ends_on
                ) AS ended_on,
                {inviter_name} AS invited_by_display_name
         FROM workspace_members m
         JOIN audit_engagement_reviewers r ON (r.workspace_id, r.member_id) = (m.workspace_id, m.member_id)
         JOIN audit_engagements e ON (e.workspace_id, e.id) = (r.workspace_id, r.engagement_id)
         LEFT JOIN workspace_member_profiles inviter
           ON (inviter.workspace_id, inviter.member_id) = (r.workspace_id, r.invited_by_member_id)
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND {ENDED}
         ORDER BY ended_on DESC NULLS LAST, e.id
         LIMIT 1"
    )))
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
}

/// Ends every session of a reviewer whose access has ended, each with its own sign-out record, and
/// their API tokens and assistant connections, so that a later audit does not bring those back.
pub async fn end_sessions(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    let ended = sqlx::query_scalar::<_, Vec<u8>>(sqlx::AssertSqlSafe(format!(
        "DELETE FROM sessions s WHERE s.workspace_id = $1 AND s.member_id = $2 AND EXISTS (
             SELECT 1 FROM workspace_members m
             WHERE m.workspace_id = s.workspace_id AND m.member_id = s.member_id AND {ENDED}
         ) RETURNING s.digest"
    )))
    .bind(workspace)
    .bind(member)
    .fetch_all(&mut *connection)
    .await?;
    for _ in ended {
        access::event(connection, workspace, member, "signed_out", None).await?;
    }
    let held = sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM workspace_members m
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND {ENDED} FOR NO KEY UPDATE OF m"
    )))
    .bind(workspace)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await?;
    if held.is_none() {
        return Ok(());
    }
    end_tokens(connection, workspace, member, None).await
}

/// Ends the API tokens and assistant connections a member made, and the unused sign-in codes that
/// would open another, for good: getting access again does not bring them back. A service account
/// outlives the person who made it. `actor` is who ended them, the server itself when none. The
/// caller holds the member: every trade of a code and every refresh holds the member first, then
/// the code, then the token.
pub async fn end_tokens(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_authorization_codes WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "WITH ended AS (
             UPDATE api_tokens
             SET revoked_at = statement_timestamp(), revoked_by_member_id = COALESCE($3, 'system')
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND service_account_id IS NULL
               AND revoked_at IS NULL
             RETURNING id)
         INSERT INTO access_events (workspace_id, member_id, kind, api_token_id)
         SELECT $1, COALESCE($3, 'system'), 'api_token_revoked', id FROM ended ORDER BY id",
    )
    .bind(workspace)
    .bind(member)
    .bind(actor)
    .execute(connection)
    .await?;
    Ok(())
}

/// Holds everybody who is or was on the engagement's team until the transaction ends.
pub async fn hold_team(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT 1 FROM workspace_members m
         WHERE m.workspace_id = $1 AND EXISTS (
             SELECT 1 FROM audit_engagement_reviewers r
             WHERE r.workspace_id = m.workspace_id AND r.member_id = m.member_id
               AND r.engagement_id = $2
         ) ORDER BY m.member_id FOR NO KEY UPDATE OF m",
    )
    .bind(workspace)
    .bind(engagement)
    .execute(connection)
    .await?;
    Ok(())
}

/// Ends the sessions, tokens and connections of every reviewer of the engagement whose access has now ended.
pub async fn end_team_sessions(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
) -> Result<(), sqlx::Error> {
    let team = sqlx::query_scalar::<_, String>(
        "SELECT member_id FROM audit_engagement_reviewers
         WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY member_id",
    )
    .bind(workspace)
    .bind(engagement)
    .fetch_all(&mut *connection)
    .await?;
    for member in team {
        end_sessions(connection, workspace, &member).await?;
    }
    Ok(())
}
