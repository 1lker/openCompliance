//! What a reviewer whose audit access has ended is told at sign-in, and the end of their
//! remaining sessions.

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::NaiveDate;
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{ApiFailure, access};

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
pub(crate) struct AccessEndedRefusal {
    /// Always `access_ended`.
    error: &'static str,
    access_ended: AccessEnded,
}

/// A session check or sign-in refusal: an ordinary API error, ended audit access, or sign-in
/// throttling (`429 Too Many Requests` with `Retry-After`).
pub enum SessionRefusal {
    Api(ApiFailure),
    AccessEnded(AccessEnded),
    RateLimited { retry_after: u64 },
}

impl From<ApiFailure> for SessionRefusal {
    fn from(failure: ApiFailure) -> Self {
        Self::Api(failure)
    }
}

impl IntoResponse for SessionRefusal {
    fn into_response(self) -> Response {
        match self {
            Self::Api(failure) => failure.into_response(),
            Self::AccessEnded(access_ended) => (
                StatusCode::UNAUTHORIZED,
                Json(AccessEndedRefusal {
                    error: "access_ended",
                    access_ended,
                }),
            )
                .into_response(),
            Self::RateLimited { retry_after } => {
                let mut response =
                    crate::api_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited").into_response();
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
                response
            }
        }
    }
}

pub async fn has_ended(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(&format!(
        "SELECT EXISTS (SELECT 1 FROM workspace_members m
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND {ENDED})"
    ))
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
    sqlx::query_as::<_, AccessEnded>(&format!(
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
                inviter.display_name AS invited_by_display_name
         FROM workspace_members m
         JOIN audit_engagement_reviewers r ON (r.workspace_id, r.member_id) = (m.workspace_id, m.member_id)
         JOIN audit_engagements e ON (e.workspace_id, e.id) = (r.workspace_id, r.engagement_id)
         LEFT JOIN workspace_member_profiles inviter
           ON (inviter.workspace_id, inviter.member_id) = (r.workspace_id, r.invited_by_member_id)
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND {ENDED}
         ORDER BY ended_on DESC NULLS LAST, e.id
         LIMIT 1"
    ))
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
}

/// Ends every session of a reviewer whose access has ended, each with its own sign-out record.
pub async fn end_sessions(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    let ended = sqlx::query_scalar::<_, Vec<u8>>(&format!(
        "DELETE FROM sessions s WHERE s.workspace_id = $1 AND s.member_id = $2 AND EXISTS (
             SELECT 1 FROM workspace_members m
             WHERE m.workspace_id = s.workspace_id AND m.member_id = s.member_id AND {ENDED}
         ) RETURNING s.digest"
    ))
    .bind(workspace)
    .bind(member)
    .fetch_all(&mut *connection)
    .await?;
    for _ in ended {
        access::event(connection, workspace, member, "signed_out", None).await?;
    }
    Ok(())
}

/// Ends the sessions of every reviewer of the engagement whose access has now ended.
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
