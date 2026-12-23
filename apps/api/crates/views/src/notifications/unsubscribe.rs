//! One-click unsubscribe from a kind of email, without signing in.
//!
//! Every email to a member carries a link, and `List-Unsubscribe` headers (RFC 2369 and RFC 8058),
//! that turn that kind of email off for that member. The link holds the workspace, member, kind
//! of email and the member's unsubscribe epoch, signed with a key derived from the server's
//! encryption secret; a server without that secret sends no link. Opening the link only shows
//! what it would do: mail scanners follow links, so only a POST changes anything.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    choices::{self, Choice, DigestCadence},
    destinations::NotificationSeal,
};
use crate::{
    ApiError, AppError, AppState, canonical_json::hex_lower, errors,
    notification_events::NotificationCategory,
};

const VERSION: &str = "v1";

/// What a verified link names.
#[derive(Debug, PartialEq, Eq)]
struct Claim {
    workspace: String,
    member: String,
    category: NotificationCategory,
    epoch: i32,
}

fn payload(workspace: &str, member: &str, category: NotificationCategory, epoch: i32) -> String {
    format!(
        "{VERSION}\0{workspace}\0{member}\0{}\0{epoch}",
        category.as_str()
    )
}

/// The signed token for one member and one kind of email.
fn token(
    seal: &NotificationSeal,
    workspace: &str,
    member: &str,
    category: NotificationCategory,
    epoch: i32,
) -> String {
    let payload = payload(workspace, member, category, epoch);
    let tag = seal.sign_unsubscribe(payload.as_bytes());
    format!("{}.{}", hex_lower(payload.as_bytes()), hex_lower(tag))
}

fn from_hex(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) || raw.len() > 1024 {
        return None;
    }
    (0..raw.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(raw.get(at..at + 2)?, 16).ok())
        .collect()
}

fn verify(seal: &NotificationSeal, token: &str) -> Option<Claim> {
    let (payload, tag) = token.split_once('.')?;
    let payload = from_hex(payload)?;
    let tag = from_hex(tag)?;
    if !seal.verify_unsubscribe(&payload, &tag) {
        return None;
    }
    let text = String::from_utf8(payload).ok()?;
    let mut parts = text.split('\0');
    if parts.next()? != VERSION {
        return None;
    }
    let workspace = parts.next()?.to_owned();
    let member = parts.next()?.to_owned();
    let category = NotificationCategory::parse(parts.next()?)?;
    let epoch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Claim {
        workspace,
        member,
        category,
        epoch,
    })
}

async fn epoch(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<i32, sqlx::Error> {
    Ok(sqlx::query_scalar(
        "SELECT unsubscribe_epoch FROM member_notification_settings
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await?
    .unwrap_or(1))
}

/// Where an email's unsubscribe link and one-click header point.
pub(crate) struct Links {
    /// The page that shows what the link does and turns the email off with one press.
    pub page: String,
    /// The address a mail client posts to for one-click unsubscribe.
    pub one_click: String,
}

/// The unsubscribe links for an email of `category` to `member`, or `None` when the server has
/// no encryption secret to sign them.
pub(crate) async fn links(
    connection: &mut PgConnection,
    seal: Option<&NotificationSeal>,
    origin: &str,
    workspace: &str,
    member: &str,
    category: NotificationCategory,
) -> Result<Option<Links>, sqlx::Error> {
    let Some(seal) = seal else {
        return Ok(None);
    };
    let epoch = epoch(connection, workspace, member).await?;
    let token = token(seal, workspace, member, category, epoch);
    Ok(Some(Links {
        page: format!("{origin}/unsubscribe?token={token}"),
        one_click: format!("{origin}/api/notifications/unsubscribe?token={token}"),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsubscribeQuery {
    token: String,
}

/// The kind of email an unsubscribe link turns off.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Unsubscribe {
    category: NotificationCategory,
    /// True when that kind of email is already off for the member.
    off: bool,
}

/// The member the link names, when it is valid, current and they are still an active member.
async fn claim(
    connection: &mut PgConnection,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    query: Result<Query<UnsubscribeQuery>, QueryRejection>,
) -> Result<Claim, AppError> {
    let Some(Extension(seal)) = seal else {
        return Err(errors::not_found());
    };
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let claim = verify(&seal, &query.token).ok_or_else(errors::not_found)?;
    if claim.category != NotificationCategory::WorkDigest && !choices::is_choosable(claim.category)
    {
        return Err(errors::not_found());
    }
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT true FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND p.deactivated_at IS NULL",
    )
    .bind(&claim.workspace)
    .bind(&claim.member)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let current = epoch(connection, &claim.workspace, &claim.member)
        .await
        .map_err(errors::database_unavailable)?;
    if active.is_none() || current != claim.epoch {
        return Err(errors::not_found());
    }
    Ok(claim)
}

async fn is_off(connection: &mut PgConnection, claim: &Claim) -> Result<bool, AppError> {
    if claim.category == NotificationCategory::WorkDigest {
        let cadence = choices::cadence(connection, &claim.workspace, &claim.member)
            .await
            .map_err(errors::database_unavailable)?;
        return Ok(cadence == DigestCadence::Off);
    }
    let applied = choices::applied(connection, &claim.workspace, &claim.member, claim.category)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(applied.is_none_or(|applied| applied.choice == Choice::Off))
}

#[utoipa::path(
    get, path = "/api/notifications/unsubscribe", operation_id = "getNotificationUnsubscribe",
    params(("token" = String, Query, description = "The token from the email's unsubscribe link")),
    responses(
        (status = 200, description = "The kind of email the link turns off; nothing is changed", body = Unsubscribe),
        (status = 400, description = "No token", body = ApiError),
        (status = 404, description = "The link is not valid, no longer current, or the member left", body = ApiError),
        (status = 500, description = "The link could not be checked", body = ApiError)
    )
)]
pub async fn describe(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    query: Result<Query<UnsubscribeQuery>, QueryRejection>,
) -> Result<Json<Unsubscribe>, AppError> {
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let claim = claim(&mut connection, seal, query).await?;
    let off = is_off(&mut connection, &claim).await?;
    Ok(Json(Unsubscribe {
        category: claim.category,
        off,
    }))
}

#[utoipa::path(
    post, path = "/api/notifications/unsubscribe", operation_id = "postNotificationUnsubscribe",
    params(("token" = String, Query, description = "The token from the email's unsubscribe link")),
    responses(
        (status = 200, description = "That kind of email is off for the member; their in-app inbox is unchanged", body = Unsubscribe),
        (status = 400, description = "No token", body = ApiError),
        (status = 404, description = "The link is not valid, no longer current, or the member left", body = ApiError),
        (status = 500, description = "The email could not be turned off", body = ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    query: Result<Query<UnsubscribeQuery>, QueryRejection>,
) -> Result<Json<Unsubscribe>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let claim = claim(&mut tx, seal, query).await?;
    let before = choices::chosen(&mut tx, &claim.workspace, &claim.member)
        .await
        .map_err(errors::database_unavailable)?;
    choices::turn_off_email(&mut tx, &claim.workspace, &claim.member, claim.category)
        .await
        .map_err(errors::database_unavailable)?;
    choices::record_change(&mut tx, &claim.workspace, &claim.member, &before)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Unsubscribe {
        category: claim.category,
        off: true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_names_one_member_and_one_kind_of_email_and_cannot_be_changed() {
        let seal = NotificationSeal::derive(&[7; 32]);
        let token = token(
            &seal,
            "northwind",
            "priya",
            NotificationCategory::FailedChecks,
            1,
        );
        assert_eq!(
            verify(&seal, &token),
            Some(Claim {
                workspace: "northwind".to_owned(),
                member: "priya".to_owned(),
                category: NotificationCategory::FailedChecks,
                epoch: 1,
            })
        );
        // Naming another member keeps the old signature, which no longer matches.
        let (_, tag) = token.split_once('.').unwrap();
        let forged = format!(
            "{}.{tag}",
            hex_lower(payload(
                "northwind",
                "devon",
                NotificationCategory::FailedChecks,
                1
            ))
        );
        assert_eq!(verify(&seal, &forged), None);
        // Another server's secret does not accept it.
        assert_eq!(verify(&NotificationSeal::derive(&[8; 32]), &token), None);
        assert_eq!(verify(&seal, "not-a-token"), None);
        assert_eq!(verify(&seal, "zz.zz"), None);
    }
}
