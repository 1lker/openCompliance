use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    config::Config,
    store::{self, Delivery, EMAIL, STATUSES, WEBHOOK},
    worker,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::PAGE_SIZE,
    errors, validation,
};

/// What the server is set up to send. Secrets, addresses and the webhook URL are never returned.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NotificationSettings {
    email: bool,
    webhook: bool,
    /// Days ahead counted as due soon in the digest; null lists only overdue work.
    #[schema(required = true)]
    due_soon_days: Option<u16>,
    /// UTC hour from which each member's daily digest is prepared.
    digest_hour_utc: u8,
    /// Attempts per message before it is recorded as failed.
    max_attempts: u16,
    /// Seconds before the first retry; each later retry waits that long times the attempt.
    retry_seconds: u64,
}

impl NotificationSettings {
    fn of(config: &Config) -> Self {
        Self {
            email: config.smtp.is_some(),
            webhook: config.webhook.is_some(),
            due_soon_days: config.due_soon_days,
            digest_hour_utc: config.digest_hour_utc,
            max_attempts: config.max_attempts,
            retry_seconds: config.retry_after.as_secs(),
        }
    }
}

/// How a channel is doing, judged from the newest message attempted on it in the whole log.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChannelHealth {
    /// `email` or `webhook`.
    channel: &'static str,
    /// `not_set_up` when the server has no settings for it, `needs_attention` when the newest
    /// attempt did not deliver, otherwise `connected`.
    health: &'static str,
    /// `sent`, `failed` or `pending` (retrying) for the newest attempted message.
    #[schema(required = true)]
    last_status: Option<String>,
    /// Why the newest attempt did not deliver.
    #[schema(required = true)]
    last_failure: Option<String>,
    /// When the newest attempted message was sent or last failed.
    #[schema(required = true)]
    last_attempt_at: Option<DateTime<Utc>>,
}

fn channel_health(
    config: Option<&Config>,
    last: &mut Vec<store::LastAttempt>,
) -> Vec<ChannelHealth> {
    [
        (EMAIL, config.is_some_and(|config| config.smtp.is_some())),
        (
            WEBHOOK,
            config.is_some_and(|config| config.webhook.is_some()),
        ),
    ]
    .into_iter()
    .map(|(channel, configured)| {
        let last = last
            .iter()
            .position(|attempt| attempt.channel == channel)
            .map(|index| last.swap_remove(index));
        let health = match &last {
            _ if !configured => "not_set_up",
            Some(attempt) if attempt.status != "sent" => "needs_attention",
            _ => "connected",
        };
        ChannelHealth {
            channel,
            health,
            last_failure: last.as_ref().and_then(|attempt| attempt.failure.clone()),
            last_attempt_at: last.as_ref().map(|attempt| attempt.at),
            last_status: last.map(|attempt| attempt.status),
        }
    })
    .collect()
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Notifications {
    access: Member,
    /// Null when neither email nor a webhook is configured on the server.
    #[schema(required = true)]
    settings: Option<NotificationSettings>,
    /// Email, then webhook.
    channels: Vec<ChannelHealth>,
    /// Up to 30 deliveries, newest first.
    deliveries: Vec<Delivery>,
    /// Pass as `after` for older deliveries; null on the last page.
    #[schema(required = true)]
    next_after: Option<String>,
}

async fn page(
    tx: &mut sqlx::PgConnection,
    member: Member,
    config: Option<&Config>,
    query: LogPage,
) -> Result<Notifications, AppError> {
    let mut deliveries = store::log(
        tx,
        &member.workspace_id,
        query.status,
        query.after,
        PAGE_SIZE as i64 + 1,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let mut last = store::last_attempts(tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let next_after = (deliveries.len() > PAGE_SIZE).then(|| {
        deliveries.truncate(PAGE_SIZE);
        deliveries
            .last()
            .map(|delivery| delivery.id.to_string())
            .unwrap_or_default()
    });
    Ok(Notifications {
        access: member,
        settings: config.map(NotificationSettings::of),
        channels: channel_health(config, &mut last),
        deliveries,
        next_after,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogQuery {
    after: Option<String>,
    status: Option<String>,
}

#[derive(Default)]
struct LogPage {
    after: Option<i64>,
    status: Option<&'static str>,
}

fn log_page(query: Result<Query<LogQuery>, QueryRejection>) -> Result<LogPage, AppError> {
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let after = query
        .after
        .as_deref()
        .map(|after| validation::parse_positive_id(after).ok_or_else(errors::invalid))
        .transpose()?;
    let status = query
        .status
        .map(|status| {
            STATUSES
                .into_iter()
                .find(|known| *known == status)
                .ok_or_else(errors::invalid)
        })
        .transpose()?;
    Ok(LogPage { after, status })
}

#[utoipa::path(
    get, path = "/api/notifications", operation_id = "listNotificationDeliveries",
    params(
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page"),
        ("status" = Option<String>, Query, description = "Only deliveries in this state: pending, sent, failed or suppressed")
    ),
    responses(
        (status = 200, description = "What the server sends, how each channel is doing and the workspace's delivery log, newest first", body = Notifications),
        (status = 400, description = "Invalid page cursor or status", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "The delivery log could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    query: Result<Query<LogQuery>, QueryRejection>,
) -> Result<Json<Notifications>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let query = log_page(query)?;
    let config = config.map(|Extension(config)| config);
    let response = page(&mut tx, member, config.as_deref(), query).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post, path = "/api/notifications/test", operation_id = "sendTestNotification",
    responses(
        (status = 202, description = "A test message is queued to the signed-in operator on every configured channel; the log lists it", body = Notifications),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 409, description = "Neither email nor a webhook is configured", body = ApiError),
        (status = 500, description = "The test message could not be queued", body = ApiError)
    )
)]
pub async fn send_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
) -> Result<(StatusCode, Json<Notifications>), AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Some(Extension(config)) = config else {
        return Err(errors::conflict(ErrorCode::NotificationsNotConfigured));
    };
    let key =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    worker::queue_test(&mut tx, &config, &member, &key)
        .await
        .map_err(errors::database_unavailable)?;
    let response = page(&mut tx, member, Some(&config), LogPage::default()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    let workspace = response.access.workspace_id.clone();
    tokio::spawn(async move {
        if worker::deliver_due(&pool, &config, Some(&workspace))
            .await
            .is_err()
        {
            tracing::warn!("Could not deliver a test notification");
        }
    });
    Ok((StatusCode::ACCEPTED, Json(response)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_page_after_uses_canonical_positive_id_and_preserves_error_code() {
        let valid = log_page(Ok(Query(LogQuery {
            after: Some("42".to_owned()),
            status: None,
        })))
        .unwrap();
        assert_eq!(valid.after, Some(42));

        for bad in ["01", "0", "-1", "+1", "", "abc", "99999999999999999999"] {
            let Err(err) = log_page(Ok(Query(LogQuery {
                after: Some(bad.to_owned()),
                status: None,
            }))) else {
                panic!("expected invalid_request for {bad}");
            };
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(err.code(), ErrorCode::InvalidRequest, "{bad}");
        }
    }
}
