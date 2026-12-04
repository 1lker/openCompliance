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
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::PAGE_SIZE,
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
pub(crate) struct Notifications {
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
) -> Result<Notifications, ApiFailure> {
    let mut deliveries = store::log(
        tx,
        &member.workspace_id,
        query.status,
        query.after,
        PAGE_SIZE as i64 + 1,
    )
    .await
    .map_err(access::unavailable)?;
    let mut last = store::last_attempts(tx, &member.workspace_id)
        .await
        .map_err(access::unavailable)?;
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
pub(crate) struct LogQuery {
    after: Option<String>,
    status: Option<String>,
}

#[derive(Default)]
struct LogPage {
    after: Option<i64>,
    status: Option<&'static str>,
}

fn log_page(query: Result<Query<LogQuery>, QueryRejection>) -> Result<LogPage, ApiFailure> {
    let Query(query) = query.map_err(|_| access::invalid())?;
    let after = query
        .after
        .map(|after| {
            after
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0 && after.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or_else(access::invalid)
        })
        .transpose()?;
    let status = query
        .status
        .map(|status| {
            STATUSES
                .into_iter()
                .find(|known| *known == status)
                .ok_or_else(access::invalid)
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
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    query: Result<Query<LogQuery>, QueryRejection>,
) -> Result<Json<Notifications>, ApiFailure> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let query = log_page(query)?;
    let config = config.map(|Extension(config)| config);
    let response = page(&mut tx, member, config.as_deref(), query).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
pub(crate) async fn send_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
) -> Result<(StatusCode, Json<Notifications>), ApiFailure> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Some(Extension(config)) = config else {
        return Err(api_error(
            StatusCode::CONFLICT,
            "notifications_not_configured",
        ));
    };
    let key = access::random_token()
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable"))?;
    worker::queue_test(&mut tx, &config, &member, &key)
        .await
        .map_err(access::unavailable)?;
    let response = page(&mut tx, member, Some(&config), LogPage::default()).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
