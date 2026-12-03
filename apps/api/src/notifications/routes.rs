use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Serialize;
use utoipa::ToSchema;

use super::{
    config::Config,
    store::{self, Delivery},
    worker,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::PAGE_SIZE,
    page_cursor::{AfterQuery, after_cursor},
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
    /// Consecutive incomplete scheduled collections that notify operators.
    incomplete_runs: u16,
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
            incomplete_runs: config.incomplete_runs,
            digest_hour_utc: config.digest_hour_utc,
            max_attempts: config.max_attempts,
            retry_seconds: config.retry_after.as_secs(),
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Notifications {
    access: Member,
    /// Null when neither email nor a webhook is configured on the server.
    #[schema(required = true)]
    settings: Option<NotificationSettings>,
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
    after: Option<i64>,
) -> Result<Notifications, ApiFailure> {
    let mut deliveries = store::log(tx, &member.workspace_id, after, PAGE_SIZE as i64 + 1)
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
        deliveries,
        next_after,
    })
}

fn delivery_cursor(
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Option<i64>, ApiFailure> {
    after_cursor(query)?
        .map(|after| {
            after
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0 && after.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or_else(access::invalid)
        })
        .transpose()
}

#[utoipa::path(
    get, path = "/api/notifications", operation_id = "listNotificationDeliveries",
    params(("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")),
    responses(
        (status = 200, description = "What the server sends and the workspace's delivery log, newest first", body = Notifications),
        (status = 400, description = "Invalid page cursor", body = ApiError),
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
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<Notifications>, ApiFailure> {
    let (mut tx, member) = access::member_manager(&state, &headers, false).await?;
    let after = delivery_cursor(query)?;
    let config = config.map(|Extension(config)| config);
    let response = page(&mut tx, member, config.as_deref(), after).await?;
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
    let (mut tx, member) = access::member_manager(&state, &headers, true).await?;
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
    let response = page(&mut tx, member, Some(&config), None).await?;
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
