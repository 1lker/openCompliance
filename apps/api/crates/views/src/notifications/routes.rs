use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    config::{Config, DEFAULT_WEEKLY_DIGEST_DAY},
    destinations::{
        self, CreateInput, DestinationKindParam, DestinationTestHooks, NotificationDestination,
        NotificationSeal, UpdateInput,
    },
    store::{self, CHANNELS, Delivery, EMAIL, SLACK, STATUSES, TEAMS, WEBHOOK},
    worker,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, DEMO_WORKSPACE, Member},
    control_register::PAGE_SIZE,
    errors, limits,
    net_guard::DestinationKind,
    notification_events::NotificationCategory,
    secret_wipe::wipe_string,
    validation,
};

fn default_enabled() -> bool {
    true
}

fn require_non_demo(member: &Member) -> Result<(), AppError> {
    if member.workspace_id == DEMO_WORKSPACE {
        return Err(errors::not_found());
    }
    Ok(())
}

pub(super) fn runtime_config(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
) -> Arc<Config> {
    config
        .map(|Extension(config)| config)
        .unwrap_or_else(|| Arc::new(Config::default_for_origin(state.access.origin())))
}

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
    fn of(config: &Config, workspace: Option<&store::WorkspaceSettingsRow>) -> Self {
        let (digest_hour_utc, due_soon_days) = match workspace {
            Some(row) => (
                u8::try_from(row.digest_hour_utc).unwrap_or(config.digest_hour_utc),
                row.due_soon_days.and_then(|days| u16::try_from(days).ok()),
            ),
            None => (config.digest_hour_utc, config.due_soon_days),
        };
        Self {
            email: config.smtp.is_some(),
            webhook: config.webhook.is_some(),
            due_soon_days,
            digest_hour_utc,
            max_attempts: config.max_attempts,
            retry_seconds: config.retry_after.as_secs(),
        }
    }
}

/// Workspace reminder defaults (digest schedule, weekly digest day, due-soon window, and server
/// retry policy).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceNotificationSettings {
    /// UTC hour (`0..=23`) from which daily digests are prepared.
    pub digest_hour_utc: u8,
    /// ISO weekday (`1` = Monday .. `7` = Sunday) for weekly digests.
    pub weekly_digest_day: u8,
    /// Days ahead counted as due soon; null lists only overdue work.
    #[schema(required = true)]
    pub due_soon_days: Option<u16>,
    /// Server-owned automatic delivery attempts per message (default 3).
    pub max_attempts: u16,
    /// Server-owned retry wait in seconds (default 300).
    pub retry_seconds: u64,
    /// When workspace defaults were last saved; null when inheriting server defaults.
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

impl WorkspaceNotificationSettings {
    fn of(config: &Config, row: Option<&store::WorkspaceSettingsRow>) -> Self {
        match row {
            Some(row) => Self {
                digest_hour_utc: u8::try_from(row.digest_hour_utc)
                    .unwrap_or(config.digest_hour_utc),
                weekly_digest_day: u8::try_from(row.weekly_digest_day)
                    .unwrap_or(DEFAULT_WEEKLY_DIGEST_DAY),
                due_soon_days: row.due_soon_days.and_then(|days| u16::try_from(days).ok()),
                max_attempts: config.max_attempts,
                retry_seconds: config.retry_after.as_secs(),
                updated_at: Some(row.updated_at),
            },
            None => Self {
                digest_hour_utc: config.digest_hour_utc,
                weekly_digest_day: DEFAULT_WEEKLY_DIGEST_DAY,
                due_soon_days: config.due_soon_days,
                max_attempts: config.max_attempts,
                retry_seconds: config.retry_after.as_secs(),
                updated_at: None,
            },
        }
    }
}

/// How a server-level channel is doing, judged from the newest message attempted on it in the
/// whole log.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChannelHealth {
    /// `email` or `webhook`.
    channel: &'static str,
    /// `not_set_up` when the server has no settings for it, `needs_attention` when the newest
    /// attempt did not deliver, otherwise `connected`.
    health: &'static str,
    /// `sent`, `failed`, `pending` (retrying) or `suppressed` (when the server-level webhook is
    /// blocked at send time with `lastFailure: blocked_destination`) for the newest attempted
    /// message.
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
    /// Null when neither server email nor a server webhook is configured.
    #[schema(required = true)]
    settings: Option<NotificationSettings>,
    /// Server-level channels: email, then webhook.
    channels: Vec<ChannelHealth>,
    /// Up to 30 deliveries, newest first.
    deliveries: Vec<Delivery>,
    /// Pass as `after` for older deliveries; null on the last page.
    #[schema(required = true)]
    next_after: Option<String>,
    /// Workspace-configured Slack, Microsoft Teams Workflows, and custom webhook destinations.
    #[schema(required = false)]
    destinations: Vec<NotificationDestination>,
    /// Effective workspace reminder defaults (schedule and due-soon window).
    #[schema(required = false)]
    workspace_settings: WorkspaceNotificationSettings,
    /// True when `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is configured on this server so
    /// workspace destination secrets can be sealed.
    #[schema(required = false)]
    encryption_configured: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NotificationDeliveryDetail {
    access: Member,
    delivery: Delivery,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateWorkspaceNotificationSettingsRequest {
    /// UTC hour (`0..=23`) from which daily digests are prepared.
    pub digest_hour_utc: u8,
    /// ISO weekday (`1` = Monday .. `7` = Sunday) for weekly digests.
    pub weekly_digest_day: u8,
    /// Days ahead counted as due soon (`1..=32767`), or null for overdue-only digests.
    #[serde(default)]
    #[schema(required = false)]
    pub due_soon_days: Option<u16>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceNotificationSettingsResponse {
    access: Member,
    settings: WorkspaceNotificationSettings,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateNotificationDestinationRequest {
    pub name: String,
    pub kind: DestinationKindParam,
    pub url: String,
    pub events: Vec<NotificationCategory>,
    #[serde(default = "default_enabled")]
    #[schema(required = false)]
    pub enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedNotificationDestination {
    access: Member,
    destination: NotificationDestination,
    /// One-time `whsec_`-prefixed HMAC-SHA256 signing secret for custom `webhook` destinations
    /// (`null` for Slack and Microsoft Teams). Returned once on creation and never again.
    /// Receivers verify `X-Open-Compliance-Signature: v1=<hex>` (HMAC-SHA256 over
    /// `<X-Open-Compliance-Timestamp>.<raw body>`) in constant time, reject timestamps outside a
    /// receiver-chosen replay window, and deduplicate by `X-Open-Compliance-Delivery` (paired with
    /// `X-Open-Compliance-Event`).
    #[schema(required = true)]
    signing_secret: Option<String>,
}

impl Drop for CreatedNotificationDestination {
    fn drop(&mut self) {
        if let Some(secret) = self.signing_secret.as_mut() {
            wipe_string(secret);
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateNotificationDestinationRequest {
    #[serde(default)]
    #[schema(required = false)]
    pub name: Option<String>,
    /// Optional replacement URL. Omitting or passing null preserves the existing sealed URL.
    #[serde(default)]
    #[schema(required = false)]
    pub url: Option<String>,
    #[serde(default)]
    #[schema(required = false)]
    pub events: Option<Vec<NotificationCategory>>,
    #[serde(default)]
    #[schema(required = false)]
    pub enabled: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdatedNotificationDestination {
    access: Member,
    destination: NotificationDestination,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RotatedNotificationDestinationSecret {
    access: Member,
    destination: NotificationDestination,
    /// Replacement `whsec_`-prefixed HMAC-SHA256 signing secret taking effect immediately
    /// (immediate cutover with no dual-signature overlap). Returned once and never again.
    /// Receivers verify `X-Open-Compliance-Signature: v1=<hex>` (HMAC-SHA256 over
    /// `<X-Open-Compliance-Timestamp>.<raw body>`) in constant time, reject timestamps outside a
    /// receiver-chosen replay window, and deduplicate by `X-Open-Compliance-Delivery` (paired with
    /// `X-Open-Compliance-Event`).
    signing_secret: String,
}

impl Drop for RotatedNotificationDestinationSecret {
    fn drop(&mut self) {
        wipe_string(&mut self.signing_secret);
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemovedNotificationDestination {
    access: Member,
    removed_id: String,
}

async fn page(
    tx: &mut sqlx::PgConnection,
    member: Member,
    config: &Config,
    encryption_configured: bool,
    query: LogPage,
) -> Result<Notifications, AppError> {
    let mut deliveries = store::log(
        tx,
        &member.workspace_id,
        query.status,
        query.channel,
        query.after,
        PAGE_SIZE as i64 + 1,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let mut last = store::last_attempts(tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let destinations = destinations::list(tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let ws_settings = store::workspace_settings(tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let next_after = (deliveries.len() > PAGE_SIZE).then(|| {
        deliveries.truncate(PAGE_SIZE);
        deliveries
            .last()
            .map(|delivery| delivery.id.to_string())
            .unwrap_or_default()
    });
    let server_config = config.has_channel().then_some(config);
    Ok(Notifications {
        access: member,
        settings: server_config.map(|cfg| NotificationSettings::of(cfg, ws_settings.as_ref())),
        channels: channel_health(server_config, &mut last),
        deliveries,
        next_after,
        destinations,
        workspace_settings: WorkspaceNotificationSettings::of(config, ws_settings.as_ref()),
        encryption_configured,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogQuery {
    after: Option<String>,
    status: Option<String>,
    channel: Option<String>,
}

#[derive(Default)]
struct LogPage {
    after: Option<i64>,
    status: Option<&'static str>,
    channel: Option<&'static str>,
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
    let channel = query
        .channel
        .map(|channel| {
            CHANNELS
                .into_iter()
                .find(|known| *known == channel)
                .ok_or_else(errors::invalid)
        })
        .transpose()?;
    Ok(LogPage {
        after,
        status,
        channel,
    })
}

#[utoipa::path(
    get, path = "/api/notifications", operation_id = "listNotificationDeliveries",
    params(
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page"),
        ("status" = Option<String>, Query, description = "Only deliveries in this state: pending, sent, failed or suppressed"),
        ("channel" = Option<String>, Query, description = "Only deliveries on this channel: email, webhook, slack or teams")
    ),
    responses(
        (status = 200, description = "Workspace notification channels, destinations, reminder defaults and delivery log, newest first", body = Notifications),
        (status = 400, description = "Invalid page cursor, status or channel", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access is required", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "The delivery log could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    query: Result<Query<LogQuery>, QueryRejection>,
) -> Result<Json<Notifications>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let query = log_page(query)?;
    let config = runtime_config(&state, config);
    let response = page(&mut tx, member, &config, seal.is_some(), query).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post, path = "/api/notifications/test", operation_id = "sendTestNotification",
    responses(
        (status = 202, description = "A test message is queued to the signed-in operator on every server-configured channel; the log lists it", body = Notifications),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 409, description = "Neither server email nor a server webhook is configured, or collection is paused", body = ApiError),
        (status = 500, description = "The test message could not be queued", body = ApiError)
    )
)]
pub async fn send_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
) -> Result<(StatusCode, Json<Notifications>), AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let config = runtime_config(&state, config);
    if !config.has_channel() {
        return Err(errors::conflict(ErrorCode::NotificationsNotConfigured));
    }
    let key =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    worker::queue_test(&mut tx, &config, &member, &key)
        .await
        .map_err(errors::database_unavailable)?;
    let seal = seal.map(|Extension(seal)| seal);
    let response = page(&mut tx, member, &config, seal.is_some(), LogPage::default()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    let workspace = response.access.workspace_id.clone();
    tokio::spawn(async move {
        if worker::deliver_due_with_seal(&pool, &config, seal.as_deref(), Some(&workspace))
            .await
            .is_err()
        {
            tracing::warn!("Could not deliver a test notification");
        }
    });
    Ok((StatusCode::ACCEPTED, Json(response)))
}

#[utoipa::path(
    get, path = "/api/notifications/deliveries/{id}", operation_id = "getNotificationDelivery",
    params(
        ("id" = String, Path, description = "Delivery ID")
    ),
    responses(
        (status = 200, description = "Delivery detail (event, channel, target, status, attempts, HTTP status, failure code and timestamps)", body = NotificationDeliveryDetail),
        (status = 400, description = "Invalid delivery ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access is required", body = ApiError),
        (status = 404, description = "Delivery unavailable in this workspace", body = ApiError),
        (status = 500, description = "The delivery could not be read", body = ApiError)
    )
)]
pub async fn get_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<NotificationDeliveryDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let Path(raw_id) = path.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&raw_id)?;
    let delivery = store::get_delivery(&mut tx, &member.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(NotificationDeliveryDetail {
        access: member,
        delivery,
    }))
}

#[utoipa::path(
    post, path = "/api/notifications/deliveries/{id}/retry", operation_id = "retryNotificationDelivery",
    params(
        ("id" = String, Path, description = "Failed delivery ID to retry")
    ),
    responses(
        (status = 202, description = "A new pending delivery linked to the failed delivery was queued for immediate delivery", body = NotificationDeliveryDetail),
        (status = 400, description = "Invalid delivery ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Delivery unavailable in this workspace", body = ApiError),
        (status = 409, description = "Delivery is not failed, its channel or destination is unavailable, encryption is not configured, or collection is paused", body = ApiError),
        (status = 500, description = "The retry could not be queued", body = ApiError)
    )
)]
pub async fn retry_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    config: Option<Extension<Arc<Config>>>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    test_hooks: Option<Extension<DestinationTestHooks>>,
) -> Result<(StatusCode, Json<NotificationDeliveryDetail>), AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Path(raw_id) = path.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&raw_id)?;

    let source = store::load_for_retry(&mut tx, &member.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if source.status != "failed" {
        return Err(errors::conflict(ErrorCode::NotificationDeliveryNotFailed));
    }

    let config = runtime_config(&state, config);
    let seal = seal.map(|Extension(seal)| seal);

    let (channel, dest_name): (&'static str, Option<String>) =
        if let Some(dest_id) = source.destination_id {
            if seal.is_none() {
                return Err(errors::conflict(ErrorCode::EncryptionNotConfigured));
            }
            let summary = destinations::get_summary(&mut tx, &member.workspace_id, dest_id)
                .await
                .map_err(errors::database_unavailable)?
                .ok_or_else(|| errors::conflict(ErrorCode::NotificationsNotConfigured))?;
            if !summary.enabled && source.message.0.event() != "test" {
                return Err(errors::conflict(ErrorCode::NotificationsNotConfigured));
            }
            let ch = match DestinationKind::from(summary.kind) {
                DestinationKind::Slack => SLACK,
                DestinationKind::Teams => TEAMS,
                DestinationKind::Webhook => WEBHOOK,
            };
            (ch, Some(summary.name))
        } else if source.channel == SLACK
            || source.channel == TEAMS
            || source.destination_name_snapshot.is_some()
        {
            // Original destination was removed (ON DELETE SET NULL).
            return Err(errors::conflict(ErrorCode::NotificationsNotConfigured));
        } else {
            let ch = match source.channel.as_str() {
                EMAIL if config.smtp.is_some() => EMAIL,
                WEBHOOK if config.webhook.is_some() => WEBHOOK,
                _ => return Err(errors::conflict(ErrorCode::NotificationsNotConfigured)),
            };
            (ch, None)
        };

    let token =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let new_id = store::record_manual_retry(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &source,
        channel,
        dest_name.as_deref(),
        &token,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let delivery = store::get_delivery(&mut tx, &member.workspace_id, new_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let pool = state.pool.clone();
    let workspace = member.workspace_id.clone();
    let hooks = test_hooks.map(|Extension(hooks)| hooks);
    tokio::spawn(async move {
        if worker::deliver_due_with_hooks(
            &pool,
            &config,
            seal.as_deref(),
            Some(&workspace),
            hooks.as_ref(),
        )
        .await
        .is_err()
        {
            tracing::warn!("Could not deliver a retried notification");
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(NotificationDeliveryDetail {
            access: member,
            delivery,
        }),
    ))
}

#[utoipa::path(
    put, path = "/api/notifications/settings", operation_id = "putWorkspaceNotificationSettings",
    request_body = UpdateWorkspaceNotificationSettingsRequest,
    responses(
        (status = 200, description = "Workspace reminder defaults saved", body = WorkspaceNotificationSettingsResponse),
        (status = 400, description = "Invalid digest hour, weekly day or due-soon window", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "Workspace notification settings could not be saved", body = ApiError)
    )
)]
pub async fn put_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    payload: Result<Json<UpdateWorkspaceNotificationSettingsRequest>, JsonRejection>,
) -> Result<Json<WorkspaceNotificationSettingsResponse>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.digest_hour_utc > 23 || !(1..=7).contains(&input.weekly_digest_day) {
        return Err(errors::invalid());
    }
    if let Some(days) = input.due_soon_days
        && (days == 0 || days > i16::MAX as u16)
    {
        return Err(errors::invalid());
    }
    let row = store::upsert_workspace_settings(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        input.digest_hour_utc,
        input.weekly_digest_day,
        input.due_soon_days,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let config = runtime_config(&state, config);
    Ok(Json(WorkspaceNotificationSettingsResponse {
        access: member,
        settings: WorkspaceNotificationSettings::of(&config, Some(&row)),
    }))
}

#[utoipa::path(
    post, path = "/api/notifications/destinations", operation_id = "createNotificationDestination",
    description = "Creates a workspace Slack Incoming Webhook, Microsoft Teams Workflows (Adaptive Card v1.4), or signed custom HTTPS webhook destination. Custom webhooks return a one-time `whsec_` signing secret; receivers verify `X-Open-Compliance-Signature: v1=<hex>` (HMAC-SHA256 over `<X-Open-Compliance-Timestamp>.<body>`) in constant time, reject timestamps outside a receiver-chosen replay window, and deduplicate by `X-Open-Compliance-Delivery` (paired with `X-Open-Compliance-Event`).",
    request_body = CreateNotificationDestinationRequest,
    responses(
        (status = 201, description = "Notification destination created; custom webhook returns signingSecret once", body = CreatedNotificationDestination),
        (status = 400, description = "Invalid destination name, events or destination URL (including private/metadata addresses or retired Teams webhooks)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 409, description = "Server encryption secret is not configured (encryption_not_configured)", body = ApiError),
        (status = 500, description = "The notification destination could not be created", body = ApiError)
    )
)]
pub async fn create_destination(
    State(state): State<AppState>,
    headers: HeaderMap,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    test_hooks: Option<Extension<DestinationTestHooks>>,
    payload: Result<Json<CreateNotificationDestinationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreatedNotificationDestination>), AppError> {
    let member = access::current_member(&state, &headers).await?;
    require_non_demo(&member)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let name =
        validation::single_line_text(&input.name, limits::TITLE_MAX).ok_or_else(errors::invalid)?;
    let Some(Extension(seal)) = seal else {
        return Err(errors::conflict(ErrorCode::EncryptionNotConfigured));
    };
    let kind: DestinationKind = input.kind.into();
    let hooks = test_hooks.map(|Extension(hooks)| hooks);
    // Validate and resolve DNS with no database transaction open (AGENTS.md Guard rule).
    let validated =
        destinations::validate_and_resolve_url(kind, &input.url, hooks.as_ref()).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let (destination, plain_secret) = destinations::insert(
        &mut tx,
        &seal,
        CreateInput {
            workspace: &member.workspace_id,
            actor_member_id: &member.member_id,
            name: &name,
            kind,
            validated_url: validated.url(),
            events: &input.events,
            enabled: input.enabled,
        },
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let signing_secret = plain_secret
        .as_ref()
        .map(|secret| secret.as_str().to_owned());
    Ok((
        StatusCode::CREATED,
        Json(CreatedNotificationDestination {
            access: member,
            destination,
            signing_secret,
        }),
    ))
}

#[utoipa::path(
    patch, path = "/api/notifications/destinations/{id}", operation_id = "updateNotificationDestination",
    params(
        ("id" = String, Path, description = "Destination ID")
    ),
    request_body = UpdateNotificationDestinationRequest,
    responses(
        (status = 200, description = "Notification destination updated", body = UpdatedNotificationDestination),
        (status = 400, description = "Invalid destination ID, name or replacement URL", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Destination unavailable in this workspace", body = ApiError),
        (status = 409, description = "Server encryption secret is not configured when updating URL (encryption_not_configured)", body = ApiError),
        (status = 500, description = "The notification destination could not be updated", body = ApiError)
    )
)]
pub async fn update_destination(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    test_hooks: Option<Extension<DestinationTestHooks>>,
    payload: Result<Json<UpdateNotificationDestinationRequest>, JsonRejection>,
) -> Result<Json<UpdatedNotificationDestination>, AppError> {
    let changing_url = payload
        .as_ref()
        .is_ok_and(|Json(input)| input.url.is_some());

    if changing_url {
        let member = access::current_member(&state, &headers).await?;
        require_non_demo(&member)?;
        let Path(raw_id) = path.map_err(|_| errors::invalid())?;
        let id = validation::positive_id(&raw_id)?;
        let Json(input) = payload.map_err(|_| errors::invalid())?;
        let name = input
            .name
            .as_deref()
            .map(|raw| {
                validation::single_line_text(raw, limits::TITLE_MAX).ok_or_else(errors::invalid)
            })
            .transpose()?;
        let raw_url = input.url.as_deref().ok_or_else(errors::invalid)?;
        let Some(Extension(seal)) = seal else {
            return Err(errors::conflict(ErrorCode::EncryptionNotConfigured));
        };
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let kind = destinations::read_kind(&mut conn, &member.workspace_id, id)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
        drop(conn);

        let hooks = test_hooks.map(|Extension(hooks)| hooks);
        // Validate and resolve DNS with no database transaction open (AGENTS.md Guard rule).
        let validated =
            destinations::validate_and_resolve_url(kind, raw_url, hooks.as_ref()).await?;

        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::lock_workspace(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;

        let destination = destinations::update(
            &mut tx,
            Some(&seal),
            UpdateInput {
                workspace: &member.workspace_id,
                id,
                actor_member_id: &member.member_id,
                name: name.as_deref(),
                validated_url: Some(validated.url()),
                events: input.events.as_deref(),
                enabled: input.enabled,
            },
        )
        .await?
        .ok_or_else(errors::not_found)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(UpdatedNotificationDestination {
            access: member,
            destination,
        }));
    }

    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Path(raw_id) = path.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&raw_id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let name = input
        .name
        .as_deref()
        .map(|raw| validation::single_line_text(raw, limits::TITLE_MAX).ok_or_else(errors::invalid))
        .transpose()?;
    let destination = destinations::update(
        &mut tx,
        None,
        UpdateInput {
            workspace: &member.workspace_id,
            id,
            actor_member_id: &member.member_id,
            name: name.as_deref(),
            validated_url: None,
            events: input.events.as_deref(),
            enabled: input.enabled,
        },
    )
    .await?
    .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(UpdatedNotificationDestination {
        access: member,
        destination,
    }))
}

#[utoipa::path(
    post, path = "/api/notifications/destinations/{id}/rotate-secret", operation_id = "rotateNotificationDestinationSecret",
    description = "Replaces a custom webhook destination's signing secret with immediate cutover (no dual-signature overlap window) and returns the new `whsec_` secret once. Subsequent deliveries sign exclusively with the new secret using `X-Open-Compliance-Timestamp`, `X-Open-Compliance-Signature: v1=<hex>` (HMAC-SHA256 over `<timestamp>.<body>`, compared in constant time), `X-Open-Compliance-Delivery`, and `X-Open-Compliance-Event`; receivers enforce a receiver-chosen replay window and deduplicate by delivery ID.",
    params(
        ("id" = String, Path, description = "Custom webhook destination ID")
    ),
    responses(
        (status = 200, description = "Signing secret replaced immediately and returned once", body = RotatedNotificationDestinationSecret),
        (status = 400, description = "Invalid destination ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Destination unavailable in this workspace", body = ApiError),
        (status = 409, description = "Destination is not a custom webhook, or encryption is not configured", body = ApiError),
        (status = 500, description = "The signing secret could not be rotated", body = ApiError)
    )
)]
pub async fn rotate_destination_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
) -> Result<Json<RotatedNotificationDestinationSecret>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Path(raw_id) = path.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&raw_id)?;
    let Some(Extension(seal)) = seal else {
        return Err(errors::conflict(ErrorCode::EncryptionNotConfigured));
    };
    let (destination, secret) =
        destinations::rotate_secret(&mut tx, &seal, &member.workspace_id, id, &member.member_id)
            .await?
            .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RotatedNotificationDestinationSecret {
        access: member,
        destination,
        signing_secret: secret.as_str().to_owned(),
    }))
}

#[utoipa::path(
    delete, path = "/api/notifications/destinations/{id}", operation_id = "deleteNotificationDestination",
    params(
        ("id" = String, Path, description = "Destination ID")
    ),
    responses(
        (status = 200, description = "Notification destination removed; historical delivery rows keep their destination name snapshot", body = RemovedNotificationDestination),
        (status = 400, description = "Invalid destination ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Destination unavailable in this workspace", body = ApiError),
        (status = 500, description = "The notification destination could not be removed", body = ApiError)
    )
)]
pub async fn delete_destination(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<RemovedNotificationDestination>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Path(raw_id) = path.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&raw_id)?;
    if !destinations::delete(&mut tx, &member.workspace_id, id, &member.member_id).await? {
        return Err(errors::not_found());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RemovedNotificationDestination {
        access: member,
        removed_id: id.to_string(),
    }))
}

#[utoipa::path(
    post, path = "/api/notifications/destinations/{id}/test", operation_id = "sendTestNotificationDestination",
    params(
        ("id" = String, Path, description = "Destination ID")
    ),
    responses(
        (status = 202, description = "A test message was queued for immediate delivery to this destination", body = NotificationDeliveryDetail),
        (status = 400, description = "Invalid destination ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Destination unavailable in this workspace", body = ApiError),
        (status = 409, description = "Server encryption secret is not configured or collection is paused", body = ApiError),
        (status = 500, description = "The test message could not be queued", body = ApiError)
    )
)]
pub async fn send_destination_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    config: Option<Extension<Arc<Config>>>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    test_hooks: Option<Extension<DestinationTestHooks>>,
) -> Result<(StatusCode, Json<NotificationDeliveryDetail>), AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Path(raw_id) = path.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&raw_id)?;
    let Some(Extension(seal)) = seal else {
        return Err(errors::conflict(ErrorCode::EncryptionNotConfigured));
    };
    let summary = destinations::get_summary(&mut tx, &member.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let key =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let delivery_id = worker::queue_destination_test(
        &mut tx,
        &member.workspace_id,
        id,
        &summary.name,
        summary.kind.into(),
        &key,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let delivery = store::get_delivery(&mut tx, &member.workspace_id, delivery_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let config = runtime_config(&state, config);
    let pool = state.pool.clone();
    let workspace = member.workspace_id.clone();
    let hooks = test_hooks.map(|Extension(hooks)| hooks);
    tokio::spawn(async move {
        if worker::deliver_due_with_hooks(
            &pool,
            &config,
            Some(&seal),
            Some(&workspace),
            hooks.as_ref(),
        )
        .await
        .is_err()
        {
            tracing::warn!("Could not deliver a destination test notification");
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(NotificationDeliveryDetail {
            access: member,
            delivery,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_page_after_and_channel_use_canonical_validation_and_preserve_error_code() {
        let valid = log_page(Ok(Query(LogQuery {
            after: Some("42".to_owned()),
            status: Some("failed".to_owned()),
            channel: Some("slack".to_owned()),
        })))
        .unwrap();
        assert_eq!(valid.after, Some(42));
        assert_eq!(valid.status, Some("failed"));
        assert_eq!(valid.channel, Some("slack"));

        for bad in ["01", "0", "-1", "+1", "", "abc", "99999999999999999999"] {
            let Err(err) = log_page(Ok(Query(LogQuery {
                after: Some(bad.to_owned()),
                status: None,
                channel: None,
            }))) else {
                panic!("expected invalid_request for {bad}");
            };
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(err.code(), ErrorCode::InvalidRequest, "{bad}");
        }

        for bad_channel in ["", "sms", "pagerduty", "SLACK"] {
            let Err(err) = log_page(Ok(Query(LogQuery {
                after: None,
                status: None,
                channel: Some(bad_channel.to_owned()),
            }))) else {
                panic!("expected invalid_request for channel {bad_channel}");
            };
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad_channel}");
            assert_eq!(err.code(), ErrorCode::InvalidRequest, "{bad_channel}");
        }
    }
}
