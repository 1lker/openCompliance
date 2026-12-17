//! Workspace outbound notification destinations (Slack, Microsoft Teams Workflows, and signed
//! custom webhooks): encrypted secret storage, safe target-hint redaction, and database CRUD.
//!
//! Destination URLs (Slack webhook paths and Teams Workflows SAS queries are bearer secrets) and
//! custom webhook signing secrets are sealed at rest with keys derived from
//! `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` (`Purpose::NotificationDestinationUrl` and
//! `Purpose::NotificationWebhookSecret`) and bound to workspace and destination ID AAD matching
//! `open-compliance-api verify-recovery`. Plaintext secrets are wrapped in [`WipedString`] /
//! [`WipedBytes`] and never returned in GET responses, delivery rows, or logs.

use std::{fmt, io, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use url::Url;
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode, access, errors,
    net_guard::{self, DestinationKind, NetGuardError},
    notification_events::NotificationCategory,
    secret_wipe::{WipedBytes, WipedString, wipe_bytes},
    server_secret::{self, EncryptionSecret, Purpose},
};

/// Prefix on generated custom webhook signing secrets so secret scanners recognise them.
pub const WEBHOOK_SECRET_PREFIX: &str = "whsec_";
/// 256-bit random signing secret entropy (matches RFC 2104 / SHA-256 output length).
const WEBHOOK_SECRET_BYTES: usize = 32;

/// Audit event kinds recorded in `access_events` (registered in `0204_notifications_foundation.sql`).
pub const EVENT_DESTINATION_CREATED: &str = "notification_destination_created";
pub const EVENT_DESTINATION_UPDATED: &str = "notification_destination_updated";
pub const EVENT_DESTINATION_REMOVED: &str = "notification_destination_removed";
pub const EVENT_DESTINATION_SECRET_ROTATED: &str = "notification_destination_secret_rotated";
pub const EVENT_SETTINGS_UPDATED: &str = "notification_settings_updated";
pub const EVENT_DELIVERY_RETRIED: &str = "notification_delivery_retried";

/// Injectable DNS lookup hook used strictly by test suites to verify save-time and send-time
/// `net_guard` validation (including DNS rebinding) without external network lookups.
#[cfg(any(test, feature = "test-support"))]
pub type DnsLookupFn = Arc<
    dyn Fn(
            String,
            u16,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = io::Result<Vec<std::net::SocketAddr>>> + Send>,
        > + Send
        + Sync,
>;

/// Test-only runtime hooks for destination DNS resolution and local HTTP forwarding.
///
/// In production builds this type has no public fields or constructors, so `net_guard` always
/// executes with real system DNS and strict HTTPS-only pinned connections.
#[derive(Clone)]
pub struct DestinationTestHooks {
    #[cfg(any(test, feature = "test-support"))]
    pub dns_lookup: DnsLookupFn,
    #[cfg(any(test, feature = "test-support"))]
    pub forward_to: Option<Url>,
    #[cfg(not(any(test, feature = "test-support")))]
    _private: (),
}

/// Server encryption secret wrapper for workspace notification destinations. Key bytes never leave
/// this value and are omitted from `Debug` output.
pub struct NotificationSeal {
    secret: EncryptionSecret,
}

impl fmt::Debug for NotificationSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NotificationSeal(..)")
    }
}

/// Reads `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` at startup. Returns `Ok(None)` when unset so
/// read-only server-env notifications keep working while destination writes answer
/// `409 encryption_not_configured`.
pub fn configure() -> io::Result<Option<Arc<NotificationSeal>>> {
    Ok(server_secret::configure()?.map(|secret| Arc::new(NotificationSeal::from_secret(secret))))
}

impl NotificationSeal {
    pub fn from_secret(secret: EncryptionSecret) -> Self {
        Self { secret }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn derive(secret: &[u8]) -> Self {
        Self::from_secret(EncryptionSecret::from_bytes(secret))
    }

    /// The HMAC-SHA256 tag that makes an email unsubscribe link trustworthy without sign-in.
    pub(crate) fn sign_unsubscribe(&self, payload: &[u8]) -> Vec<u8> {
        self.secret.sign(
            server_secret::HmacPurpose::NotificationUnsubscribeKey,
            payload,
        )
    }

    /// Whether `tag` is [`Self::sign_unsubscribe`]'s tag for `payload`.
    pub(crate) fn verify_unsubscribe(&self, payload: &[u8], tag: &[u8]) -> bool {
        self.secret.verify(
            server_secret::HmacPurpose::NotificationUnsubscribeKey,
            payload,
            tag,
        )
    }

    pub fn seal_url(&self, workspace: &str, id: i64, url: &str) -> Result<Vec<u8>, AppError> {
        let aad = url_aad(workspace, id);
        self.secret
            .seal_for(Purpose::NotificationDestinationUrl, &aad, url.as_bytes())
            .map_err(|_| AppError::internal(ErrorCode::SealFailed))
    }

    pub(crate) fn open_url(&self, workspace: &str, id: i64, sealed: &[u8]) -> Option<WipedString> {
        let aad = url_aad(workspace, id);
        self.secret
            .open_for(Purpose::NotificationDestinationUrl, &aad, sealed, |plain| {
                std::str::from_utf8(plain)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .map(|value| WipedString::new(value.to_owned()))
            })
    }

    pub(crate) fn seal_signing_secret(
        &self,
        workspace: &str,
        id: i64,
        secret: &WipedString,
    ) -> Result<Vec<u8>, AppError> {
        let aad = signing_secret_aad(workspace, id);
        self.secret
            .seal_for(Purpose::NotificationWebhookSecret, &aad, secret.as_bytes())
            .map_err(|_| AppError::internal(ErrorCode::SealFailed))
    }

    pub(crate) fn open_signing_secret(
        &self,
        workspace: &str,
        id: i64,
        sealed: &[u8],
    ) -> Option<WipedBytes> {
        let aad = signing_secret_aad(workspace, id);
        self.secret
            .open_for(Purpose::NotificationWebhookSecret, &aad, sealed, |plain| {
                (!plain.is_empty()).then(|| WipedBytes::new(plain.to_vec()))
            })
    }
}

/// AAD for `notification_destinations.sealed_url` (`{workspace_id}\0dest\0{id}`), matching
/// `0204_notifications_foundation.sql` and `deployment_check/recovery.rs`.
pub(crate) fn url_aad(workspace: &str, id: i64) -> Vec<u8> {
    let id_text = id.to_string();
    let mut aad = Vec::with_capacity(workspace.len() + 6 + id_text.len());
    aad.extend_from_slice(workspace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(b"dest");
    aad.push(0);
    aad.extend_from_slice(id_text.as_bytes());
    aad
}

/// AAD for `notification_destinations.sealed_signing_secret` (`{workspace_id}\0whsec\0{id}`),
/// matching `0204_notifications_foundation.sql` and `deployment_check/recovery.rs`.
pub(crate) fn signing_secret_aad(workspace: &str, id: i64) -> Vec<u8> {
    let id_text = id.to_string();
    let mut aad = Vec::with_capacity(workspace.len() + 7 + id_text.len());
    aad.extend_from_slice(workspace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(b"whsec");
    aad.push(0);
    aad.extend_from_slice(id_text.as_bytes());
    aad
}

/// Generates a fresh 256-bit custom webhook signing secret (`whsec_<64 lowercase hex>`).
pub(crate) fn generate_signing_secret() -> Result<WipedString, AppError> {
    let mut raw = [0u8; WEBHOOK_SECRET_BYTES];
    server_secret::fill_random(&mut raw)
        .map_err(|_| AppError::internal(ErrorCode::EntropyUnavailable))?;
    let mut encoded = String::with_capacity(WEBHOOK_SECRET_PREFIX.len() + WEBHOOK_SECRET_BYTES * 2);
    encoded.push_str(WEBHOOK_SECRET_PREFIX);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    wipe_bytes(&mut raw);
    Ok(WipedString::new(encoded))
}

/// Maps a save-time `net_guard` error to an API `400` error without leaking internal IP details or
/// secret URL paths.
pub(crate) fn map_save_guard_error(error: NetGuardError) -> AppError {
    match error {
        NetGuardError::RetiredTeamsWebhook => errors::invalid_code(ErrorCode::RetiredTeamsWebhook),
        _ => errors::invalid_code(ErrorCode::InvalidEndpointUrl),
    }
}

/// Produces a redacted display hint for a validated destination URL.
///
/// Never includes credentials, query strings, fragments, Slack workspace/channel tokens, Teams
/// Workflows paths and SAS signatures, or custom webhook URL paths.
pub(crate) fn redact_target_hint(kind: DestinationKind, url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    match kind {
        DestinationKind::Slack => {
            let tail = url
                .path_segments()
                .and_then(|mut segments| segments.rfind(|segment| !segment.is_empty()))
                .filter(|segment| {
                    segment.len() >= 8 && segment.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
                .map(|segment| &segment[segment.len() - 4..]);
            match tail {
                Some(last_four) => format!("{authority}/…/{last_four}"),
                None => format!("{authority}/…"),
            }
        }
        DestinationKind::Teams | DestinationKind::Webhook => format!("{authority}/…"),
    }
}

/// Deduplicates event categories into canonical [`NotificationCategory::ALL`] order.
pub(crate) fn normalize_events(events: &[NotificationCategory]) -> Vec<NotificationCategory> {
    NotificationCategory::ALL
        .into_iter()
        .filter(|candidate| events.contains(candidate))
        .collect()
}

/// Outbound workspace destination kind published in OpenAPI.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotificationDestinationKind)]
pub enum DestinationKindParam {
    Slack,
    Teams,
    Webhook,
}

impl From<DestinationKindParam> for DestinationKind {
    fn from(value: DestinationKindParam) -> Self {
        match value {
            DestinationKindParam::Slack => Self::Slack,
            DestinationKindParam::Teams => Self::Teams,
            DestinationKindParam::Webhook => Self::Webhook,
        }
    }
}

impl From<DestinationKind> for DestinationKindParam {
    fn from(value: DestinationKind) -> Self {
        match value {
            DestinationKind::Slack => Self::Slack,
            DestinationKind::Teams => Self::Teams,
            DestinationKind::Webhook => Self::Webhook,
        }
    }
}

/// Masked view of one workspace notification destination. Secret URLs and signing secrets are
/// never included.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NotificationDestination {
    pub id: String,
    pub name: String,
    pub kind: DestinationKindParam,
    /// Redacted host hint safe to display in Settings; never contains full URLs, paths, query
    /// tokens, or credentials.
    pub target_hint: String,
    /// True for custom signed webhooks whose HMAC-SHA256 signing secret is stored sealed.
    pub has_signing_secret: bool,
    /// Workspace event categories routed to this destination.
    pub events: Vec<NotificationCategory>,
    pub record_events: Vec<String>,
    pub enabled: bool,
    /// `paused` when disabled, `delivery_failed` when the newest attempted message failed or was
    /// blocked by the outbound address guard (`blocked_destination`), `needs_attention` when it is
    /// still retrying, otherwise `connected`.
    pub health: &'static str,
    #[schema(required = true)]
    pub last_status: Option<String>,
    #[schema(required = true)]
    pub last_failure: Option<String>,
    #[schema(required = true)]
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct DestinationSummaryRow {
    id: i64,
    name: String,
    kind: String,
    target_hint: String,
    has_signing_secret: bool,
    events: Vec<String>,
    record_events: Vec<String>,
    enabled: bool,
    last_status: Option<String>,
    last_failure: Option<String>,
    last_attempt_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl DestinationSummaryRow {
    fn into_summary(self) -> Result<NotificationDestination, sqlx::Error> {
        let kind = DestinationKind::parse(&self.kind).ok_or_else(|| {
            sqlx::Error::Decode(format!("unknown destination kind: {}", self.kind).into())
        })?;
        let mut events = Vec::with_capacity(self.events.len());
        for raw in self.events {
            let category = NotificationCategory::parse(&raw).ok_or_else(|| {
                sqlx::Error::Decode(format!("unknown destination event category: {raw}").into())
            })?;
            events.push(category);
        }
        let health = if !self.enabled {
            "paused"
        } else {
            match (self.last_status.as_deref(), self.last_failure.as_deref()) {
                (Some("failed"), _) | (Some("suppressed"), Some("blocked_destination")) => {
                    "delivery_failed"
                }
                (Some("pending"), _) => "needs_attention",
                _ => "connected",
            }
        };
        Ok(NotificationDestination {
            id: self.id.to_string(),
            name: self.name,
            kind: kind.into(),
            target_hint: self.target_hint,
            has_signing_secret: self.has_signing_secret,
            events,
            record_events: self.record_events,
            enabled: self.enabled,
            health,
            last_status: self.last_status,
            last_failure: self.last_failure,
            last_attempt_at: self.last_attempt_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Sealed destination record read exclusively by the delivery worker at send time.
pub(crate) struct SealedDestination {
    pub(crate) id: i64,
    pub(crate) kind: DestinationKind,
    pub(crate) enabled: bool,
    pub(crate) sealed_url: Vec<u8>,
    pub(crate) sealed_signing_secret: Option<Vec<u8>>,
}

#[derive(FromRow)]
struct SealedDestinationRow {
    id: i64,
    kind: String,
    enabled: bool,
    sealed_url: Vec<u8>,
    sealed_signing_secret: Option<Vec<u8>>,
}

/// Enabled destination subscribed to a workspace event category, for alert fan-out.
#[derive(FromRow)]
pub(crate) struct SubscribedDestination {
    pub(crate) id: i64,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) created_at: DateTime<Utc>,
}

const DESTINATION_SUMMARY_SELECT: &str = "SELECT d.id, d.name, d.kind, d.target_hint,
            (d.sealed_signing_secret IS NOT NULL) AS has_signing_secret,
            d.events, d.record_events, d.enabled,
            last.status AS last_status,
            last.failure AS last_failure,
            last.at AS last_attempt_at,
            d.created_at, d.updated_at
     FROM notification_destinations d
     LEFT JOIN LATERAL (
         SELECT status, failure, coalesce(finished_at, created_at) AS at
         FROM notification_deliveries
         WHERE workspace_id = d.workspace_id
           AND destination_id = d.id
           AND (status <> 'suppressed' OR failure = 'blocked_destination')
           AND attempts > 0
         ORDER BY id DESC
         LIMIT 1
     ) last ON true";

/// Lists every destination configured in `workspace`, newest first, with masked target hints and
/// health derived from each destination's latest attempted delivery.
pub(crate) async fn list(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<NotificationDestination>, sqlx::Error> {
    let rows: Vec<DestinationSummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{DESTINATION_SUMMARY_SELECT}
         WHERE d.workspace_id = $1
         ORDER BY d.id DESC"
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    rows.into_iter()
        .map(DestinationSummaryRow::into_summary)
        .collect()
}

/// Reads the masked summary of one destination in `workspace`, or `None` when absent.
pub(crate) async fn get_summary(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<NotificationDestination>, sqlx::Error> {
    let row: Option<DestinationSummaryRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{DESTINATION_SUMMARY_SELECT}
         WHERE d.workspace_id = $1 AND d.id = $2"
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await?;
    row.map(DestinationSummaryRow::into_summary).transpose()
}

/// Reads the immutable `kind` of a destination before validating a replacement URL outside a
/// write transaction.
pub(crate) async fn read_kind(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<DestinationKind>, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM notification_destinations
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await?;
    raw.map(|value| {
        DestinationKind::parse(&value)
            .ok_or_else(|| sqlx::Error::Decode(format!("unknown destination kind: {value}").into()))
    })
    .transpose()
}

/// Reads the sealed URL and optional signing secret of one destination for delivery.
pub(crate) async fn load_for_delivery(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<SealedDestination>, sqlx::Error> {
    let row: Option<SealedDestinationRow> = sqlx::query_as(
        "SELECT id, kind, enabled, sealed_url, sealed_signing_secret
         FROM notification_destinations
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await?;
    row.map(|row| {
        let kind = DestinationKind::parse(&row.kind).ok_or_else(|| {
            sqlx::Error::Decode(format!("unknown destination kind: {}", row.kind).into())
        })?;
        Ok(SealedDestination {
            id: row.id,
            kind,
            enabled: row.enabled,
            sealed_url: row.sealed_url,
            sealed_signing_secret: row.sealed_signing_secret,
        })
    })
    .transpose()
}

/// Lists enabled destinations in `workspace` subscribed to `category`, ordered deterministically
/// by ID.
pub(crate) async fn subscribed_for_category(
    connection: &mut PgConnection,
    workspace: &str,
    category: NotificationCategory,
) -> Result<Vec<SubscribedDestination>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, name, kind, created_at
         FROM notification_destinations
         WHERE workspace_id = $1
           AND enabled = true
           AND events @> ARRAY[$2]::text[]
         ORDER BY id",
    )
    .bind(workspace)
    .bind(category.as_str())
    .fetch_all(connection)
    .await
}

fn validate_records(kind: DestinationKind, records: &[String]) -> Result<(), AppError> {
    const TOPICS: &[&str] = &[
        "evidence.submitted",
        "evidence.decided",
        "control.created",
        "control.updated",
        "risk.updated",
        "policy.published",
        "vendor.updated",
        "task.completed",
        "connector.health_changed",
        "check.result_changed",
        "audit.phase_changed",
    ];
    if (!records.is_empty() && kind != DestinationKind::Webhook)
        || records.len() > TOPICS.len()
        || records
            .iter()
            .enumerate()
            .any(|(i, name)| !TOPICS.contains(&name.as_str()) || records[..i].contains(name))
    {
        return Err(errors::invalid());
    }
    Ok(())
}

pub(crate) struct CreateInput<'a> {
    pub(crate) workspace: &'a str,
    pub(crate) actor_member_id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) kind: DestinationKind,
    pub(crate) validated_url: &'a Url,
    pub(crate) record_events: &'a [String],
    pub(crate) events: &'a [NotificationCategory],
    pub(crate) enabled: bool,
}

/// Allocates a destination ID, seals the URL (and a fresh signing secret for custom webhooks)
/// under workspace+ID AAD, inserts the row, and logs `notification_destination_created`.
pub(crate) async fn insert(
    connection: &mut PgConnection,
    seal: &NotificationSeal,
    input: CreateInput<'_>,
) -> Result<(NotificationDestination, Option<WipedString>), AppError> {
    let id: i64 = sqlx::query_scalar(
        "SELECT nextval(pg_get_serial_sequence('notification_destinations', 'id'))",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    validate_records(input.kind, input.record_events)?;
    let sealed_url = seal.seal_url(input.workspace, id, input.validated_url.as_str())?;
    let (plain_secret, sealed_signing_secret) = if input.kind == DestinationKind::Webhook {
        let generated = generate_signing_secret()?;
        let sealed = seal.seal_signing_secret(input.workspace, id, &generated)?;
        (Some(generated), Some(sealed))
    } else {
        (None, None)
    };
    let target_hint = redact_target_hint(input.kind, input.validated_url);
    let event_names: Vec<&'static str> = normalize_events(input.events)
        .into_iter()
        .map(NotificationCategory::as_str)
        .collect();

    sqlx::query(
        "INSERT INTO notification_destinations (
             workspace_id, id, name, kind, target_hint, sealed_url, sealed_signing_secret,
             events, record_events, enabled, created_by_member_id, updated_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)",
    )
    .bind(input.workspace)
    .bind(id)
    .bind(input.name)
    .bind(input.kind.as_str())
    .bind(&target_hint)
    .bind(&sealed_url)
    .bind(sealed_signing_secret.as_deref())
    .bind(&event_names)
    .bind(input.record_events)
    .bind(input.enabled)
    .bind(input.actor_member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    access::event(
        connection,
        input.workspace,
        input.actor_member_id,
        EVENT_DESTINATION_CREATED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let summary = get_summary(connection, input.workspace, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    Ok((summary, plain_secret))
}

pub(crate) struct UpdateInput<'a> {
    pub(crate) workspace: &'a str,
    pub(crate) id: i64,
    pub(crate) actor_member_id: &'a str,
    pub(crate) name: Option<&'a str>,
    pub(crate) validated_url: Option<&'a Url>,
    pub(crate) record_events: Option<&'a [String]>,
    pub(crate) events: Option<&'a [NotificationCategory]>,
    pub(crate) enabled: Option<bool>,
}

#[derive(FromRow)]
struct ExistingDestinationRow {
    name: String,
    kind: String,
    target_hint: String,
    sealed_url: Vec<u8>,
    events: Vec<String>,
    record_events: Vec<String>,
    enabled: bool,
}

/// Updates an existing destination in `workspace`. Omitting `validated_url` keeps the sealed URL
/// untouched; providing `validated_url` re-seals under the same `(workspace, id)` AAD and
/// refreshes `target_hint`.
pub(crate) async fn update(
    connection: &mut PgConnection,
    seal: Option<&NotificationSeal>,
    input: UpdateInput<'_>,
) -> Result<Option<NotificationDestination>, AppError> {
    let existing: Option<ExistingDestinationRow> = sqlx::query_as(
        "SELECT name, kind, target_hint, sealed_url, events, record_events, enabled
         FROM notification_destinations
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(input.workspace)
    .bind(input.id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(existing) = existing else {
        return Ok(None);
    };
    let kind = DestinationKind::parse(&existing.kind)
        .ok_or_else(|| AppError::internal(ErrorCode::AccessUnavailable))?;

    let records = input.record_events.unwrap_or(&existing.record_events);
    validate_records(kind, records)?;
    let next_name = input.name.unwrap_or(&existing.name);
    let (next_hint, next_sealed_url) = if let Some(url) = input.validated_url {
        let seal = seal.ok_or_else(|| errors::conflict(ErrorCode::EncryptionNotConfigured))?;
        let sealed = seal.seal_url(input.workspace, input.id, url.as_str())?;
        let hint = redact_target_hint(kind, url);
        (hint, sealed)
    } else {
        (existing.target_hint, existing.sealed_url)
    };
    let next_events: Vec<String> = match input.events {
        Some(events) => normalize_events(events)
            .into_iter()
            .map(|cat| cat.as_str().to_owned())
            .collect(),
        None => existing.events,
    };
    let next_enabled = input.enabled.unwrap_or(existing.enabled);

    sqlx::query(
        "UPDATE notification_destinations
         SET name = $3,
             target_hint = $4,
             sealed_url = $5,
             events = $6,
             record_events = $9,
             enabled = $7,
             updated_by_member_id = $8,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(input.workspace)
    .bind(input.id)
    .bind(next_name)
    .bind(&next_hint)
    .bind(&next_sealed_url)
    .bind(&next_events)
    .bind(next_enabled)
    .bind(input.actor_member_id)
    .bind(records)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    access::event(
        connection,
        input.workspace,
        input.actor_member_id,
        EVENT_DESTINATION_UPDATED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    get_summary(connection, input.workspace, input.id)
        .await
        .map_err(errors::database_unavailable)
}

/// Rotates a custom webhook's signing secret with immediate cutover (Decision 7), sealing the new
/// secret under `(workspace, id)` AAD and logging `notification_destination_secret_rotated`.
pub(crate) async fn rotate_secret(
    connection: &mut PgConnection,
    seal: &NotificationSeal,
    workspace: &str,
    id: i64,
    actor_member_id: &str,
) -> Result<Option<(NotificationDestination, WipedString)>, AppError> {
    let existing_kind: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM notification_destinations
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(raw_kind) = existing_kind else {
        return Ok(None);
    };
    let kind = DestinationKind::parse(&raw_kind)
        .ok_or_else(|| AppError::internal(ErrorCode::AccessUnavailable))?;
    if kind != DestinationKind::Webhook {
        return Err(errors::conflict(
            ErrorCode::NotificationDestinationNotWebhook,
        ));
    }

    let fresh_secret = generate_signing_secret()?;
    let sealed = seal.seal_signing_secret(workspace, id, &fresh_secret)?;
    sqlx::query(
        "UPDATE notification_destinations
         SET sealed_signing_secret = $3,
             updated_by_member_id = $4,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(&sealed)
    .bind(actor_member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    access::event(
        connection,
        workspace,
        actor_member_id,
        EVENT_DESTINATION_SECRET_ROTATED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let summary = get_summary(connection, workspace, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    Ok(Some((summary, fresh_secret)))
}

/// Removes a destination in `workspace`, leaving historical `notification_deliveries` rows intact
/// (`destination_id = NULL`, `destination_name_snapshot` preserved).
pub(crate) async fn delete(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
    actor_member_id: &str,
) -> Result<bool, AppError> {
    let deleted: Option<i64> = sqlx::query_scalar(
        "DELETE FROM notification_destinations
         WHERE workspace_id = $1 AND id = $2
         RETURNING id",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if deleted.is_none() {
        return Ok(false);
    }

    access::event(
        connection,
        workspace,
        actor_member_id,
        EVENT_DESTINATION_REMOVED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(true)
}

/// Validates a destination URL against `net_guard` (including DNS lookup and public-IP checks).
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) async fn validate_and_resolve_url(
    kind: DestinationKind,
    raw_url: &str,
    _test_hooks: Option<&DestinationTestHooks>,
) -> Result<net_guard::ValidatedHttpTarget, AppError> {
    validate_url_length(raw_url)?;
    net_guard::resolve_and_validate_destination_url(kind, raw_url)
        .await
        .map_err(map_save_guard_error)
}

/// Validates a destination URL against `net_guard`, accepting optional test hooks so integration
/// tests can run deterministically offline without weakening SSRF rules.
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn validate_and_resolve_url(
    kind: DestinationKind,
    raw_url: &str,
    test_hooks: Option<&DestinationTestHooks>,
) -> Result<net_guard::ValidatedHttpTarget, AppError> {
    validate_url_length(raw_url)?;
    match test_hooks {
        Some(hooks) => {
            let lookup = hooks.dns_lookup.clone();
            net_guard::resolve_and_validate_destination_url_with_lookup(
                kind,
                raw_url,
                move |host, port| lookup(host, port),
            )
            .await
            .map_err(map_save_guard_error)
        }
        None => net_guard::resolve_and_validate_destination_url(kind, raw_url)
            .await
            .map_err(map_save_guard_error),
    }
}

fn validate_url_length(raw_url: &str) -> Result<(), AppError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().count() > crate::limits::TEXT_MAX {
        return Err(errors::invalid_code(ErrorCode::InvalidEndpointUrl));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_target_hint_masks_slack_teams_and_webhook_paths_and_queries() {
        let slack =
            Url::parse("https://hooks.slack.com/services/T01234567/B89ABCDEF/secretTokenX9a2")
                .unwrap();
        let slack_hint = redact_target_hint(DestinationKind::Slack, &slack);
        assert_eq!(slack_hint, "hooks.slack.com/…/X9a2");
        assert!(!slack_hint.contains("T01234567"));
        assert!(!slack_hint.contains("B89ABCDEF"));
        assert!(!slack_hint.contains("secretToken"));

        let short_slack = Url::parse("https://hooks.slack.com/services/T1/B2/short").unwrap();
        assert_eq!(
            redact_target_hint(DestinationKind::Slack, &short_slack),
            "hooks.slack.com/…"
        );

        let teams = Url::parse(
            "https://prod-01.westus.logic.azure.com:443/workflows/secret-id/triggers/manual/paths/invoke?api-version=2016-06-01&sig=SUPERSECRET",
        )
        .unwrap();
        let teams_hint = redact_target_hint(DestinationKind::Teams, &teams);
        assert_eq!(teams_hint, "prod-01.westus.logic.azure.com/…");
        assert!(!teams_hint.contains("secret-id"));
        assert!(!teams_hint.contains("SUPERSECRET"));

        let webhook =
            Url::parse("https://alerts.acme.example/hooks/catch/secret-path-token?token=topsecret")
                .unwrap();
        let webhook_hint = redact_target_hint(DestinationKind::Webhook, &webhook);
        assert_eq!(webhook_hint, "alerts.acme.example/…");
        assert!(!webhook_hint.contains("hooks"));
        assert!(!webhook_hint.contains("secret-path-token"));
        assert!(!webhook_hint.contains("topsecret"));

        let webhook_custom_port =
            Url::parse("https://alerts.acme.example:8443/hooks/bearer-token-only").unwrap();
        let webhook_port_hint = redact_target_hint(DestinationKind::Webhook, &webhook_custom_port);
        assert_eq!(webhook_port_hint, "alerts.acme.example:8443/…");
        assert!(!webhook_port_hint.contains("bearer-token-only"));
    }

    #[test]
    fn seal_round_trips_and_matches_recovery_aad_format() {
        let secret = EncryptionSecret::from_bytes(&[42u8; 32]);
        let seal = NotificationSeal::from_secret(EncryptionSecret::from_bytes(&[42u8; 32]));

        let sealed_url = seal
            .seal_url("northwind", 17, "https://hooks.slack.com/services/T/B/S")
            .unwrap();
        assert_eq!(url_aad("northwind", 17), b"northwind\0dest\x0017");
        assert!(secret.can_open(
            Purpose::NotificationDestinationUrl,
            b"northwind\0dest\x0017",
            &sealed_url
        ));
        let opened_url = seal.open_url("northwind", 17, &sealed_url).unwrap();
        assert_eq!(
            opened_url.as_str(),
            "https://hooks.slack.com/services/T/B/S"
        );
        assert!(seal.open_url("other-ws", 17, &sealed_url).is_none());
        assert!(seal.open_url("northwind", 18, &sealed_url).is_none());

        let generated = generate_signing_secret().unwrap();
        assert!(generated.as_str().starts_with(WEBHOOK_SECRET_PREFIX));
        assert_eq!(generated.len(), WEBHOOK_SECRET_PREFIX.len() + 64);
        let sealed_sec = seal
            .seal_signing_secret("northwind", 17, &generated)
            .unwrap();
        assert_eq!(
            signing_secret_aad("northwind", 17),
            b"northwind\0whsec\x0017"
        );
        assert!(secret.can_open(
            Purpose::NotificationWebhookSecret,
            b"northwind\0whsec\x0017",
            &sealed_sec
        ));
        let opened_sec = seal
            .open_signing_secret("northwind", 17, &sealed_sec)
            .unwrap();
        assert_eq!(opened_sec.as_slice(), generated.as_bytes());
        assert!(
            seal.open_signing_secret("northwind", 18, &sealed_sec)
                .is_none()
        );
    }

    #[test]
    fn notification_seal_debug_is_redacted() {
        let seal = NotificationSeal::derive(&[9u8; 32]);
        assert_eq!(format!("{seal:?}"), "NotificationSeal(..)");
    }
}
