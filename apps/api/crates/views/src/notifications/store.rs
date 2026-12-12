use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{message::Message, transport::Failure};
use crate::{
    access::{DEMO_WORKSPACE, Role},
    control_register::TODAY_UTC,
    people::profile_display_name_sql,
    route_guard::ADMINISTER,
};

pub(crate) const EMAIL: &str = "email";
pub(crate) const WEBHOOK: &str = "webhook";
/// Every state a delivery can be in, as stored.
pub(crate) const STATUSES: [&str; 4] = ["pending", "sent", "failed", "suppressed"];

#[derive(FromRow)]
pub(crate) struct Candidate {
    pub(crate) workspace_id: String,
    pub(crate) member_id: String,
    pub(crate) role: Role,
    pub(crate) presets: Vec<crate::capabilities::Preset>,
}

/// Active members whose digest for today has not been prepared, once today's digest hour has
/// passed. Deactivated members are not members any more and are never listed.
pub(crate) async fn digest_candidates(
    connection: &mut PgConnection,
    digest_hour_utc: u8,
    limit: i64,
) -> Result<Vec<Candidate>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT m.workspace_id, m.member_id, m.role, m.presets
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id <> $1 AND p.deactivated_at IS NULL
           AND extract(hour FROM statement_timestamp() AT TIME ZONE 'UTC') >= $2
           AND NOT EXISTS (
               SELECT 1 FROM notification_digests d
               WHERE d.workspace_id = m.workspace_id AND d.member_id = m.member_id
                 AND d.digest_on = {TODAY_UTC})
         ORDER BY m.workspace_id, m.member_id
         LIMIT $3"
    ))
    .bind(DEMO_WORKSPACE)
    .bind(i32::from(digest_hour_utc))
    .bind(limit)
    .fetch_all(connection)
    .await
}

/// Claims today's digest for a member. Exactly one caller per member and UTC day gets the date
/// back; every other caller, concurrent or later, gets nothing.
pub(crate) async fn claim_digest(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<NaiveDate>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "INSERT INTO notification_digests (workspace_id, member_id, digest_on)
         VALUES ($1, $2, {TODAY_UTC})
         ON CONFLICT DO NOTHING
         RETURNING digest_on"
    ))
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
}

pub(crate) struct NewDelivery<'a> {
    pub(crate) workspace: &'a str,
    pub(crate) channel: &'static str,
    pub(crate) recipient: Option<&'a str>,
    pub(crate) dedupe_key: String,
    pub(crate) message: &'a Message,
    /// A delivery known to be impossible is recorded as suppressed straight away.
    pub(crate) suppressed: Option<Failure>,
}

/// Queues one delivery. The same key in the same workspace is queued once.
pub(crate) async fn enqueue(
    connection: &mut PgConnection,
    delivery: NewDelivery<'_>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, recipient_member_id, dedupe_key, message, status, failure, finished_at)
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7::text IS NULL THEN 'pending' ELSE 'suppressed' END, $7,
                 CASE WHEN $7::text IS NULL THEN NULL ELSE statement_timestamp() END)
         ON CONFLICT (workspace_id, dedupe_key) DO NOTHING
         RETURNING id",
    )
    .bind(delivery.workspace)
    .bind(delivery.message.event())
    .bind(delivery.channel)
    .bind(delivery.recipient)
    .bind(&delivery.dedupe_key)
    .bind(DbJson(delivery.message))
    .bind(delivery.suppressed.map(Failure::as_str))
    .fetch_optional(connection)
    .await
}

/// The member's contact address if they are still an active member: `None` when they are
/// not, `Some(None)` when they have no address.
pub(crate) async fn contact(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<Option<String>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT p.contact_email
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND p.deactivated_at IS NULL",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
}

/// The active members who administer the workspace's connectors, whom a collection alert asks
/// to act: those the connector routes admit.
pub(crate) async fn administrators(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT m.member_id
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND {} AND p.deactivated_at IS NULL
         ORDER BY m.member_id",
        ADMINISTER.member_sql("m")
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
}

/// Records when each configured channel was first set up, the first time the server runs with
/// it, and returns those times.
pub(crate) async fn channels_set_up(
    connection: &mut PgConnection,
    channels: &[&str],
) -> Result<Vec<(String, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as(
        "WITH added AS (
             INSERT INTO notification_channels (channel) SELECT unnest($1::text[])
             ON CONFLICT DO NOTHING
             RETURNING channel, set_up_at)
         SELECT channel, set_up_at FROM added
         UNION ALL
         SELECT channel, set_up_at FROM notification_channels WHERE channel = ANY($1)",
    )
    .bind(channels)
    .fetch_all(connection)
    .await
}

#[derive(FromRow)]
pub(crate) struct CollectionAlert {
    pub(crate) id: i64,
    pub(crate) workspace_id: String,
    pub(crate) incomplete_runs: i32,
    pub(crate) raised_at: DateTime<Utc>,
}

/// Takes up to `limit` collection alerts that scheduled collection raised and nobody has
/// handed to delivery yet. Each alert is taken once; the caller queues its messages in the
/// same transaction.
pub(crate) async fn take_collection_alerts(
    connection: &mut PgConnection,
    limit: i64,
) -> Result<Vec<CollectionAlert>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE collection_alerts alert
         SET delivered_at = statement_timestamp()
         FROM (SELECT id FROM collection_alerts
               WHERE delivered_at IS NULL AND workspace_id <> $1
               ORDER BY raised_at, id
               LIMIT $2
               FOR UPDATE SKIP LOCKED) due
         WHERE alert.id = due.id
         RETURNING alert.id, alert.workspace_id, alert.incomplete_runs, alert.raised_at",
    )
    .bind(DEMO_WORKSPACE)
    .bind(limit)
    .fetch_all(connection)
    .await
}

#[derive(FromRow)]
pub(crate) struct Claimed {
    pub(crate) workspace_id: String,
    pub(crate) id: i64,
    pub(crate) channel: String,
    pub(crate) recipient_member_id: Option<String>,
    pub(crate) message: DbJson<Message>,
    pub(crate) attempts: i32,
    pub(crate) now_epoch: i64,
}

/// Leases the next delivery that is due, in one workspace or all, and counts the attempt. The
/// lease covers that one attempt only, so it cannot run out while earlier messages are sent,
/// and two workers never send the same delivery while it runs.
pub(crate) async fn claim_next(
    connection: &mut PgConnection,
    workspace: Option<&str>,
    lease_seconds: i32,
) -> Result<Option<Claimed>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE notification_deliveries d
         SET attempts = d.attempts + 1,
             lease_expires_at = statement_timestamp() + make_interval(secs => $1)
         FROM (SELECT workspace_id, id FROM notification_deliveries
               WHERE status = 'pending' AND next_attempt_at <= statement_timestamp()
                 AND ($2::text IS NULL OR workspace_id = $2)
                 AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())
               ORDER BY next_attempt_at, id
               LIMIT 1
               FOR UPDATE SKIP LOCKED) due
         WHERE d.workspace_id = due.workspace_id AND d.id = due.id
         RETURNING d.workspace_id, d.id, d.channel, d.recipient_member_id, d.message, d.attempts,
                   extract(epoch FROM statement_timestamp())::bigint AS now_epoch",
    )
    .bind(f64::from(lease_seconds))
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Records the result of one attempt. A retryable failure before the last attempt waits
/// `retry_seconds` times the attempts made; the last one is recorded as failed.
pub(crate) async fn finish(
    connection: &mut PgConnection,
    claimed: &Claimed,
    result: Result<(), Failure>,
    max_attempts: u16,
    retry_seconds: f64,
) -> Result<(), sqlx::Error> {
    let (status, failure) = match result {
        Ok(()) => ("sent", None),
        Err(failure) if !failure.retryable() => ("suppressed", Some(failure)),
        Err(failure) if claimed.attempts >= i32::from(max_attempts) => ("failed", Some(failure)),
        Err(failure) => ("pending", Some(failure)),
    };
    sqlx::query(
        "UPDATE notification_deliveries
         SET status = $4, failure = $5, lease_expires_at = NULL,
             next_attempt_at = CASE WHEN $4 = 'pending'
                 THEN statement_timestamp() + make_interval(secs => $6 * attempts) ELSE next_attempt_at END,
             finished_at = CASE WHEN $4 = 'pending' THEN NULL ELSE statement_timestamp() END
         WHERE workspace_id = $1 AND id = $2 AND attempts = $3 AND status = 'pending'",
    )
    .bind(&claimed.workspace_id)
    .bind(claimed.id)
    .bind(claimed.attempts)
    .bind(status)
    .bind(failure.map(Failure::as_str))
    .bind(retry_seconds)
    .execute(connection)
    .await?;
    Ok(())
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Delivery {
    pub(crate) id: i64,
    /// `work_digest`, `collection_incomplete` or `test`.
    pub(crate) event: String,
    /// `email` or `webhook`.
    pub(crate) channel: String,
    #[schema(required = true)]
    pub(crate) recipient_member_id: Option<String>,
    /// The recipient's display name, when they have one.
    #[schema(required = true)]
    pub(crate) recipient_name: Option<String>,
    /// `pending`, `sent`, `failed` or `suppressed`.
    pub(crate) status: String,
    pub(crate) attempts: i32,
    /// Why the last attempt did not deliver, or why the message was suppressed.
    #[schema(required = true)]
    pub(crate) failure: Option<String>,
    pub(crate) created_at: DateTime<Utc>,
    /// When the next attempt is due, while the message is pending.
    #[schema(required = true)]
    pub(crate) next_attempt_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub(crate) finished_at: Option<DateTime<Utc>>,
}

/// One page of the workspace's delivery log, newest first, in one status or all.
pub(crate) async fn log(
    connection: &mut PgConnection,
    workspace: &str,
    status: Option<&str>,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<Delivery>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT d.id, d.event, d.channel, d.recipient_member_id, ",
        profile_display_name_sql!("p"),
        " AS recipient_name,
                d.status, d.attempts, d.failure, d.created_at,
                CASE WHEN d.status = 'pending' THEN d.next_attempt_at END AS next_attempt_at,
                d.finished_at
         FROM notification_deliveries d
         LEFT JOIN workspace_member_profiles p
             ON p.workspace_id = d.workspace_id AND p.member_id = d.recipient_member_id
         WHERE d.workspace_id = $1 AND ($2::bigint IS NULL OR d.id < $2)
           AND ($4::text IS NULL OR d.status = $4)
         ORDER BY d.id DESC
         LIMIT $3"
    ))
    .bind(workspace)
    .bind(before)
    .bind(limit)
    .bind(status)
    .fetch_all(connection)
    .await
}

/// The newest delivery on a channel that was attempted.
#[derive(FromRow)]
pub(crate) struct LastAttempt {
    pub(crate) channel: String,
    pub(crate) status: String,
    pub(crate) failure: Option<String>,
    pub(crate) at: DateTime<Utc>,
}

/// The newest attempted delivery of each channel, across the whole log: messages never
/// attempted (suppressed, or still queued) say nothing about the channel.
pub(crate) async fn last_attempts(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<LastAttempt>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.channel, d.status, d.failure, d.at
         FROM unnest($2::text[]) AS c (channel)
         CROSS JOIN LATERAL (
             SELECT status, failure, coalesce(finished_at, created_at) AS at
             FROM notification_deliveries
             WHERE workspace_id = $1 AND channel = c.channel
               AND status <> 'suppressed' AND attempts > 0
             ORDER BY id DESC
             LIMIT 1) d",
    )
    .bind(workspace)
    .bind([EMAIL, WEBHOOK])
    .fetch_all(connection)
    .await
}
