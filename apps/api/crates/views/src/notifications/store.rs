use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{Connection, FromRow, PgConnection, types::Json as DbJson};

use open_compliance_core::{mail_language_sql, outbound_mail::OUTSIDE_RETRY_TOTAL_MINUTES};
use utoipa::ToSchema;

use super::{
    choices::{Choice, ChoiceSource},
    config::DEFAULT_WEEKLY_DIGEST_DAY,
    destinations::{EVENT_DELIVERY_RETRIED, EVENT_SETTINGS_UPDATED},
    message::{Message, UpdateLine},
    notice_mail::Said,
    still_open::still_open,
    transport::{AttemptOutcome, Failure},
};
use crate::{
    access::{self, DEMO_WORKSPACE, Member},
    control_register::TODAY_UTC,
    notification_events::NotificationCategory,
    people::profile_display_name_sql,
    route_guard::ADMINISTER,
};

pub(crate) const EMAIL: &str = "email";
pub(crate) const WEBHOOK: &str = "webhook";
pub(crate) const SLACK: &str = "slack";
pub(crate) const TEAMS: &str = "teams";
/// A direct Slack message to one member.
pub(crate) const SLACK_DIRECT: &str = "slack_direct";
/// Every delivery channel admitted by `notification_deliveries`.
pub(crate) const CHANNELS: [&str; 5] = [EMAIL, WEBHOOK, SLACK, TEAMS, SLACK_DIRECT];
/// Whether a message on `channel` is read by its recipient alone; the others reach a shared place.
pub(crate) fn is_personal(channel: &str) -> bool {
    matches!(channel, EMAIL | SLACK_DIRECT)
}
/// Every state a delivery can be in, as stored.
pub(crate) const STATUSES: [&str; 4] = ["pending", "sent", "failed", "suppressed"];

#[derive(FromRow)]
pub(crate) struct Candidate {
    #[sqlx(flatten)]
    pub(crate) member: Member,
    pub(crate) has_workspace_settings: bool,
    pub(crate) workspace_due_soon_days: Option<i16>,
}

/// Active members whose digest for today has not been prepared, once today's digest hour has
/// passed (honoring `workspace_notification_settings.digest_hour_utc` when configured, else the
/// server default). Deactivated members are not members any more and are never listed. A member
/// who turned their digest off is never listed, and one who chose a weekly digest only on the
/// workspace's weekly digest day.
pub(crate) async fn digest_candidates(
    connection: &mut PgConnection,
    digest_hour_utc: u8,
    limit: i64,
) -> Result<Vec<Candidate>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT m.*,
                (ws.workspace_id IS NOT NULL) AS has_workspace_settings,
                ws.due_soon_days AS workspace_due_soon_days
         FROM effective_workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         LEFT JOIN workspace_notification_settings ws ON ws.workspace_id = m.workspace_id
         LEFT JOIN member_notification_settings s
             ON s.workspace_id = m.workspace_id AND s.member_id = m.member_id
         WHERE m.workspace_id <> $1 AND p.deactivated_at IS NULL
           AND extract(hour FROM statement_timestamp() AT TIME ZONE 'UTC')
               >= COALESCE(ws.digest_hour_utc, $2)
           AND COALESCE(s.digest_cadence, 'daily') <> 'off'
           AND (COALESCE(s.digest_cadence, 'daily') = 'daily'
                OR extract(isodow FROM statement_timestamp() AT TIME ZONE 'UTC')
                   = COALESCE(ws.weekly_digest_day, $4))
           AND NOT EXISTS (
               SELECT 1 FROM notification_digests d
               WHERE d.workspace_id = m.workspace_id AND d.member_id = m.member_id
                 AND d.digest_on = {TODAY_UTC})
         ORDER BY m.workspace_id, m.member_id
         LIMIT $3"
    )))
    .bind(DEMO_WORKSPACE)
    .bind(i16::from(digest_hour_utc))
    .bind(limit)
    .bind(i16::from(DEFAULT_WEEKLY_DIGEST_DAY))
    .fetch_all(connection)
    .await
}

/// Keeps an event a member chose to get in their digest until the next one. The same key for
/// the same member is kept once.
pub(crate) async fn add_digest_item(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    category: &str,
    key: &str,
    message: &Message,
) -> Result<bool, sqlx::Error> {
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO notification_digest_items
             (workspace_id, member_id, category, dedupe_key, title, link_path, said)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, member_id, dedupe_key) DO NOTHING
         RETURNING id",
    )
    .bind(workspace)
    .bind(member)
    .bind(category)
    .bind(key)
    .bind(message.digest_line())
    .bind(message.link_path())
    .bind(message.said().map(DbJson))
    .fetch_optional(connection)
    .await?;
    Ok(inserted.is_some())
}

/// An update that waited for a member's digest.
#[derive(FromRow)]
struct DigestItem {
    category: String,
    title: String,
    link_path: String,
    said: Option<DbJson<Said>>,
}

/// Takes every update waiting for a member's digest, oldest first: up to `limit` lines and the
/// count of the rest. All of them are marked as digested, the ones only counted included. An
/// update on something the member may no longer open is left out.
pub(crate) async fn take_digest_items(
    connection: &mut PgConnection,
    member: &Member,
    limit: usize,
) -> Result<(Vec<UpdateLine>, i64), sqlx::Error> {
    let rows: Vec<DigestItem> = sqlx::query_as(
        "WITH taken AS (
             UPDATE notification_digest_items
             SET digested_at = statement_timestamp()
             WHERE workspace_id = $1 AND member_id = $2 AND digested_at IS NULL
             RETURNING id, category, title, link_path, said)
         SELECT category, title, link_path, said FROM taken ORDER BY id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut open = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(category) = NotificationCategory::parse(&row.category)
            && still_open(connection, member, category, &row.link_path).await?
        {
            open.push((category, row));
        }
    }
    let more = open.len().saturating_sub(limit) as i64;
    let lines = open
        .into_iter()
        .take(limit)
        .map(|(category, item)| UpdateLine {
            category: Some(category),
            text: item.title,
            said: item.said.map(|said| said.0),
            link_path: super::message::notification_path(&item.link_path).to_owned(),
        })
        .collect();
    Ok((lines, more))
}

/// Removes digested updates older than the workspace keeps notices. Without a choice they stay.
pub(crate) async fn prune_digest_items(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM notification_digest_items item
         USING workspace_notice_retention own
         WHERE own.workspace_id = item.workspace_id
           AND item.digested_at < statement_timestamp() - make_interval(days => own.retention_days)",
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Claims today's digest for a member. Exactly one caller per member and UTC day gets the date
/// back; every other caller, concurrent or later, gets nothing.
pub(crate) async fn claim_digest(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<NaiveDate>, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO notification_digests (workspace_id, member_id, digest_on)
         VALUES ($1, $2, {TODAY_UTC})
         ON CONFLICT DO NOTHING
         RETURNING digest_on"
    )))
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
}

pub(crate) struct NewDelivery<'a> {
    pub(crate) workspace: &'a str,
    pub(crate) channel: &'static str,
    pub(crate) recipient: Option<&'a str>,
    pub(crate) destination_id: Option<i64>,
    pub(crate) destination_name_snapshot: Option<&'a str>,
    pub(crate) retried_from_delivery_id: Option<i64>,
    pub(crate) dedupe_key: String,
    pub(crate) message: &'a Message,
    /// A delivery known to be impossible is recorded as suppressed straight away.
    pub(crate) suppressed: Option<Failure>,
    /// The member's choice that caused this delivery, for a message sent to a member.
    pub(crate) choice: Option<(Choice, ChoiceSource)>,
}

/// Queues one delivery. The same key in the same workspace is queued once.
pub(crate) async fn enqueue(
    connection: &mut PgConnection,
    delivery: NewDelivery<'_>,
) -> Result<Option<i64>, sqlx::Error> {
    let shared = (!is_personal(delivery.channel)).then(|| delivery.message.shared());
    let message = shared.as_ref().unwrap_or(delivery.message);
    sqlx::query_scalar(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, recipient_member_id, destination_id,
              destination_name_snapshot, retried_from_delivery_id, dedupe_key, message,
              status, failure, finished_at, choice, choice_source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                 CASE WHEN $10::text IS NULL THEN 'pending' ELSE 'suppressed' END, $10,
                 CASE WHEN $10::text IS NULL THEN NULL ELSE statement_timestamp() END,
                 $11, $12)
         ON CONFLICT (workspace_id, dedupe_key) DO NOTHING
         RETURNING id",
    )
    .bind(delivery.workspace)
    .bind(message.event())
    .bind(delivery.channel)
    .bind(delivery.recipient)
    .bind(delivery.destination_id)
    .bind(delivery.destination_name_snapshot)
    .bind(delivery.retried_from_delivery_id)
    .bind(&delivery.dedupe_key)
    .bind(DbJson(message))
    .bind(delivery.suppressed.map(Failure::as_str))
    .bind(delivery.choice.map(|(choice, _)| choice.as_str()))
    .bind(delivery.choice.map(|(_, source)| source.as_str()))
    .fetch_optional(connection)
    .await
}

/// The workspace's name, when it has one.
pub(crate) async fn workspace_name(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT display_name FROM workspaces WHERE id = $1")
        .bind(workspace)
        .fetch_one(connection)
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

/// The language of the emails to a member.
pub(crate) async fn mail_language(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT ",
        mail_language_sql!(),
        " FROM workspace_members m WHERE m.workspace_id = $1 AND m.member_id = $2"
    ))
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await
}

/// The member as their permissions stand now, or nothing when they are not active any more.
pub(crate) async fn active_member(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<Member>, sqlx::Error> {
    sqlx::query_as(
        "SELECT m.*
         FROM effective_workspace_members m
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
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT m.member_id
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND {} AND p.deactivated_at IS NULL
         ORDER BY m.member_id",
        ADMINISTER.member_sql("m")
    )))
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
/// handed to delivery yet, restricted to workspaces that have either a server channel or an
/// enabled destination subscribed to `connector_health`, or that sent direct Slack messages when the
/// alert was raised. Each alert is taken once; the caller
/// queues its messages in the same transaction.
pub(crate) async fn take_collection_alerts(
    connection: &mut PgConnection,
    has_server_channel: bool,
    limit: i64,
) -> Result<Vec<CollectionAlert>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE collection_alerts alert
         SET delivered_at = statement_timestamp()
         FROM (SELECT id FROM collection_alerts ca
               WHERE ca.delivered_at IS NULL AND ca.workspace_id <> $1
                 AND ($3::boolean OR EXISTS (
                     SELECT 1 FROM notification_destinations nd
                     WHERE nd.workspace_id = ca.workspace_id
                       AND nd.enabled = true
                       AND nd.events @> ARRAY['connector_health']::text[]
                 ) OR EXISTS (
                     SELECT 1 FROM workspace_slack_messages direct
                     WHERE direct.workspace_id = ca.workspace_id
                       AND direct.connected_at <= ca.raised_at
                 ))
               ORDER BY ca.raised_at, ca.id
               LIMIT $2
               FOR UPDATE SKIP LOCKED) due
         WHERE alert.id = due.id
         RETURNING alert.id, alert.workspace_id, alert.incomplete_runs, alert.raised_at",
    )
    .bind(DEMO_WORKSPACE)
    .bind(limit)
    .bind(has_server_channel)
    .fetch_all(connection)
    .await
}

#[derive(FromRow)]
pub(crate) struct Claimed {
    pub(crate) workspace_id: String,
    pub(crate) id: i64,
    pub(crate) channel: String,
    pub(crate) recipient_member_id: Option<String>,
    pub(crate) destination_id: Option<i64>,
    pub(crate) destination_name_snapshot: Option<String>,
    pub(crate) message: DbJson<Message>,
    pub(crate) attempts: i32,
    pub(crate) now_epoch: i64,
}

/// Which deliveries a worker takes. Slack is asked for each person before a direct message leaves,
/// so those go on their own and a slow Slack holds up no email, webhook or channel message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    Main,
    SlackDirect,
}

/// The workspaces served lately, in the order in which they get their next turn, and which of them
/// used more than their share of the sending time.
#[derive(Default)]
pub(crate) struct Recent<'a> {
    pub(crate) workspaces: Vec<&'a str>,
    pub(crate) over_share: Vec<bool>,
}

/// Leases the next delivery of a `lane` that is due, in one workspace or in all but the `busy` ones, and counts
/// the attempt. The lease covers that one attempt only, so it cannot run out while earlier messages
/// are sent, and two workers never send the same delivery while it runs. The workspaces over their
/// share come last, in the order of `recent`. Before them, a workspace with a message that did not
/// arrive and waits for its next attempt comes after the others, and those in `recent` follow the
/// ones that are not, in its order.
pub(crate) async fn claim_next(
    connection: &mut PgConnection,
    workspace: Option<&str>,
    busy: &[String],
    recent: &Recent<'_>,
    lane: Lane,
    lease_seconds: i32,
) -> Result<Option<Claimed>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE notification_deliveries d
         SET attempts = d.attempts + 1,
             lease_expires_at = statement_timestamp() + make_interval(secs => $1)
         FROM (SELECT workspace_id, id FROM notification_deliveries candidate
               LEFT JOIN unnest($4::text[], $5::boolean[]) WITH ORDINALITY
                   recent (workspace, over_share, place) ON recent.workspace = workspace_id
               WHERE (candidate.record_key IS NULL OR NOT EXISTS (
                    SELECT FROM notification_deliveries prior
                    WHERE prior.workspace_id = candidate.workspace_id
                      AND prior.destination_id = candidate.destination_id
                      AND prior.record_key = candidate.record_key
                      AND prior.status = 'pending' AND prior.id < candidate.id
               )) AND status = 'pending' AND next_attempt_at <= statement_timestamp()
                 AND ($2::text IS NULL OR workspace_id = $2)
                 AND workspace_id <> ALL($3)
                 AND (channel = 'slack_direct') = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())
               ORDER BY CASE WHEN over_share THEN place END NULLS FIRST, workspace_id IN (
                   SELECT waiting.workspace_id FROM notification_deliveries waiting
                   WHERE waiting.status = 'pending'
                     AND (waiting.channel = 'slack_direct') = $6
                     AND waiting.next_attempt_at > statement_timestamp()
               ), place NULLS FIRST, next_attempt_at, id
               LIMIT 1
               FOR UPDATE OF candidate SKIP LOCKED) due
         WHERE d.workspace_id = due.workspace_id AND d.id = due.id
         RETURNING d.workspace_id, d.id, d.channel, d.recipient_member_id, d.destination_id,
                   d.destination_name_snapshot, d.message, d.attempts,
                   extract(epoch FROM statement_timestamp())::bigint AS now_epoch",
    )
    .bind(f64::from(lease_seconds))
    .bind(workspace)
    .bind(busy)
    .bind(&recent.workspaces)
    .bind(&recent.over_share)
    .bind(lane == Lane::SlackDirect)
    .fetch_optional(connection)
    .await
}

/// Records the result of one attempt. A retryable failure before the last attempt waits
/// `retry_seconds` times the attempts made; the last one is recorded as failed. The updates of a
/// digest that a passing fault kept from its member wait for the next one.
pub(crate) async fn finish(
    connection: &mut PgConnection,
    claimed: &Claimed,
    outcome: AttemptOutcome,
    max_attempts: u16,
    retry_seconds: f64,
) -> Result<(), sqlx::Error> {
    let (status, failure) = match outcome.result {
        Ok(()) => ("sent", None),
        Err(failure) if !failure.retryable() => ("suppressed", Some(failure)),
        Err(failure) if claimed.attempts >= i32::from(max_attempts) => ("failed", Some(failure)),
        Err(failure) => ("pending", Some(failure)),
    };
    let mut tx = connection.begin().await?;
    let recorded = sqlx::query(
        "UPDATE notification_deliveries
         SET status = $4, failure = $5, http_status = $7, lease_expires_at = NULL,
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
    .bind(outcome.http_status)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if recorded > 0 && status == "failed" && failure.is_some_and(Failure::passes) {
        return_digest_items(&mut tx, claimed).await?;
    }
    tx.commit().await
}

/// Lets the updates of a digest that reached its member on no channel wait for their next digest.
/// Any other delivery is left alone, a digest an administrator sent again by hand included. An update
/// whose first digest is older than email to people without an account is tried ends here: each new
/// digest would only add to the same list.
async fn return_digest_items(
    connection: &mut PgConnection,
    claimed: &Claimed,
) -> Result<(), sqlx::Error> {
    // The digest's row is held, so that of two channels failing at once the later sees the earlier.
    let digest: Option<(String, NaiveDate, DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT digest.member_id, digest.digest_on, digest.prepared_at, delivery.created_at
         FROM notification_deliveries delivery
         JOIN notification_digests digest
           ON digest.workspace_id = delivery.workspace_id
          AND digest.member_id = delivery.recipient_member_id
          AND delivery.dedupe_key = concat_ws(
              ':', 'work_digest', digest.digest_on, delivery.channel, digest.member_id)
         WHERE delivery.workspace_id = $1 AND delivery.id = $2
         FOR UPDATE OF digest",
    )
    .bind(&claimed.workspace_id)
    .bind(claimed.id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((member, day, prepared_at, queued_at)) = digest else {
        return Ok(());
    };
    // One transaction prepares a digest, takes its updates and queues it, in this order.
    sqlx::query(
        "UPDATE notification_digest_items item SET digested_at = NULL
         WHERE item.workspace_id = $1 AND item.member_id = $2
           AND item.digested_at BETWEEN $4 AND $5
           AND NOT EXISTS (
               SELECT FROM notification_digests first
               WHERE first.workspace_id = item.workspace_id AND first.member_id = item.member_id
                 AND first.prepared_at >= item.occurred_at
                 AND first.prepared_at < statement_timestamp() - make_interval(mins => $8))
           AND NOT EXISTS (
               SELECT FROM notification_deliveries other
               WHERE other.workspace_id = item.workspace_id AND other.status IN ('pending', 'sent')
                 AND other.dedupe_key IN (
                     concat_ws(':', 'work_digest', $3::date, $6::text, item.member_id),
                     concat_ws(':', 'work_digest', $3::date, $7::text, item.member_id)))",
    )
    .bind(&claimed.workspace_id)
    .bind(member)
    .bind(day)
    .bind(prepared_at)
    .bind(queued_at)
    .bind(EMAIL)
    .bind(WEBHOOK)
    .bind(OUTSIDE_RETRY_TOTAL_MINUTES)
    .execute(connection)
    .await?;
    Ok(())
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Delivery {
    pub(crate) id: i64,
    /// `work_digest`, `collection_incomplete`, `policy_acknowledgement_reminder` or `test`.
    pub(crate) event: String,
    /// `email`, `webhook`, `slack`, `teams` or `slack_direct` (a direct message to the recipient).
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
    /// Workspace destination ID when delivered to a UI-configured destination; null for server
    /// environment channels or after the destination is removed.
    #[schema(required = false)]
    pub(crate) destination_id: Option<String>,
    /// Current or historical name of the targeted workspace destination.
    #[schema(required = false)]
    pub(crate) destination_name: Option<String>,
    /// Numeric HTTP status code returned by the remote destination on the newest attempt.
    #[schema(required = false)]
    pub(crate) http_status: Option<i16>,
    /// Original failed delivery ID when this row was queued by a manual retry.
    #[schema(required = false)]
    pub(crate) retried_from_delivery_id: Option<i64>,
    /// The recipient's choice that caused this message: `immediate`, `digest` or `off` (a
    /// suppressed message the member turned off). Null for workspace alerts and tests.
    #[schema(required = false)]
    pub(crate) choice: Option<String>,
    /// Whose choice it was: `member`, `workspace` (the workspace default) or `role` (the
    /// product's default for the member's role).
    #[schema(required = false)]
    pub(crate) choice_source: Option<String>,
}

/// One page of the workspace's delivery log, newest first, optionally filtered by status and
/// channel.
pub(crate) async fn log(
    connection: &mut PgConnection,
    workspace: &str,
    status: Option<&str>,
    channel: Option<&str>,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<Delivery>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT d.id, d.event, d.channel, d.recipient_member_id, ",
        profile_display_name_sql!("p"),
        " AS recipient_name,
                d.status, d.attempts, d.failure, d.created_at,
                CASE WHEN d.status = 'pending' THEN d.next_attempt_at END AS next_attempt_at,
                d.finished_at,
                d.destination_id::text AS destination_id,
                COALESCE(nd.name, d.destination_name_snapshot) AS destination_name,
                d.http_status, d.retried_from_delivery_id, d.choice, d.choice_source
         FROM notification_deliveries d
         LEFT JOIN workspace_member_profiles p
             ON p.workspace_id = d.workspace_id AND p.member_id = d.recipient_member_id
         LEFT JOIN notification_destinations nd
             ON nd.workspace_id = d.workspace_id AND nd.id = d.destination_id
         WHERE d.workspace_id = $1 AND ($2::bigint IS NULL OR d.id < $2)
           AND ($4::text IS NULL OR d.status = $4)
           AND ($5::text IS NULL OR d.channel = $5)
         ORDER BY d.id DESC
         LIMIT $3"
    ))
    .bind(workspace)
    .bind(before)
    .bind(limit)
    .bind(status)
    .bind(channel)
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

/// The newest attempted delivery of each of these channels without a destination, across the whole log:
/// messages never attempted (suppressed, or still queued) say nothing about the channel, and
/// workspace-configured destinations — including deleted ones whose `destination_id` was cleared
/// while keeping `destination_name_snapshot` — track their own health separately.
pub(crate) async fn last_attempts(
    connection: &mut PgConnection,
    workspace: &str,
    channels: &[&str],
) -> Result<Vec<LastAttempt>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.channel, d.status, d.failure, d.at
         FROM unnest($2::text[]) AS c (channel)
         CROSS JOIN LATERAL (
             SELECT status, failure, coalesce(finished_at, created_at) AS at
             FROM notification_deliveries
             WHERE workspace_id = $1 AND channel = c.channel
               AND destination_id IS NULL
               AND destination_name_snapshot IS NULL
               AND (status <> 'suppressed' OR failure = 'blocked_destination')
               AND attempts > 0
             ORDER BY id DESC
             LIMIT 1) d",
    )
    .bind(workspace)
    .bind(channels)
    .fetch_all(connection)
    .await
}

/// Reads a single delivery row in `workspace`, or `None` when absent or belonging to another
/// workspace. Never returns secrets or remote response bodies.
pub(crate) async fn get_delivery(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<Delivery>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT d.id, d.event, d.channel, d.recipient_member_id, ",
        profile_display_name_sql!("p"),
        " AS recipient_name,
                d.status, d.attempts, d.failure, d.created_at,
                CASE WHEN d.status = 'pending' THEN d.next_attempt_at END AS next_attempt_at,
                d.finished_at,
                d.destination_id::text AS destination_id,
                COALESCE(nd.name, d.destination_name_snapshot) AS destination_name,
                d.http_status, d.retried_from_delivery_id, d.choice, d.choice_source
         FROM notification_deliveries d
         LEFT JOIN workspace_member_profiles p
             ON p.workspace_id = d.workspace_id AND p.member_id = d.recipient_member_id
         LEFT JOIN notification_destinations nd
             ON nd.workspace_id = d.workspace_id AND nd.id = d.destination_id
         WHERE d.workspace_id = $1 AND d.id = $2"
    ))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
}

/// Stored fields of an existing delivery inspected before creating a manual retry row.
#[derive(FromRow)]
pub(crate) struct RetrySource {
    pub(crate) id: i64,
    pub(crate) channel: String,
    pub(crate) recipient_member_id: Option<String>,
    pub(crate) destination_id: Option<i64>,
    pub(crate) destination_name_snapshot: Option<String>,
    pub(crate) message: DbJson<Message>,
    pub(crate) status: String,
}

/// Reads a delivery row for manual retry inside the write transaction.
pub(crate) async fn load_for_retry(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<RetrySource>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, channel, recipient_member_id, destination_id, destination_name_snapshot,
                message, status
         FROM notification_deliveries
         WHERE workspace_id = $1 AND id = $2
         FOR SHARE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
}

/// Inserts a new pending retry row referencing `source.id`, leaving the original failed delivery
/// immutable, and records `notification_delivery_retried` in `access_events`.
pub(crate) async fn record_manual_retry(
    connection: &mut PgConnection,
    workspace: &str,
    actor_member_id: &str,
    source: &RetrySource,
    channel: &'static str,
    destination_name: Option<&str>,
    token: &str,
) -> Result<i64, sqlx::Error> {
    let inserted = enqueue(
        connection,
        NewDelivery {
            workspace,
            channel,
            recipient: source.recipient_member_id.as_deref(),
            destination_id: source.destination_id,
            destination_name_snapshot: destination_name
                .or(source.destination_name_snapshot.as_deref()),
            retried_from_delivery_id: Some(source.id),
            dedupe_key: format!("retry:{}:{token}", source.id),
            message: &source.message.0,
            suppressed: None,
            choice: None,
        },
    )
    .await?
    .ok_or(sqlx::Error::RowNotFound)?;

    access::event(
        connection,
        workspace,
        actor_member_id,
        EVENT_DELIVERY_RETRIED,
        None,
    )
    .await?;
    Ok(inserted)
}

/// Persisted workspace reminder defaults from `workspace_notification_settings`.
#[derive(FromRow)]
pub(crate) struct WorkspaceSettingsRow {
    pub(crate) digest_hour_utc: i16,
    pub(crate) weekly_digest_day: i16,
    pub(crate) due_soon_days: Option<i16>,
    pub(crate) updated_at: DateTime<Utc>,
}

pub(crate) async fn workspace_settings(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<WorkspaceSettingsRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT digest_hour_utc, weekly_digest_day, due_soon_days, updated_at
         FROM workspace_notification_settings
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn upsert_workspace_settings(
    connection: &mut PgConnection,
    workspace: &str,
    actor_member_id: &str,
    digest_hour_utc: u8,
    weekly_digest_day: u8,
    due_soon_days: Option<u16>,
) -> Result<WorkspaceSettingsRow, sqlx::Error> {
    let due_soon_i16 = due_soon_days.map(|days| i16::try_from(days).unwrap_or(i16::MAX));
    let row: WorkspaceSettingsRow = sqlx::query_as(
        "INSERT INTO workspace_notification_settings (
             workspace_id, digest_hour_utc, weekly_digest_day, due_soon_days,
             updated_by_member_id, updated_at
         )
         VALUES ($1, $2, $3, $4, $5, statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE
             SET digest_hour_utc = EXCLUDED.digest_hour_utc,
                 weekly_digest_day = EXCLUDED.weekly_digest_day,
                 due_soon_days = EXCLUDED.due_soon_days,
                 updated_by_member_id = EXCLUDED.updated_by_member_id,
                 updated_at = statement_timestamp()
         RETURNING digest_hour_utc, weekly_digest_day, due_soon_days, updated_at",
    )
    .bind(workspace)
    .bind(i16::from(digest_hour_utc))
    .bind(i16::from(weekly_digest_day))
    .bind(due_soon_i16)
    .bind(actor_member_id)
    .fetch_one(&mut *connection)
    .await?;

    access::event(
        connection,
        workspace,
        actor_member_id,
        EVENT_SETTINGS_UPDATED,
        None,
    )
    .await?;
    Ok(row)
}
