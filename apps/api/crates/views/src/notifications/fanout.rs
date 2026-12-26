//! Delivers the events domain writes put in the `notification_events` outbox: to each member the
//! event concerns, as that member chose (as it happens, in their digest, or not at all), and once
//! to each workspace destination subscribed to the event's category.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool, types::Json as DbJson};

use open_compliance_core::{
    email_page::RowIcon,
    notices::{REPORT_OUTCOME, UNASSIGNED},
    outcome::Outcome,
};

use super::{
    choices,
    config::Config,
    destinations, inbox,
    message::{Ask, Failures, Message, NEW_HIRE_OVERDUE, OFFBOARDING_OVERDUE, format_date},
    notice_mail::Said,
    slack_direct,
    store::{self, NewDelivery},
    transport::Failure,
    worker::{self, BeforeSetup},
};
use crate::{
    access::{DEMO_WORKSPACE, Member},
    my_work,
    notification_events::{
        ACCESS_REQUEST_TARGET, NotificationCategory, NotificationEventKind,
        POLICY_EXCEPTION_TARGET, RecipientScope,
    },
};

/// Events handled per call.
const EVENTS_PER_RUN: i64 = 50;
/// A batch names this many of its records; the rest are counted.
const BATCH_ITEMS_LISTED: usize = 10;
/// Attempts before an event that keeps failing is set aside.
const MAX_EVENT_ATTEMPTS: i32 = 5;
/// Wait before retrying an event, times the attempts made.
const EVENT_RETRY_SECONDS: f64 = 60.0;

#[derive(Clone, FromRow)]
struct EventRow {
    workspace_id: String,
    id: i64,
    event_kind: String,
    category: String,
    batch_key: Option<String>,
    actor_member_id: Option<String>,
    target_kind: String,
    target_id: String,
    target_title: String,
    link_path: String,
    recipient_scope: DbJson<RecipientScope>,
    payload: DbJson<Value>,
    occurred_at: DateTime<Utc>,
    attempts: i32,
    next_attempt_at: DateTime<Utc>,
}

/// Hands up to one page of due outbox events to delivery and returns how many it handled. Each
/// event (or batch of events sharing a batch key) is handled in its own transaction, so one that
/// fails is retried later without holding back the rest.
pub async fn run_once(pool: &PgPool, config: &Config) -> Result<usize, sqlx::Error> {
    let mut handled = 0;
    while handled < EVENTS_PER_RUN as usize {
        let mut tx = pool.begin().await?;
        let Some(first) = claim_next(&mut tx).await? else {
            tx.commit().await?;
            break;
        };
        let events = match first.batch_key.as_deref() {
            Some(batch_key) => {
                let mut batch = claim_batch(&mut tx, &first, batch_key).await?;
                if !batch.iter().any(|event| event.id == first.id) {
                    batch.insert(0, first.clone());
                }
                batch
            }
            None => vec![first.clone()],
        };
        let ids: Vec<i64> = events.iter().map(|event| event.id).collect();
        let mut savepoint = sqlx::Acquire::begin(&mut *tx).await?;
        match deliver(&mut savepoint, config, &events).await {
            Ok(Handed::ToAll) => {
                savepoint.commit().await?;
                mark_processed(&mut tx, &first.workspace_id, &ids).await?;
            }
            // Queued for the others; the retry finds those by their keys and adds only the rest.
            Ok(Handed::ToSome) => {
                savepoint.commit().await?;
                mark_failed_attempt(&mut tx, &first.workspace_id, &ids).await?;
            }
            Err(error) => {
                savepoint.rollback().await?;
                tracing::warn!(?error, "Could not hand a notification event to delivery");
                mark_failed_attempt(&mut tx, &first.workspace_id, &ids).await?;
            }
        }
        tx.commit().await?;
        handled += ids.len();
    }
    if handled > 0 {
        let mut connection = pool.acquire().await?;
        store::prune_digest_items(&mut connection).await?;
        inbox::prune(&mut connection).await?;
    }
    Ok(handled)
}

const EVENT_COLUMNS: &str = "workspace_id, id, event_kind, category, batch_key, actor_member_id,
    target_kind, target_id, target_title, link_path, recipient_scope, payload, occurred_at,
    attempts, next_attempt_at";

async fn claim_next(connection: &mut PgConnection) -> Result<Option<EventRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {EVENT_COLUMNS}
         FROM notification_events
         WHERE processed_at IS NULL AND failed_at IS NULL
           AND next_attempt_at <= statement_timestamp() AND workspace_id <> $1
         ORDER BY next_attempt_at, occurred_at, id
         LIMIT 1
         FOR UPDATE SKIP LOCKED"
    )))
    .bind(DEMO_WORKSPACE)
    .fetch_optional(connection)
    .await
}

/// The events that go out as one message with `first`. Those of an earlier attempt share its time and
/// may already have reached some members under the key of that message, so only they are tried again
/// together: an event added since goes out on its own, or those members would never hear of it.
async fn claim_batch(
    connection: &mut PgConnection,
    first: &EventRow,
    batch_key: &str,
) -> Result<Vec<EventRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {EVENT_COLUMNS}
         FROM notification_events
         WHERE workspace_id = $1 AND batch_key = $2
           AND processed_at IS NULL AND failed_at IS NULL
           AND attempts = $3 AND ($3 = 0 OR next_attempt_at = $4)
         ORDER BY occurred_at, id
         FOR UPDATE SKIP LOCKED"
    )))
    .bind(&first.workspace_id)
    .bind(batch_key)
    .bind(first.attempts)
    .bind(first.next_attempt_at)
    .fetch_all(connection)
    .await
}

async fn mark_processed(
    connection: &mut PgConnection,
    workspace: &str,
    ids: &[i64],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notification_events
         SET processed_at = statement_timestamp(), lease_expires_at = NULL
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(workspace)
    .bind(ids)
    .execute(connection)
    .await?;
    Ok(())
}

async fn mark_failed_attempt(
    connection: &mut PgConnection,
    workspace: &str,
    ids: &[i64],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notification_events
         SET attempts = attempts + 1,
             next_attempt_at = statement_timestamp()
                 + make_interval(secs => $3 * (attempts + 1)),
             failed_at = CASE WHEN attempts + 1 >= $4 THEN statement_timestamp() END
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(workspace)
    .bind(ids)
    .bind(EVENT_RETRY_SECONDS)
    .bind(MAX_EVENT_ATTEMPTS)
    .execute(connection)
    .await?;
    Ok(())
}

/// Whether an event reached every member it concerns.
enum Handed {
    ToAll,
    ToSome,
}

async fn deliver(
    connection: &mut PgConnection,
    config: &Config,
    events: &[EventRow],
) -> Result<Handed, sqlx::Error> {
    let first = &events[0];
    let (Some(kind), Some(category)) = (
        NotificationEventKind::parse(&first.event_kind),
        NotificationCategory::parse(&first.category),
    ) else {
        return Ok(Handed::ToAll);
    };
    let key = format!("event:{}", first.id);
    let workspace = first.workspace_id.as_str();

    // Every recipient is queued even when the server sends no email: the event still goes to
    // their in-app inbox when they keep it there.
    let mut handed = Handed::ToAll;
    let mut own_events: BTreeMap<String, Vec<EventRow>> = BTreeMap::new();
    let same_recipients = |a: &EventRow, b: &EventRow| {
        a.recipient_scope.0 == b.recipient_scope.0 && a.actor_member_id == b.actor_member_id
    };
    for group in events.chunk_by(same_recipients) {
        for member in recipients(connection, &group[0], category).await? {
            own_events
                .entry(member)
                .or_default()
                .extend_from_slice(group);
        }
    }
    let slack_connected_at = slack_direct::connected_at(connection, workspace).await?;
    let before_setup = BeforeSetup::slack(slack_connected_at, first.occurred_at);
    for (member, events) in own_events {
        let mut own = sqlx::Acquire::begin(&mut *connection).await?;
        let queued = async {
            let mut message = message_for(kind, category, &events);
            if kind == NotificationEventKind::Assignment {
                message.ask(asks(&mut own, workspace, &member, &events).await?);
            }
            worker::queue_for(
                &mut own,
                config,
                workspace,
                &member,
                &key,
                &message,
                before_setup,
            )
            .await
        }
        .await;
        match queued {
            Ok(_) => own.commit().await?,
            Err(error) => {
                own.rollback().await?;
                tracing::warn!(?error, "Could not queue a notification for one member");
                handed = Handed::ToSome;
            }
        }
    }

    let message = message_for(kind, category, events);
    for destination in
        destinations::subscribed_for_category(connection, workspace, category).await?
    {
        let Some(channel) = worker::channel_str_for_kind(&destination.kind) else {
            continue;
        };
        let suppressed =
            (first.occurred_at < destination.created_at).then_some(Failure::BeforeSetup);
        let _ = store::enqueue(
            connection,
            NewDelivery {
                workspace,
                channel,
                recipient: None,
                destination_id: Some(destination.id),
                destination_name_snapshot: Some(&destination.name),
                retried_from_delivery_id: None,
                dedupe_key: format!("{key}:dest:{}", destination.id),
                message: &message,
                suppressed,
                choice: None,
            },
        )
        .await?;
    }
    Ok(handed)
}

/// What each assignment a message names asks of `member`, and by when.
async fn asks(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    events: &[EventRow],
) -> Result<Vec<Option<Ask>>, sqlx::Error> {
    let due = my_work::sources::assigned_due_days(connection, workspace, member).await?;
    Ok(events
        .iter()
        .take(BATCH_ITEMS_LISTED)
        .map(|event| {
            let due_on = due
                .get(&(event.target_kind.clone(), event.target_id.clone()))
                .copied();
            let still_theirs = due_on.is_some()
                || !my_work::sources::ALWAYS_DATED.contains(&event.target_kind.as_str());
            still_theirs.then(|| Ask {
                of: event.target_kind.clone(),
                due_on,
            })
        })
        .collect())
}

/// The active members an event concerns, without whoever caused it. A workspace-wide event goes
/// to the members whose role it can reach; an event naming its recipients goes to those still
/// active.
async fn recipients(
    connection: &mut PgConnection,
    event: &EventRow,
    category: NotificationCategory,
) -> Result<Vec<String>, sqlx::Error> {
    let members: Vec<Member> = sqlx::query_as(
        "SELECT m.*
         FROM effective_workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND p.deactivated_at IS NULL
         ORDER BY m.member_id",
    )
    .bind(&event.workspace_id)
    .fetch_all(&mut *connection)
    .await?;
    let named: Option<BTreeSet<String>> = match &event.recipient_scope.0 {
        RecipientScope::Members { ids } => Some(ids.iter().cloned().collect()),
        RecipientScope::EngagementReviewers { engagement_id } => Some(
            sqlx::query_scalar::<_, String>(
                "SELECT member_id FROM audit_engagement_reviewers
                 WHERE workspace_id = $1 AND engagement_id = $2 AND removed_at IS NULL",
            )
            .bind(&event.workspace_id)
            .bind(engagement_id)
            .fetch_all(&mut *connection)
            .await?
            .into_iter()
            .collect(),
        ),
        RecipientScope::Capability { .. } | RecipientScope::Workspace => None,
    };
    Ok(members
        .into_iter()
        .filter(|member| event.actor_member_id.as_deref() != Some(member.member_id.as_str()))
        .filter(|member| match &event.recipient_scope.0 {
            RecipientScope::Members { .. } | RecipientScope::EngagementReviewers { .. } => named
                .as_ref()
                .is_some_and(|named| named.contains(&member.member_id)),
            RecipientScope::Capability { name } => member.reach(*name).is_some(),
            RecipientScope::Workspace => choices::eligible(category, member),
        })
        .map(|member| member.member_id)
        .collect())
}

fn payload_text<'a>(event: &'a EventRow, key: &str) -> Option<&'a str> {
    event.payload.0.get(key).and_then(Value::as_str)
}

/// Whether the work came back while the member who was asked for it has left.
fn is_unassigned(event: &EventRow) -> bool {
    event.payload.0.get(UNASSIGNED) == Some(&Value::Bool(true))
}

/// A day an event carries under `key`, as its headline reads it.
fn day_in_words(event: &EventRow, key: &str) -> Option<String> {
    let day = payload_text(event, key)?;
    let words = day
        .parse::<chrono::NaiveDate>()
        .map_or_else(|_| day.to_owned(), format_date);
    Some(words)
}

/// The kind of work that lists vendors whose public signals changed. A link that names it opens only
/// for those who may read the signals.
pub(super) const VENDOR_SIGNALS: &str = "vendor_signal_change";

/// A vendor with what changed in its public signals.
fn vendor_signal_line(event: &EventRow) -> String {
    let title = event.target_title.trim();
    match payload_text(event, "summary") {
        Some(summary) => format!("{title}: {summary}"),
        None => title.to_owned(),
    }
}

/// Each change of a vendor's public signals, with the source and the day it was read.
fn vendor_signal_changes(event: &EventRow) -> impl Iterator<Item = String> + '_ {
    let title = event.target_title.trim();
    let changes = event.payload.0.get("changes").and_then(Value::as_array);
    changes
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(move |change| format!("{title}: {change}"))
}

/// The words of [`vendor_signal_line`]. An event stored before the changes were listed on their own has none.
fn vendor_signal_said(event: &EventRow) -> Option<Said> {
    let mut signals = vendor_signals(event);
    let first = signals.next()?;
    let others = signals.count();
    let said = Said::about("signal", event.target_title.trim());
    Some(if others == 0 {
        Said {
            signal: first.signal,
            ..said
        }
    } else {
        Said {
            count: Some(others as i64 + 1),
            ..said
        }
    })
}

/// Each change of a vendor's public signals in parts, in the order of [`vendor_signal_changes`].
fn vendor_signals(event: &EventRow) -> impl Iterator<Item = Said> + '_ {
    let signals = event.payload.0.get("signals").and_then(Value::as_array);
    signals.into_iter().flatten().map(|signal| {
        let text = |key: &str| signal.get(key).and_then(Value::as_str);
        Said {
            signal: text("kind").map(str::to_owned),
            domain: text("domain").map(str::to_owned),
            date: text("foundOn").and_then(|day| day.parse().ok()),
            ..Said::about("signal_line", event.target_title.trim())
        }
    })
}

/// Whether the check of a `check_failed` event was left undecided for lack of evidence, not failed.
fn is_undecided(event: &EventRow) -> bool {
    payload_text(event, "status") == Some(Outcome::InsufficientEvidence.as_str())
}

/// The failed or undecided checks by test and provider, in the order they came.
fn failures(events: &[EventRow]) -> Vec<Failures> {
    let mut failures: Vec<Failures> = Vec::new();
    for event in events {
        let title = event.target_title.trim();
        let provider = payload_text(event, "providerName");
        match failures
            .iter_mut()
            .find(|known| known.title == title && known.provider.as_deref() == provider)
        {
            Some(known) => known.count += 1,
            None => failures.push(Failures {
                title: title.to_owned(),
                count: 1,
                undecided: is_undecided(event),
                provider: provider.map(str::to_owned),
                icon: payload_text(event, "provider").map_or(RowIcon::Check, provider_icon),
            }),
        }
    }
    failures
}

/// The picture for what a provider's checks read: code, people or what runs in a cloud.
fn provider_icon(provider: &str) -> RowIcon {
    match provider {
        "github" | "gitlab" | "bitbucket" | "azure_devops" => RowIcon::Branch,
        "google_workspace" | "okta" | "entra" | "jumpcloud" | "auth0" | "clerk" | "onepassword" => {
            RowIcon::Person
        }
        "aws" | "azure" | "google_cloud" | "oci" | "digitalocean" | "supabase"
        | "mongodb_atlas" | "snowflake" => RowIcon::Storage,
        _ => RowIcon::Check,
    }
}

/// The words of one event's headline, which the web lists by the event's name.
fn event_said(kind: NotificationEventKind, event: &EventRow) -> Option<Said> {
    use NotificationEventKind as K;
    let title = event.target_title.trim();
    let day = |key: &str| payload_text(event, key).and_then(|day| day.parse().ok());
    let about = |key: &str| Said::about(format!("headline.{key}"), title);
    Some(match kind {
        K::VendorSignalChanged => return vendor_signal_said(event),
        K::CheckFailed if is_undecided(event) => about("check_undecided"),
        K::ConnectorAttention if payload_text(event, "state") == Some("revoked") => {
            about("revoked")
        }
        K::FindingReported => about(match payload_text(event, REPORT_OUTCOME) {
            Some("resolved") => "finding_resolved",
            Some("still_open") => "finding_still_open",
            Some("inconclusive") => "finding_inconclusive",
            _ => "finding_confirmed",
        }),
        K::ReturnedForChanges if is_unassigned(event) => about("returned_unassigned"),
        K::EngagementAccess if payload_text(event, "opensOn").is_some() => Said {
            date: day("opensOn"),
            ..Said::new("headline.engagement_invited")
        },
        K::BackupOverdue => Said {
            date: day("since"),
            ..Said::new("headline.backup_overdue")
        },
        K::TrustCenterProofExpiring | K::TrustCenterProofExpired => Said {
            date: day("validUntil"),
            ..about(kind.as_str())
        },
        K::ApprovalRequested if event.target_kind == POLICY_EXCEPTION_TARGET => {
            about("policy_exception_asked")
        }
        K::ApprovalDecided if event.target_kind == POLICY_EXCEPTION_TARGET => {
            about("policy_exception_decided")
        }
        K::PolicyExceptionEnding => Said {
            date: day("expiresOn"),
            ..about(kind.as_str())
        },
        _ => about(kind.as_str()),
    })
}

/// The message an event (or a batch of them) sends: what happened in plain words, with the
/// record it happened to.
fn message_for(
    kind: NotificationEventKind,
    category: NotificationCategory,
    events: &[EventRow],
) -> Message {
    use NotificationEventKind as K;
    let first = &events[0];
    let title = first.target_title.trim();
    let count = events.len();
    let counted = |key: &str| Said {
        count: Some(count as i64),
        ..Said::new(key)
    };
    let mut items_said = Vec::new();
    let mut failures = if kind == K::CheckFailed {
        failures(events)
    } else {
        Vec::new()
    };
    let more_failures = failures.len().saturating_sub(BATCH_ITEMS_LISTED) as i64;
    failures.truncate(BATCH_ITEMS_LISTED);
    let (headline, said, link_path, items, more) = if kind == K::CheckFailed && count > 1 {
        let names: Vec<String> = events
            .iter()
            .map(|event| event.target_title.trim().to_owned())
            .collect();
        let more = names.len().saturating_sub(BATCH_ITEMS_LISTED) as i64;
        let provider = payload_text(first, "providerName");
        let (result, link) = if is_undecided(first) {
            (
                "have insufficient evidence",
                "/evidence?result=insufficient_evidence",
            )
        } else {
            ("failed", "/evidence?result=failed")
        };
        let headline = match provider {
            Some(provider) => format!("{count} checks {result} in {provider}"),
            None => format!("{count} checks {result}"),
        };
        let said = Said {
            provider: provider.map(str::to_owned),
            ..counted(match (is_undecided(first), provider) {
                (true, Some(_)) => "batch.providerUndecided",
                (true, None) => "batch.undecided",
                (false, Some(_)) => "batch.providerFailed",
                (false, None) => "batch.failed",
            })
        };
        (
            headline,
            Some(said),
            link.to_owned(),
            names.into_iter().take(BATCH_ITEMS_LISTED).collect(),
            more,
        )
    } else if kind == K::VendorSignalChanged {
        let mut changes: Vec<String> = events.iter().flat_map(vendor_signal_changes).collect();
        let more = changes.len().saturating_sub(BATCH_ITEMS_LISTED) as i64;
        changes.truncate(BATCH_ITEMS_LISTED);
        // The parts stand for the lines only when every line has its own.
        items_said = events.iter().flat_map(vendor_signals).collect();
        if items_said.len() != changes.len() + more as usize {
            items_said.clear();
        }
        items_said.truncate(BATCH_ITEMS_LISTED);
        let (headline, said, link) = if count > 1 {
            (
                format!("Public signals changed for {count} vendors"),
                Some(counted("batch.vendorSignals")),
                format!("/my-work?kind={VENDOR_SIGNALS}"),
            )
        } else {
            (
                vendor_signal_line(first),
                vendor_signal_said(first),
                first.link_path.clone(),
            )
        };
        (headline, said, link, changes, more)
    } else if kind == K::Assignment && count > 1 {
        let names = events
            .iter()
            .take(BATCH_ITEMS_LISTED)
            .map(|event| event.target_title.trim().to_owned())
            .collect();
        (
            format!("You were assigned {count} items"),
            Some(counted("batch.assigned")),
            "/my-work".to_owned(),
            names,
            count.saturating_sub(BATCH_ITEMS_LISTED) as i64,
        )
    } else if kind == K::ApprovalRequested && first.target_kind == ACCESS_REQUEST_TARGET {
        let headline = if count == 1 {
            "New access request in the Trust Center".to_owned()
        } else {
            format!("{count} new access requests in the Trust Center")
        };
        (
            headline,
            Some(counted("batch.trustAccess")),
            first.link_path.clone(),
            Vec::new(),
            0,
        )
    } else if matches!(kind, K::ApprovalRequested | K::PolicyApprovalRequested) && count > 1 {
        let names = events
            .iter()
            .take(BATCH_ITEMS_LISTED)
            .map(|event| event.target_title.trim().to_owned())
            .collect();
        let list = match first.target_kind.as_str() {
            "change_record" => "/changes",
            "vulnerability" => "/vulnerabilities",
            _ => "/my-work",
        };
        (
            format!("Your approval is asked for {count} items"),
            Some(counted("batch.approvals")),
            list.to_owned(),
            names,
            count.saturating_sub(BATCH_ITEMS_LISTED) as i64,
        )
    } else {
        let headline = match kind {
            K::CheckFailed if is_undecided(first) => {
                format!("A check has insufficient evidence: {title}")
            }
            K::CheckFailed => format!("A check failed: {title}"),
            K::ConnectorAttention => match payload_text(first, "state") {
                Some("revoked") => format!("{title} lost access and needs to be reconnected"),
                _ => format!("{title} needs attention"),
            },
            K::CollectionIncomplete => format!("Scheduled collection is incomplete for {title}"),
            K::AuditorFollowUp => format!("An auditor asked a follow-up question on {title}"),
            K::AuditorReply => format!("Your follow-up on {title} has a reply"),
            K::AuditorResolved => format!("A follow-up on {title} was resolved"),
            K::EngagementAccess => match day_in_words(first, "opensOn") {
                Some(day) => format!("You were invited to an audit that opens on {day}"),
                None => format!("You were given access to the audit {title}"),
            },
            K::Assignment => format!("You were assigned {title}"),
            K::ApprovalRequested if first.target_kind == POLICY_EXCEPTION_TARGET => {
                format!("Your approval is asked for an exception to {title}")
            }
            K::ApprovalRequested => format!("Your approval is asked for {title}"),
            K::PolicyApprovalRequested => format!("Your approval is asked for the policy {title}"),
            K::ApprovalDecided if first.target_kind == POLICY_EXCEPTION_TARGET => {
                format!("A decision was recorded on an exception to {title}")
            }
            K::ApprovalDecided => format!("A decision was recorded on {title}"),
            K::PolicyAcknowledgementReminder => format!("Please acknowledge {title}"),
            K::OffboardingOverdue => format!("{OFFBOARDING_OVERDUE} for {title}"),
            K::NewHireOverdue => format!("{NEW_HIRE_OVERDUE} for {title}"),
            K::AccessReviewAssigned => format!("Access review assigned to you: {title}"),
            K::AccessReviewOverdue => format!("Access review overdue: {title}"),
            K::AccessReviewNotStarted => {
                format!("Scheduled access review did not start: {title}")
            }
            K::VendorSignalChanged => vendor_signal_line(first),
            K::AuditRequestAsked => format!("An auditor requested {title}"),
            K::AuditRequestsAdded => format!("An auditor added requests to the audit {title}"),
            K::AuditRequestAnswered => format!("Your audit request {title} was answered"),
            K::AuditRequestReturned => format!("An auditor returned the answer to {title}"),
            K::AuditCompleted => format!("The auditor completed the audit {title}"),
            K::TrustCenterProofExpiring => {
                let day = day_in_words(first, "validUntil").unwrap_or_default();
                format!("Trust Center proof valid until {day}: {title}")
            }
            K::TrustCenterProofExpired => {
                let day = day_in_words(first, "validUntil").unwrap_or_default();
                format!("Trust Center proof was valid until {day}: {title}")
            }
            K::PolicyExceptionEnding => {
                let day = day_in_words(first, "expiresOn").unwrap_or_default();
                format!("An exception to {title} ends after {day}")
            }
            K::BackupOverdue => {
                let day = day_in_words(first, "since").unwrap_or_default();
                format!("No nightly backup has finished since {day}")
            }
            K::AuditRequestMessage => {
                format!("There is a new message on the audit request {title}")
            }
            K::RequestedTaskFinished => format!("The task you asked for is done: {title}"),
            K::ReturnedForChanges if is_unassigned(first) => {
                format!("{title} was sent back and needs a new assignee")
            }
            K::ReturnedForChanges => format!("{title} was sent back to you for changes"),
            K::RetestReady => format!("The fix is verified and ready for your retest: {title}"),
            K::FindingReported => match payload_text(first, REPORT_OUTCOME) {
                Some("resolved") => format!("The tester reports it resolved: {title}"),
                Some("still_open") => format!("The tester reports it still open: {title}"),
                Some("inconclusive") => format!("The retest was inconclusive: {title}"),
                _ => format!("The tester confirmed the finding: {title}"),
            },
            K::WorkDigest => format!("Your work digest: {title}"),
        };
        let said = event_said(kind, first);
        (headline, said, first.link_path.clone(), Vec::new(), 0)
    };
    Message::Update {
        kind,
        category,
        headline,
        said: said.map(Box::new),
        items,
        items_said,
        asks: Vec::new(),
        failures,
        more_failures,
        at: Some(first.occurred_at),
        more,
        target_kind: first.target_kind.clone(),
        target_id: first.target_id.clone(),
        link_path,
    }
}
