use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::{
    config::Config,
    message::Message,
    store::{self, Claimed, EMAIL, NewDelivery, WEBHOOK},
    transport::{self, Failure},
};
use crate::{
    AppState,
    access::Member,
    connector_contract::schedule::{LEASE_SECONDS, POLL_INTERVAL},
    control_register::{PAGE_SIZE, policies::distribution},
    github_inventory, my_work,
};

/// Prepares digests and alerts and delivers what is due, every poll interval.
pub async fn run(state: AppState, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if run_once(&state, &config).await.is_err() {
            tracing::warn!("Could not complete a notification run");
        }
    }
}

pub async fn run_once(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(&state.pool).await? {
        return Ok(());
    }
    prepare_policy_distribution(&state.pool).await?;
    prepare_digests(state, config).await?;
    prepare_collection_alerts(&state.pool, config).await?;
    while deliver_due(&state.pool, config, None).await? > 0 {}
    Ok(())
}

/// Activates any future-dated material policy revisions whose effective date has arrived and
/// opens periodic renewal rounds whose renewal date has arrived.
async fn prepare_policy_distribution(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let activated = distribution::activate_due_material_revisions_in_tx(&mut tx, None, None).await;
    if let Err(error) = activated {
        tracing::warn!(
            code = error.code().as_str(),
            "Could not activate due material policy revisions"
        );
        return Err(sqlx::Error::Protocol(error.code().as_str().to_owned()));
    }
    let renewed = distribution::open_due_renewals_in_tx(&mut tx, None).await;
    if let Err(error) = renewed {
        tracing::warn!(
            code = error.code().as_str(),
            "Could not open due policy acknowledgement renewals"
        );
        return Err(sqlx::Error::Protocol(error.code().as_str().to_owned()));
    }
    tx.commit().await
}

/// Channels on which a message reports something that happened before the channel was set up.
/// Such a message is recorded as not sent there instead of arriving as a backlog.
#[derive(Clone, Copy, Default)]
pub(crate) struct BeforeSetup {
    email: bool,
    webhook: bool,
}

impl BeforeSetup {
    fn at(set_up: &[(String, DateTime<Utc>)], raised_at: DateTime<Utc>) -> Self {
        let before = |channel: &str| {
            set_up
                .iter()
                .any(|(set_up, at)| set_up == channel && raised_at < *at)
        };
        Self {
            email: before(EMAIL),
            webhook: before(WEBHOOK),
        }
    }
}

/// Result of queueing deliveries for one recipient across configured channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueueOutcome {
    /// At least one configured channel queued a deliverable notification.
    Queued,
    /// Delivery rows were recorded as suppressed (or no channel was configured).
    Suppressed,
    /// Every configured channel was already queued under the same deduplication key.
    Deduped,
}

/// The channels a message goes to for one recipient, with the reason it cannot be sent when
/// that is already known.
pub(crate) async fn queue_for(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
    before_setup: BeforeSetup,
) -> Result<QueueOutcome, sqlx::Error> {
    let mut enqueued_deliverable = 0usize;
    let mut enqueued_suppressed = 0usize;
    let mut conflicted = 0usize;
    if config.smtp.is_some() {
        let suppressed = if before_setup.email {
            Some(Failure::BeforeSetup)
        } else {
            match store::contact(connection, workspace, member).await? {
                None => Some(Failure::MemberInactive),
                Some(None) => Some(Failure::NoContactAddress),
                Some(Some(_)) => None,
            }
        };
        let inserted = store::enqueue(
            connection,
            NewDelivery {
                workspace,
                channel: EMAIL,
                recipient: Some(member),
                dedupe_key: format!("{key}:{EMAIL}:{member}"),
                message,
                suppressed,
            },
        )
        .await?;
        if inserted.is_some() {
            if suppressed.is_some() {
                enqueued_suppressed += 1;
            } else {
                enqueued_deliverable += 1;
            }
        } else {
            conflicted += 1;
        }
    }
    if config.webhook.is_some() {
        let suppressed = before_setup.webhook.then_some(Failure::BeforeSetup);
        let inserted = store::enqueue(
            connection,
            NewDelivery {
                workspace,
                channel: WEBHOOK,
                recipient: Some(member),
                dedupe_key: format!("{key}:{WEBHOOK}:{member}"),
                message,
                suppressed,
            },
        )
        .await?;
        if inserted.is_some() {
            if suppressed.is_some() {
                enqueued_suppressed += 1;
            } else {
                enqueued_deliverable += 1;
            }
        } else {
            conflicted += 1;
        }
    }
    if enqueued_deliverable > 0 {
        Ok(QueueOutcome::Queued)
    } else if enqueued_suppressed == 0 && conflicted > 0 {
        Ok(QueueOutcome::Deduped)
    } else {
        Ok(QueueOutcome::Suppressed)
    }
}

/// Prepares today's digest for each active member once the digest hour has passed: one
/// message listing their overdue and due soon work, or nothing when there is none.
pub async fn prepare_digests(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    loop {
        let mut connection = state.pool.acquire().await?;
        let candidates =
            store::digest_candidates(&mut connection, config.digest_hour_utc, PAGE_SIZE as i64)
                .await?;
        drop(connection);
        if candidates.is_empty() {
            return Ok(());
        }
        prepare_page(state, config, candidates).await?;
    }
}

async fn prepare_page(
    state: &AppState,
    config: &Config,
    candidates: Vec<store::Candidate>,
) -> Result<(), sqlx::Error> {
    for candidate in candidates {
        let mut tx = state.pool.begin().await?;
        let Some(day) =
            store::claim_digest(&mut tx, &candidate.workspace_id, &candidate.member_id).await?
        else {
            continue;
        };
        let member = Member::new(
            &candidate.workspace_id,
            &candidate.member_id,
            candidate.role,
            &candidate.presets,
        );
        let github_installation =
            github_inventory::current_installation(state, &member.workspace_id);
        let work =
            my_work::due_work(&mut tx, &member, config.due_soon_days, github_installation).await?;
        if let Some(message) = Message::digest(work) {
            let key = format!("work_digest:{day}");
            let _ = queue_for(
                &mut tx,
                config,
                &member.workspace_id,
                &member.member_id,
                &key,
                &message,
                BeforeSetup::default(),
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Notifies every active operator of each collection alert that scheduled collection raised:
/// one alert per streak of incomplete runs, taken once however often this runs. An alert raised
/// before a channel was first set up is recorded as not sent on that channel.
pub async fn prepare_collection_alerts(pool: &PgPool, config: &Config) -> Result<(), sqlx::Error> {
    let channels: Vec<&str> = [
        config.smtp.is_some().then_some(EMAIL),
        config.webhook.is_some().then_some(WEBHOOK),
    ]
    .into_iter()
    .flatten()
    .collect();
    loop {
        let mut tx = pool.begin().await?;
        let set_up = store::channels_set_up(&mut tx, &channels).await?;
        let alerts = store::take_collection_alerts(&mut tx, PAGE_SIZE as i64).await?;
        if alerts.is_empty() {
            return tx.commit().await;
        }
        for alert in alerts {
            let message = Message::CollectionIncomplete {
                runs: i64::from(alert.incomplete_runs),
                raised_at: alert.raised_at,
            };
            let key = format!("collection_incomplete:{}", alert.id);
            let before_setup = BeforeSetup::at(&set_up, alert.raised_at);
            for operator in store::administrators(&mut tx, &alert.workspace_id).await? {
                let _ = queue_for(
                    &mut tx,
                    config,
                    &alert.workspace_id,
                    &operator,
                    &key,
                    &message,
                    before_setup,
                )
                .await?;
            }
        }
        tx.commit().await?;
    }
}

/// Queues a test message to the operator who asked for it, on every configured channel.
pub async fn queue_test(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    operator: &Member,
    key: &str,
) -> Result<(), sqlx::Error> {
    let _ = queue_for(
        connection,
        config,
        &operator.workspace_id,
        &operator.member_id,
        &format!("test:{key}"),
        &Message::Test,
        BeforeSetup::default(),
    )
    .await?;
    Ok(())
}

async fn attempt(pool: &PgPool, config: &Config, claimed: &Claimed) -> Result<(), Failure> {
    let message = &claimed.message.0;
    // A member deactivated after the message was queued receives nothing, on any channel.
    let contact = match claimed.recipient_member_id.as_deref() {
        Some(member) => {
            let mut connection = pool.acquire().await.map_err(|_| Failure::Unreachable)?;
            store::contact(&mut connection, &claimed.workspace_id, member)
                .await
                .map_err(|_| Failure::Unreachable)?
                .ok_or(Failure::MemberInactive)?
        }
        None => None,
    };
    match claimed.channel.as_str() {
        EMAIL => {
            let smtp = config.smtp.as_ref().ok_or(Failure::NotConfigured)?;
            let address = contact.ok_or(Failure::NoContactAddress)?;
            let (subject, body) = message.email(&config.public_origin);
            transport::send_email(smtp, &address, subject, body).await
        }
        WEBHOOK => {
            let webhook = config.webhook.as_ref().ok_or(Failure::NotConfigured)?;
            let body = message.webhook(
                &config.public_origin,
                &claimed.workspace_id,
                claimed.id,
                claimed.recipient_member_id.as_deref(),
            );
            transport::send_webhook(webhook, claimed.now_epoch, body).await
        }
        _ => Err(Failure::NotConfigured),
    }
}

/// Sends up to one page of the deliveries that are due, in one workspace or all, and returns
/// how many it attempted. Each delivery is leased just before its own attempt, so the webhook
/// timestamp is the time of sending and a slow message never lets another worker take the next.
pub async fn deliver_due(
    pool: &PgPool,
    config: &Config,
    workspace: Option<&str>,
) -> Result<usize, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(pool).await? {
        return Ok(0);
    }
    let mut attempted = 0;
    while attempted < PAGE_SIZE {
        let mut connection = pool.acquire().await?;
        let Some(delivery) = store::claim_next(&mut connection, workspace, LEASE_SECONDS).await?
        else {
            break;
        };
        drop(connection);
        let result = attempt(pool, config, &delivery).await;
        let mut connection = pool.acquire().await?;
        store::finish(
            &mut connection,
            &delivery,
            result,
            config.max_attempts,
            config.retry_after.as_secs_f64(),
        )
        .await?;
        attempted += 1;
    }
    Ok(attempted)
}
