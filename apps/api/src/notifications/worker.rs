use std::sync::Arc;

use sqlx::PgPool;

use super::{
    config::Config,
    message::Message,
    store::{self, Claimed, EMAIL, NewDelivery, WEBHOOK},
    transport::{self, Failure},
};
use crate::{
    access::Member, control_register::PAGE_SIZE, github_schedule::POLL_INTERVAL,
    github_schedule_store::LEASE_SECONDS, my_work,
};

/// Prepares digests and alerts and delivers what is due, every poll interval.
pub(crate) async fn run(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if run_once(&pool, &config).await.is_err() {
            tracing::warn!("Could not complete a notification run");
        }
    }
}

pub(crate) async fn run_once(pool: &PgPool, config: &Config) -> Result<(), sqlx::Error> {
    prepare_digests(pool, config).await?;
    prepare_collection_alerts(pool, config).await?;
    while deliver_due(pool, config, None).await? > 0 {}
    Ok(())
}

/// The channels a message goes to for one recipient, with the reason it cannot be sent when
/// that is already known.
async fn queue_for(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
) -> Result<(), sqlx::Error> {
    if config.smtp.is_some() {
        let suppressed = match store::contact(connection, workspace, member).await? {
            None => Some(Failure::MemberInactive),
            Some(None) => Some(Failure::NoContactAddress),
            Some(Some(_)) => None,
        };
        store::enqueue(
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
    }
    if config.webhook.is_some() {
        store::enqueue(
            connection,
            NewDelivery {
                workspace,
                channel: WEBHOOK,
                recipient: Some(member),
                dedupe_key: format!("{key}:{WEBHOOK}:{member}"),
                message,
                suppressed: None,
            },
        )
        .await?;
    }
    Ok(())
}

/// Prepares today's digest for each active member once the digest hour has passed: one
/// message listing their overdue and due soon work, or nothing when there is none.
pub(crate) async fn prepare_digests(pool: &PgPool, config: &Config) -> Result<(), sqlx::Error> {
    loop {
        let mut connection = pool.acquire().await?;
        let candidates =
            store::digest_candidates(&mut connection, config.digest_hour_utc, PAGE_SIZE as i64)
                .await?;
        drop(connection);
        if candidates.is_empty() {
            return Ok(());
        }
        prepare_page(pool, config, candidates).await?;
    }
}

async fn prepare_page(
    pool: &PgPool,
    config: &Config,
    candidates: Vec<store::Candidate>,
) -> Result<(), sqlx::Error> {
    for candidate in candidates {
        let mut tx = pool.begin().await?;
        let Some(day) =
            store::claim_digest(&mut tx, &candidate.workspace_id, &candidate.member_id).await?
        else {
            continue;
        };
        let member = Member {
            workspace_id: candidate.workspace_id,
            member_id: candidate.member_id,
            role: candidate.role,
        };
        let work = my_work::due_work(&mut tx, &member, config.due_soon_days).await?;
        if let Some(message) = Message::digest(work) {
            let key = format!("work_digest:{day}");
            queue_for(
                &mut tx,
                config,
                &member.workspace_id,
                &member.member_id,
                &key,
                &message,
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Notifies every active operator of each collection alert that scheduled collection raised:
/// one alert per streak of incomplete runs, taken once however often this runs.
pub(crate) async fn prepare_collection_alerts(
    pool: &PgPool,
    config: &Config,
) -> Result<(), sqlx::Error> {
    loop {
        let mut tx = pool.begin().await?;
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
            for operator in store::operators(&mut tx, &alert.workspace_id).await? {
                queue_for(
                    &mut tx,
                    config,
                    &alert.workspace_id,
                    &operator,
                    &key,
                    &message,
                )
                .await?;
            }
        }
        tx.commit().await?;
    }
}

/// Queues a test message to the operator who asked for it, on every configured channel.
pub(crate) async fn queue_test(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    operator: &Member,
    key: &str,
) -> Result<(), sqlx::Error> {
    queue_for(
        connection,
        config,
        &operator.workspace_id,
        &operator.member_id,
        &format!("test:{key}"),
        &Message::Test,
    )
    .await
}

async fn attempt(pool: &PgPool, config: &Config, claimed: &Claimed) -> Result<(), Failure> {
    let message = &claimed.message.0;
    match claimed.channel.as_str() {
        EMAIL => {
            let smtp = config.smtp.as_ref().ok_or(Failure::NotConfigured)?;
            let member = claimed
                .recipient_member_id
                .as_deref()
                .ok_or(Failure::NoContactAddress)?;
            let mut connection = pool.acquire().await.map_err(|_| Failure::Unreachable)?;
            let address = store::contact(&mut connection, &claimed.workspace_id, member)
                .await
                .map_err(|_| Failure::Unreachable)?
                .ok_or(Failure::MemberInactive)?
                .ok_or(Failure::NoContactAddress)?;
            drop(connection);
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

/// Sends one page of the deliveries that are due, in one workspace or all, and returns how
/// many it attempted.
pub(crate) async fn deliver_due(
    pool: &PgPool,
    config: &Config,
    workspace: Option<&str>,
) -> Result<usize, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    let claimed =
        store::claim_due(&mut connection, workspace, LEASE_SECONDS, PAGE_SIZE as i64).await?;
    drop(connection);
    for delivery in &claimed {
        let result = attempt(pool, config, delivery).await;
        let mut connection = pool.acquire().await?;
        store::finish(
            &mut connection,
            delivery,
            result,
            config.max_attempts,
            config.retry_after.as_secs_f64(),
        )
        .await?;
    }
    Ok(claimed.len())
}
