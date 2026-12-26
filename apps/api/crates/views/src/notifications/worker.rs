use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream::FuturesUnordered};
use sqlx::PgPool;
use tokio::sync::Notify;

use super::{
    choices::{self, Choice, ChoiceSource},
    config::Config,
    destinations::{self, DestinationTestHooks, NotificationSeal},
    fanout, inbox,
    message::Message,
    notice_mail, slack_direct, still_open,
    store::{self, Claimed, EMAIL, Lane, NewDelivery, Recent, SLACK, SLACK_DIRECT, TEAMS, WEBHOOK},
    transport::{self, AttemptOutcome, DestinationSend, Failure},
    unsubscribe,
};
use open_compliance_core::{
    account_mail,
    email_page::{Email, Link},
    outbound_mail::{OUTSIDE_RETRY_WAITS_MINUTES, UNTRANSLATED},
    workspace_logo::{self, PrintLogo},
};

use crate::{
    AppState,
    access::Member,
    connector_contract::schedule::{LEASE_SECONDS, POLL_INTERVAL},
    control_register::{PAGE_SIZE, policies::distribution},
    github_inventory, my_work,
    net_guard::DestinationKind,
    notification_events::NotificationCategory,
};

/// Workspaces whose messages are sent at the same time.
const WORKSPACES_AT_ONCE: usize = 4;
/// How long the messages of one workspace may take within [`SENDING_WINDOW`] before those of the
/// others go first.
const SENDING_SHARE: Duration = Duration::from_secs(1);
/// How long a message that was sent counts towards the share of its workspace.
const SENDING_WINDOW: Duration = Duration::from_secs(60);

/// Prepares digests and alerts every poll interval and delivers what is due. Always spawned at
/// server startup so workspace-configured destinations deliver without server env vars, while
/// halting cleanly whenever the installation is paused. A destination that does not answer holds
/// up neither the preparation nor the messages of another workspace, and Slack's direct messages
/// hold up no other channel.
pub async fn run(state: AppState, config: Arc<Config>, seal: Option<Arc<NotificationSeal>>) {
    let prepared = [Notify::new(), Notify::new()];
    let [main, slack] = &prepared;
    let (pool, seal) = (&state.pool, seal.as_deref());
    tokio::join!(
        prepare_on_schedule(&state, &config, &prepared),
        deliver_prepared(pool, &config, seal, Lane::Main, main),
        deliver_prepared(pool, &config, seal, Lane::SlackDirect, slack)
    );
}

async fn prepare_on_schedule(state: &AppState, config: &Config, prepared: &[Notify]) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if prepare(state, config).await.is_err() {
            tracing::warn!("Could not prepare every notification");
        }
        for lane in prepared {
            lane.notify_one();
        }
    }
}

async fn deliver_prepared(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    lane: Lane,
    prepared: &Notify,
) {
    loop {
        prepared.notified().await;
        if deliver_all_due(pool, config, seal, lane).await.is_err() {
            tracing::warn!("Could not complete a notification run");
        }
    }
}

pub async fn run_once(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    // A step that fails must not hold back the deliveries that are due.
    let prepared = prepare(state, config).await;
    let (delivered, slack) = tokio::join!(
        deliver_all_due(&state.pool, config, None, Lane::Main),
        deliver_all_due(&state.pool, config, None, Lane::SlackDirect)
    );
    prepared.and(delivered).and(slack)
}

/// What a run does before it sends, for tests that send with a stand-in.
#[cfg(any(test, feature = "test-support"))]
pub async fn prepare_only(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    prepare(state, config).await
}

async fn prepare(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(&state.pool).await? {
        return Ok(());
    }
    // A step that fails must not hold back the ones after it.
    let steps = [
        distribution::run_once(&state.pool, None).await.map(drop),
        async {
            while fanout::run_once(&state.pool, config).await? > 0 {}
            Ok(())
        }
        .await,
        deliver_policy_links(state, config).await,
        prepare_digests(state, config).await,
        prepare_collection_alerts(&state.pool, config).await,
    ];
    steps.into_iter().collect()
}

async fn deliver_all_due(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    lane: Lane,
) -> Result<(), sqlx::Error> {
    let mut times = SendingTimes::default();
    while deliver_page(pool, config, seal, lane, None, None, &mut times).await? > 0 {}
    Ok(())
}

/// What was sent since the worker last had nothing to do.
#[derive(Default)]
struct SendingTimes {
    /// The messages within [`SENDING_WINDOW`]: when each ended, its workspace and how long it took.
    messages: Vec<(Instant, String, Duration)>,
    /// When each workspace was served last.
    served: HashMap<String, Instant>,
}

impl SendingTimes {
    fn add(&mut self, workspace: String, took: Duration) {
        let now = Instant::now();
        self.messages
            .retain(|(ended, ..)| ended.elapsed() < SENDING_WINDOW);
        self.served.insert(workspace.clone(), now);
        self.messages.push((now, workspace, took));
    }

    /// The workspaces within their [share](SENDING_SHARE), the one served longest ago first, then
    /// the others, the one that used the least first.
    fn recent(&self) -> Recent<'_> {
        let mut used: HashMap<&str, Duration> = HashMap::new();
        for (_, workspace, took) in &self.messages {
            *used.entry(workspace).or_default() += *took;
        }
        used.retain(|_, took| *took > SENDING_SHARE);
        let mut turns: Vec<_> = self
            .served
            .iter()
            .map(|(workspace, served)| (used.get(workspace.as_str()), served, workspace.as_str()))
            .collect();
        turns.sort_unstable();
        Recent {
            over_share: turns.iter().map(|(over, ..)| over.is_some()).collect(),
            workspaces: turns.into_iter().map(|(.., workspace)| workspace).collect(),
        }
    }
}

/// Policies named in one mail; a person with more gets the rest in the next one.
const POLICY_LINKS_PER_MAIL: i64 = 50;

/// One policy a person without an account still has to acknowledge, claimed for sending.
#[derive(sqlx::FromRow)]
struct ClaimedLink {
    workspace_id: String,
    id: i64,
    link_mail_due: DateTime<Utc>,
    default_language: String,
}

/// Claim one person at a time, with every policy that is due for them, so they get one mail. Only
/// the lease and attempt count survive a restart. Generate the links after claiming, and release
/// all locks before contacting SMTP.
/// A suspended workspace's links do not open, so its invitations stay due until it is resumed.
async fn deliver_policy_links(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    use crate::control_register::policies::acknowledgement_links;
    sqlx::query("DELETE FROM policy_acknowledgement_links WHERE expires_at <= now()")
        .execute(&state.pool)
        .await?;
    let Some(smtp) = config.smtp.as_ref() else {
        // Installing a relay later should not send a backlog of invitations.
        sqlx::query("UPDATE policy_distribution_recipients SET link_mail_due=NULL WHERE link_mail_due<=now()")
            .execute(&state.pool).await?;
        return Ok(());
    };
    for _ in 0..PAGE_SIZE {
        let claimed: Vec<ClaimedLink> = sqlx::query_as(
            "WITH person AS (
                SELECT q.workspace_id,q.person_id FROM policy_distribution_recipients q
                JOIN workspace_lifecycle l ON l.workspace_id=q.workspace_id
                WHERE q.link_mail_due<=now() AND l.suspended_at IS NULL
                ORDER BY q.link_mail_due LIMIT 1 FOR UPDATE OF q SKIP LOCKED
             ), due AS (
                SELECT q.workspace_id,q.id FROM policy_distribution_recipients q
                JOIN person USING (workspace_id,person_id)
                WHERE q.link_mail_due<=now()
                ORDER BY q.link_mail_due,q.id LIMIT $2 FOR UPDATE OF q SKIP LOCKED
             )
             UPDATE policy_distribution_recipients r SET link_mail_due=now()+make_interval(secs=>$1),
                 link_mail_attempts=link_mail_attempts+1
             FROM due JOIN workspaces w ON w.id=due.workspace_id
             WHERE (r.workspace_id,r.id)=(due.workspace_id,due.id)
             RETURNING r.workspace_id,r.id,r.link_mail_due,w.default_language",
        )
        .bind(f64::from(LEASE_SECONDS))
        .bind(POLICY_LINKS_PER_MAIL)
        .fetch_all(&state.pool)
        .await?;
        let Some(ClaimedLink {
            workspace_id: workspace,
            link_mail_due: lease,
            default_language: language,
            ..
        }) = claimed.first()
        else {
            break;
        };
        let ids: Vec<i64> = claimed.iter().map(|link| link.id).collect();
        let mut issued = Vec::new();
        let mut retry = Vec::new();
        for id in &ids {
            let mut tx = state.pool.begin().await?;
            match acknowledgement_links::issue_in_tx(&mut tx, workspace, *id, &config.public_origin)
                .await
            {
                Ok(delivery) if delivery.email.is_some() => {
                    tx.commit().await?;
                    issued.push((*id, delivery));
                }
                Ok(_) => tx.rollback().await?,
                Err(error) => {
                    tx.rollback().await?;
                    if !error.is_not_found() {
                        retry.push(*id);
                    }
                }
            }
        }
        // An address corrected in between ended the earlier links and queued their mail again.
        let address = issued.last().and_then(|(_, link)| link.email.clone());
        issued.retain(|(_, link)| link.email == address);
        let (issued_ids, mut deliveries): (Vec<i64>, Vec<_>) = issued.into_iter().unzip();
        deliveries.sort_by_key(|delivery| delivery.due_on);
        let mut sent = Vec::new();
        if let (Some(address), Some((subject, text))) = (
            address,
            super::message::policy_links_email(language, &deliveries),
        ) {
            let email = Email {
                subject,
                text,
                page: super::message::policy_links_page(language, &deliveries),
                logo: logo(&state.pool, workspace).await,
            };
            match transport::send_email(smtp, &address, language, email, None)
                .await
                .result
            {
                Ok(()) => sent = issued_ids,
                // Nothing more is due, so the list says at once that the address needs a correction.
                Err(Failure::Refused | Failure::NoContactAddress) => {}
                Err(_) => retry.extend(issued_ids),
            }
        }
        // A workspace suspended after the claim refuses the link; keep the invitation due so the
        // first pass after the workspace is resumed sends it.
        sqlx::query(
            "UPDATE policy_distribution_recipients
            SET link_emailed_at=CASE WHEN id=ANY($4) THEN clock_timestamp() ELSE link_emailed_at END,
                link_mail_due=CASE WHEN id=ANY($5)
                        THEN now()+make_interval(mins=>($6::integer[])[link_mail_attempts])
                    WHEN NOT id=ANY($4) AND EXISTS (SELECT 1 FROM workspace_lifecycle l
                        WHERE l.workspace_id=$1 AND l.suspended_at IS NOT NULL) THEN now() END
            WHERE workspace_id=$1 AND id=ANY($2) AND link_mail_due=$3",
        )
        .bind(workspace)
        .bind(&ids)
        .bind(lease)
        .bind(&sent)
        .bind(&retry)
        .bind(OUTSIDE_RETRY_WAITS_MINUTES.as_slice())
        .execute(&state.pool)
        .await?;
    }
    Ok(())
}

/// The workspace's logo for an email. One that cannot be read never holds a message back.
async fn logo(pool: &PgPool, workspace: &str) -> Option<PrintLogo> {
    let mut connection = pool.acquire().await.ok()?;
    let stored = workspace_logo::load(&mut connection, workspace)
        .await
        .ok()??;
    // Decoded with the connection back in the pool.
    drop(connection);
    stored.print().await
}

/// Updates listed by name in one digest; the rest are counted.
const DIGEST_UPDATES_LISTED: usize = 20;

/// Channels on which a message reports something that happened before the channel was set up.
/// Such a message is recorded as not sent there instead of arriving as a backlog.
#[derive(Clone, Copy, Default)]
pub(crate) struct BeforeSetup {
    email: bool,
    webhook: bool,
    slack: bool,
}

impl BeforeSetup {
    /// For an event on a workspace that set up direct Slack messages at `slack_connected_at`.
    pub(crate) fn slack(
        slack_connected_at: Option<DateTime<Utc>>,
        occurred_at: DateTime<Utc>,
    ) -> Self {
        Self {
            slack: slack_connected_at.is_some_and(|at| occurred_at < at),
            ..Self::default()
        }
    }

    fn at(set_up: &[(String, DateTime<Utc>)], raised_at: DateTime<Utc>) -> Self {
        let before = |channel: &str| {
            set_up
                .iter()
                .any(|(set_up, at)| set_up == channel && raised_at < *at)
        };
        Self {
            email: before(EMAIL),
            webhook: before(WEBHOOK),
            slack: false,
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
    /// The member chose to get this in their digest; it waits for the next one.
    Digested,
    /// Nothing is sent, and the event waits in the member's in-app inbox.
    InApp,
}

/// The server channels a message to one member may go to.
#[derive(Clone, Copy)]
struct Channels {
    email: bool,
    webhook: bool,
}

impl Channels {
    fn of(config: &Config) -> Self {
        Self {
            email: config.smtp.is_some(),
            webhook: config.webhook.is_some(),
        }
    }
}

/// Queues `message` to one member on `channels`, as the member chose: as it happens, kept for
/// their digest, or recorded as suppressed because they turned it off; and puts it in their
/// in-app inbox when they keep that kind of event there. A message without a category (a test)
/// is always sent; the work digest is the digest itself. Nothing is queued or kept about a record
/// the member may not open.
#[allow(clippy::too_many_arguments)]
async fn queue_on(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    channels: Channels,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
    before_setup: BeforeSetup,
) -> Result<QueueOutcome, sqlx::Error> {
    if let Some(reader) = store::active_member(connection, workspace, member).await?
        && !still_open::may_be_told(connection, &reader, message).await?
    {
        return Ok(QueueOutcome::Suppressed);
    }
    let category = message.category();
    let applied = match category {
        Some(category) => choices::applied(connection, workspace, member, category).await?,
        None => None,
    };
    let choice = applied.map(|applied| (applied.choice, applied.source));
    let in_app = match (category, applied) {
        (Some(category), Some(applied)) if choices::is_choosable(category) && applied.in_app => {
            inbox::record(connection, workspace, member, key, message).await?
        }
        _ => false,
    };
    let slack = match applied {
        Some(applied) if applied.slack => {
            queue_by_slack(
                connection,
                workspace,
                member,
                key,
                message,
                applied,
                before_setup.slack,
            )
            .await?
        }
        _ => false,
    };
    let outcome = queue_by_email(
        connection,
        config,
        channels,
        workspace,
        member,
        key,
        message,
        before_setup,
        category,
        applied,
        choice,
    )
    .await?;
    Ok(match outcome {
        QueueOutcome::Suppressed | QueueOutcome::Deduped if slack => QueueOutcome::Queued,
        QueueOutcome::Suppressed if in_app => QueueOutcome::InApp,
        QueueOutcome::Deduped if in_app => QueueOutcome::InApp,
        outcome => outcome,
    })
}

/// Queues a direct Slack message to one member and returns whether it is new. Whom it reaches is
/// asked of Slack when it is sent.
async fn queue_by_slack(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
    applied: choices::Applied,
    before_setup: bool,
) -> Result<bool, sqlx::Error> {
    let suppressed = match store::contact(connection, workspace, member).await? {
        None => Some(Failure::MemberInactive),
        Some(None) => Some(Failure::NoContactAddress),
        Some(Some(_)) => before_setup.then_some(Failure::BeforeSetup),
    };
    let inserted = store::enqueue(
        connection,
        NewDelivery {
            workspace,
            channel: SLACK_DIRECT,
            recipient: Some(member),
            destination_id: None,
            destination_name_snapshot: None,
            retried_from_delivery_id: None,
            dedupe_key: format!("{key}:{SLACK_DIRECT}:{member}"),
            message,
            suppressed,
            choice: Some((Choice::Immediate, applied.slack_source)),
        },
    )
    .await?;
    Ok(inserted.is_some() && suppressed.is_none())
}

#[allow(clippy::too_many_arguments)]
async fn queue_by_email(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    channels: Channels,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
    before_setup: BeforeSetup,
    category: Option<NotificationCategory>,
    applied: Option<choices::Applied>,
    choice: Option<(Choice, ChoiceSource)>,
) -> Result<QueueOutcome, sqlx::Error> {
    let mut opted_out = false;
    if let (Some(category), Some(applied)) = (category, applied)
        && category != NotificationCategory::WorkDigest
    {
        match applied.choice {
            Choice::Immediate => {}
            Choice::Digest if applied.sends() => {
                if !config.has_channel() {
                    return Ok(QueueOutcome::Suppressed);
                }
                let added = store::add_digest_item(
                    connection,
                    workspace,
                    member,
                    category.as_str(),
                    key,
                    message,
                )
                .await?;
                return Ok(if added {
                    QueueOutcome::Digested
                } else {
                    QueueOutcome::Deduped
                });
            }
            Choice::Digest | Choice::Off => opted_out = true,
        }
    }

    let mut enqueued_deliverable = 0usize;
    let mut enqueued_suppressed = 0usize;
    let mut conflicted = 0usize;
    for (channel, enabled, before) in [
        (EMAIL, channels.email, before_setup.email),
        (WEBHOOK, channels.webhook, before_setup.webhook),
    ] {
        if !enabled {
            continue;
        }
        let suppressed = if before {
            Some(Failure::BeforeSetup)
        } else if opted_out {
            Some(Failure::OptedOut)
        } else if channel == EMAIL {
            match store::contact(connection, workspace, member).await? {
                None => Some(Failure::MemberInactive),
                Some(None) => Some(Failure::NoContactAddress),
                Some(Some(_)) => None,
            }
        } else {
            None
        };
        let inserted = store::enqueue(
            connection,
            NewDelivery {
                workspace,
                channel,
                recipient: Some(member),
                destination_id: None,
                destination_name_snapshot: None,
                retried_from_delivery_id: None,
                dedupe_key: format!("{key}:{channel}:{member}"),
                message,
                suppressed,
                choice,
            },
        )
        .await?;
        match (inserted, suppressed) {
            (None, _) => conflicted += 1,
            (Some(_), Some(_)) => enqueued_suppressed += 1,
            (Some(_), None) => enqueued_deliverable += 1,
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

/// The server-configured channels a per-member message goes to for one recipient, as the member
/// chose, with the reason it cannot be sent when that is already known.
pub(crate) async fn queue_for(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
    before_setup: BeforeSetup,
) -> Result<QueueOutcome, sqlx::Error> {
    queue_on(
        connection,
        config,
        Channels::of(config),
        workspace,
        member,
        key,
        message,
        before_setup,
    )
    .await
}

/// Like [`queue_for`] on the member's own channels alone: for workspace alerts, whose webhook goes out once for the
/// workspace rather than once per member.
async fn queue_personal_for(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
    before_setup: BeforeSetup,
) -> Result<QueueOutcome, sqlx::Error> {
    let channels = Channels {
        email: config.smtp.is_some(),
        webhook: false,
    };
    queue_on(
        connection,
        config,
        channels,
        workspace,
        member,
        key,
        message,
        before_setup,
    )
    .await
}

/// Prepares today's digest for each active member once the workspace's digest hour has passed:
/// one message listing their overdue and due soon work, or nothing when there is none.
pub async fn prepare_digests(state: &AppState, config: &Config) -> Result<(), sqlx::Error> {
    if !config.has_channel() {
        return Ok(());
    }
    loop {
        let mut connection = state.pool.acquire().await?;
        let candidates =
            store::digest_candidates(&mut connection, config.digest_hour_utc, PAGE_SIZE as i64)
                .await?;
        drop(connection);
        // A member whose digest failed is a candidate again: stop once a page only holds those.
        if !prepare_page(state, config, candidates).await {
            return Ok(());
        }
    }
}

/// Prepares each candidate's digest on its own and returns whether any was prepared: a member whose
/// work cannot be read is tried again in the next run and never holds back the others.
async fn prepare_page(
    state: &AppState,
    config: &Config,
    candidates: Vec<store::Candidate>,
) -> bool {
    let mut prepared = false;
    for candidate in candidates {
        match prepare_digest(state, config, candidate).await {
            Ok(()) => prepared = true,
            Err(error) => tracing::warn!(?error, "Could not prepare a member's digest"),
        }
    }
    prepared
}

async fn prepare_digest(
    state: &AppState,
    config: &Config,
    candidate: store::Candidate,
) -> Result<(), sqlx::Error> {
    let member = candidate.member;
    let mut tx = state.pool.begin().await?;
    let Some(day) = store::claim_digest(&mut tx, &member.workspace_id, &member.member_id).await?
    else {
        return Ok(());
    };
    let due_soon_days = if candidate.has_workspace_settings {
        candidate
            .workspace_due_soon_days
            .and_then(|days| u16::try_from(days).ok())
    } else {
        config.due_soon_days
    };
    let github_installation = github_inventory::current_installation(state, &member.workspace_id);
    let work = my_work::due_work(&mut tx, &member, due_soon_days, github_installation).await?;
    let (updates, more_updates) =
        store::take_digest_items(&mut tx, &member, DIGEST_UPDATES_LISTED).await?;
    if let Some(message) = Message::digest(work, updates, more_updates) {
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
    tx.commit().await
}

pub(crate) fn channel_str_for_kind(kind: &str) -> Option<&'static str> {
    match kind {
        SLACK => Some(SLACK),
        TEAMS => Some(TEAMS),
        WEBHOOK => Some(WEBHOOK),
        _ => None,
    }
}

/// Notifies workspace administrators (by email and direct Slack message) and workspace destinations / server webhook (once
/// per destination, never once per member) for each collection alert scheduled collection raised.
/// Alerts raised before a channel or destination was set up are recorded as `before_setup`.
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
        let set_up = if channels.is_empty() {
            Vec::new()
        } else {
            store::channels_set_up(&mut tx, &channels).await?
        };
        let alerts =
            store::take_collection_alerts(&mut tx, config.has_channel(), PAGE_SIZE as i64).await?;
        if alerts.is_empty() {
            return tx.commit().await;
        }
        for alert in alerts {
            let message = Message::CollectionIncomplete {
                runs: i64::from(alert.incomplete_runs),
                raised_at: alert.raised_at,
            };
            let key = format!("collection_incomplete:{}", alert.id);
            let slack_connected_at =
                slack_direct::connected_at(&mut tx, &alert.workspace_id).await?;
            let before_setup = BeforeSetup {
                slack: BeforeSetup::slack(slack_connected_at, alert.raised_at).slack,
                ..BeforeSetup::at(&set_up, alert.raised_at)
            };

            // Email and direct Slack messages go to each active administrator individually.
            if config.smtp.is_some() || slack_connected_at.is_some() {
                for operator in store::administrators(&mut tx, &alert.workspace_id).await? {
                    let _ = queue_personal_for(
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

            // Server-level webhook is a workspace alert: deliver ONCE per alert, never N times.
            if config.webhook.is_some() {
                let suppressed = before_setup.webhook.then_some(Failure::BeforeSetup);
                let _ = store::enqueue(
                    &mut tx,
                    NewDelivery {
                        workspace: &alert.workspace_id,
                        channel: WEBHOOK,
                        recipient: None,
                        destination_id: None,
                        destination_name_snapshot: None,
                        retried_from_delivery_id: None,
                        dedupe_key: format!("{key}:{WEBHOOK}"),
                        message: &message,
                        suppressed,
                        choice: None,
                    },
                )
                .await?;
            }

            // Workspace destinations (Slack, Teams, signed custom webhooks): ONCE per subscribed
            // enabled destination, never once per member.
            for dest in destinations::subscribed_for_category(
                &mut tx,
                &alert.workspace_id,
                NotificationCategory::ConnectorHealth,
            )
            .await?
            {
                let Some(channel) = channel_str_for_kind(&dest.kind) else {
                    continue;
                };
                let suppressed =
                    (alert.raised_at < dest.created_at).then_some(Failure::BeforeSetup);
                let _ = store::enqueue(
                    &mut tx,
                    NewDelivery {
                        workspace: &alert.workspace_id,
                        channel,
                        recipient: None,
                        destination_id: Some(dest.id),
                        destination_name_snapshot: Some(&dest.name),
                        retried_from_delivery_id: None,
                        dedupe_key: format!("{key}:dest:{}", dest.id),
                        message: &message,
                        suppressed,
                        choice: None,
                    },
                )
                .await?;
            }
        }
        tx.commit().await?;
    }
}

/// Queues a test message to the operator who asked for it, on every server-configured channel.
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

/// Queues a test message targeting a single workspace destination.
pub(crate) async fn queue_destination_test(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    destination_id: i64,
    destination_name: &str,
    destination_kind: DestinationKind,
    key: &str,
) -> Result<i64, sqlx::Error> {
    store::enqueue(
        connection,
        NewDelivery {
            workspace,
            channel: destination_kind.as_str(),
            recipient: None,
            destination_id: Some(destination_id),
            destination_name_snapshot: Some(destination_name),
            retried_from_delivery_id: None,
            dedupe_key: format!("test:{key}:dest:{destination_id}"),
            message: &Message::Test,
            suppressed: None,
            choice: None,
        },
    )
    .await?
    .ok_or(sqlx::Error::RowNotFound)
}

async fn attempt(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    claimed: &Claimed,
    test_hooks: Option<&DestinationTestHooks>,
) -> AttemptOutcome {
    // A message stored before names were kept off shared channels still carries them.
    let mut message = if store::is_personal(&claimed.channel) {
        claimed.message.0.clone()
    } else {
        claimed.message.0.shared()
    };
    // A member deactivated after the message was queued receives nothing, on any channel, and one
    // who may no longer open its record is not told its title.
    let mut language = UNTRANSLATED;
    let contact = match claimed.recipient_member_id.as_deref() {
        Some(member) => {
            let Ok(mut connection) = pool.acquire().await else {
                return AttemptOutcome::err(Failure::Unreachable, None);
            };
            let reader =
                match store::active_member(&mut connection, &claimed.workspace_id, member).await {
                    Ok(Some(reader)) => reader,
                    Ok(None) => return AttemptOutcome::err(Failure::MemberInactive, None),
                    Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
                };
            match still_open::may_be_told(&mut connection, &reader, &message).await {
                Ok(true) => {}
                Ok(false) => return AttemptOutcome::err(Failure::NoAccess, None),
                Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
            }
            message =
                match still_open::digest_now(&mut connection, &reader, message, Utc::now()).await {
                    Ok(Some(message)) => message,
                    Ok(None) => return AttemptOutcome::err(Failure::NoAccess, None),
                    Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
                };
            language =
                match store::mail_language(&mut connection, &claimed.workspace_id, member).await {
                    Ok(chosen) => account_mail::language(chosen.as_deref().unwrap_or(UNTRANSLATED)),
                    Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
                };
            match store::contact(&mut connection, &claimed.workspace_id, member).await {
                Ok(Some(address)) => address,
                Ok(None) => return AttemptOutcome::err(Failure::MemberInactive, None),
                Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
            }
        }
        None => None,
    };

    if let Some(destination_id) = claimed.destination_id {
        let Ok(mut connection) = pool.acquire().await else {
            return AttemptOutcome::err(Failure::Unreachable, None);
        };
        let dest = match destinations::load_for_delivery(
            &mut connection,
            &claimed.workspace_id,
            destination_id,
        )
        .await
        {
            Ok(Some(dest)) => dest,
            Ok(None) => return AttemptOutcome::err(Failure::NotConfigured, None),
            Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
        };
        drop(connection);

        if !dest.enabled && message.event() != "test" {
            return AttemptOutcome::err(Failure::NotConfigured, None);
        }
        let Some(seal) = seal else {
            return AttemptOutcome::err(Failure::NotConfigured, None);
        };
        let Some(url) = seal.open_url(&claimed.workspace_id, dest.id, &dest.sealed_url) else {
            return AttemptOutcome::err(Failure::NotConfigured, None);
        };

        let (body, signing_secret) = match dest.kind {
            DestinationKind::Slack => (
                message.slack(&config.public_origin, &claimed.workspace_id),
                None,
            ),
            DestinationKind::Teams => (
                message.teams(&config.public_origin, &claimed.workspace_id),
                None,
            ),
            DestinationKind::Webhook => {
                let Some(sealed_secret) = dest.sealed_signing_secret.as_deref() else {
                    return AttemptOutcome::err(Failure::NotConfigured, None);
                };
                let Some(secret) =
                    seal.open_signing_secret(&claimed.workspace_id, dest.id, sealed_secret)
                else {
                    return AttemptOutcome::err(Failure::NotConfigured, None);
                };
                let body = message.webhook(
                    &config.public_origin,
                    &claimed.workspace_id,
                    claimed.id,
                    claimed.recipient_member_id.as_deref(),
                );
                (body, Some(secret))
            }
        };

        return transport::send_destination(
            DestinationSend {
                kind: dest.kind,
                destination_id: dest.id,
                url: url.as_str(),
                signing_secret: signing_secret.as_deref(),
                delivery_id: claimed.id,
                event: message.event(),
                timestamp: claimed.now_epoch,
                body,
            },
            test_hooks,
        )
        .await;
    }

    // A delivery queued for a workspace destination that was later deleted (ON DELETE SET NULL
    // cleared destination_id while keeping destination_name_snapshot) must never fall through to
    // the global server webhook.
    if claimed.destination_name_snapshot.is_some() {
        return AttemptOutcome::err(Failure::NotConfigured, None);
    }

    match claimed.channel.as_str() {
        EMAIL => {
            let Some(smtp) = config.smtp.as_ref() else {
                return AttemptOutcome::err(Failure::NotConfigured, None);
            };
            let Some(address) = contact else {
                return AttemptOutcome::err(Failure::NoContactAddress, None);
            };
            let (subject, mut text) = message.email(&config.public_origin, language);
            let mut page = message.page(&config.public_origin, language);
            let words = notice_mail::words(language);
            let links = match (claimed.recipient_member_id.as_deref(), message.category()) {
                (Some(member), Some(category)) => {
                    let Ok(mut connection) = pool.acquire().await else {
                        return AttemptOutcome::err(Failure::Unreachable, None);
                    };
                    match unsubscribe::links(
                        &mut connection,
                        seal,
                        &config.public_origin,
                        &claimed.workspace_id,
                        member,
                        category,
                    )
                    .await
                    {
                        Ok(links) => links,
                        Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
                    }
                }
                _ => None,
            };
            if claimed.recipient_member_id.is_some() && message.category().is_some() {
                let settings = format!("{}/settings/notifications", config.public_origin);
                text.push_str(&format!("\n{} {settings}\n", words.choose));
                page.choices
                    .push(Link::new(&words.page.preferences, settings));
            }
            if let Some(links) = &links {
                text.push_str(&format!("{} {}\n", words.turn_off, links.page));
                let stop = if message.category() == Some(NotificationCategory::WorkDigest) {
                    &words.page.stop_digest
                } else {
                    &words.page.stop_notices
                };
                page.choices.insert(0, Link::new(stop, &links.page));
            }
            page.from = match pool.acquire().await {
                Ok(mut connection) => store::workspace_name(&mut connection, &claimed.workspace_id)
                    .await
                    .ok()
                    .flatten(),
                Err(_) => None,
            };
            let logo = logo(pool, &claimed.workspace_id).await;
            transport::send_email(
                smtp,
                &address,
                language,
                Email {
                    subject,
                    text,
                    page,
                    logo,
                },
                links.as_ref().map(|links| links.one_click.as_str()),
            )
            .await
        }
        WEBHOOK => {
            let Some(webhook) = config.webhook.as_ref() else {
                return AttemptOutcome::err(Failure::NotConfigured, None);
            };
            let body = message.webhook(
                &config.public_origin,
                &claimed.workspace_id,
                claimed.id,
                claimed.recipient_member_id.as_deref(),
            );
            transport::send_webhook(
                webhook,
                claimed.id,
                message.event(),
                claimed.now_epoch,
                body,
            )
            .await
        }
        SLACK_DIRECT => {
            let (Some(member), Some(address)) = (claimed.recipient_member_id.as_deref(), contact)
            else {
                return AttemptOutcome::err(Failure::NoContactAddress, None);
            };
            // A member who turned Slack off while the message waited gets no more of them there.
            if let Some(category) = message.category() {
                let applied = async {
                    let mut connection = pool.acquire().await?;
                    choices::applied(&mut connection, &claimed.workspace_id, member, category).await
                };
                match applied.await {
                    Ok(Some(applied)) if applied.slack => {}
                    Ok(Some(_)) => return AttemptOutcome::err(Failure::OptedOut, None),
                    Ok(None) => return AttemptOutcome::err(Failure::MemberInactive, None),
                    Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
                }
            }
            slack_direct::send(
                pool,
                seal,
                &claimed.workspace_id,
                member,
                &address,
                &message,
                &config.public_origin,
                language,
                test_hooks,
            )
            .await
        }
        _ => AttemptOutcome::err(Failure::NotConfigured, None),
    }
}

/// Sends up to one page of the deliveries that are due, in one workspace or all, and returns
/// how many it attempted. Several workspaces are served at once, each gets one message at a time
/// and those whose messages took long come last, so a destination that answers late or not at all
/// holds up its own workspace only. Each delivery is leased just before its own attempt, so the
/// webhook timestamp is the time of sending and a slow message never lets another worker take the
/// next.
pub async fn deliver_due(
    pool: &PgPool,
    config: &Config,
    workspace: Option<&str>,
) -> Result<usize, sqlx::Error> {
    deliver_due_with_hooks(pool, config, None, workspace, None).await
}

/// Like [`deliver_due`], supplying the server's [`NotificationSeal`] so workspace-configured
/// Slack, Teams, and custom webhook destinations can be decrypted and delivered.
pub async fn deliver_due_with_seal(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    workspace: Option<&str>,
) -> Result<usize, sqlx::Error> {
    deliver_due_with_hooks(pool, config, seal, workspace, None).await
}

/// Sends what is due in one workspace after an answer that does not wait for it.
pub(crate) fn deliver_soon(
    pool: PgPool,
    config: Arc<Config>,
    seal: Option<Arc<NotificationSeal>>,
    workspace: String,
    test_hooks: Option<DestinationTestHooks>,
) {
    tokio::spawn(async move {
        if deliver_due_with_hooks(
            &pool,
            &config,
            seal.as_deref(),
            Some(&workspace),
            test_hooks.as_ref(),
        )
        .await
        .is_err()
        {
            tracing::warn!("Could not deliver a notification sent by hand");
        }
    });
}

/// Like [`deliver_due_with_seal`], also accepting test-only hooks in test builds.
pub async fn deliver_due_with_hooks(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    workspace: Option<&str>,
    test_hooks: Option<&DestinationTestHooks>,
) -> Result<usize, sqlx::Error> {
    let lane = async |lane| {
        let mut times = SendingTimes::default();
        deliver_page(pool, config, seal, lane, workspace, test_hooks, &mut times).await
    };
    let (main, slack) = tokio::join!(lane(Lane::Main), lane(Lane::SlackDirect));
    Ok(main? + slack?)
}

async fn deliver_page(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    lane: Lane,
    workspace: Option<&str>,
    test_hooks: Option<&DestinationTestHooks>,
    times: &mut SendingTimes,
) -> Result<usize, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(pool).await? {
        return Ok(0);
    }
    let mut attempted = 0;
    let mut under_way = FuturesUnordered::new();
    let mut busy: Vec<String> = Vec::new();
    let mut result = Ok(());
    loop {
        // After a failure nothing more is claimed, and what is under way still ends and is recorded.
        while result.is_ok() && attempted < PAGE_SIZE && busy.len() < WORKSPACES_AT_ONCE {
            match claim_next(pool, workspace, &busy, &times.recent(), lane).await {
                Ok(Some(delivery)) => {
                    attempted += 1;
                    busy.push(delivery.workspace_id.clone());
                    under_way.push(send(pool, config, seal, delivery, test_hooks));
                }
                Ok(None) => break,
                Err(error) => result = Err(error),
            }
        }
        let Some((served, took, sent)) = under_way.next().await else {
            break;
        };
        busy.retain(|workspace| *workspace != served);
        times.add(served, took);
        result = result.and(sent);
    }
    result.map(|()| attempted)
}

async fn claim_next(
    pool: &PgPool,
    workspace: Option<&str>,
    busy: &[String],
    recent: &Recent<'_>,
    lane: Lane,
) -> Result<Option<Claimed>, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    store::claim_next(
        &mut connection,
        workspace,
        busy,
        recent,
        lane,
        LEASE_SECONDS,
    )
    .await
}

/// Sends one claimed delivery and records how it ended. Returns the workspace it was for and how
/// long the sending took.
async fn send(
    pool: &PgPool,
    config: &Config,
    seal: Option<&NotificationSeal>,
    delivery: Claimed,
    test_hooks: Option<&DestinationTestHooks>,
) -> (String, Duration, Result<(), sqlx::Error>) {
    let started = Instant::now();
    let outcome = attempt(pool, config, seal, &delivery, test_hooks).await;
    let took = started.elapsed();
    let recorded = async {
        let mut connection = pool.acquire().await?;
        store::finish(
            &mut connection,
            &delivery,
            outcome,
            config.max_attempts,
            config.retry_after.as_secs_f64(),
        )
        .await
    }
    .await;
    (delivery.workspace_id, took, recorded)
}
