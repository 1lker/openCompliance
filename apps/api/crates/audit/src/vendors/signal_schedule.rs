//! Reads every vendor's public signals on a schedule and tells the vendor's owner what changed.
//!
//! The reads are spread over the interval and only a few run at once, so hundreds of vendors make
//! neither a burst of requests nor one of messages. Nothing about the workspace leaves with them:
//! only the vendor's domain is asked about.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
    time::Duration,
};

use axum::Extension;
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream};
use open_compliance_core::{installation_identity, signin_throttle::SYSTEM_MEMBER_ID};
use open_compliance_email_domain::public_signals::{DomainSignals, PublicSignalReader};
use reqwest::Url;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::{FromRow, PgConnection, PgPool, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    VendorStatus,
    public_signals::{scope, store_read, validated_domain},
    signal_changes::{Known, SignalChangeKind, open_sql, summary_of_many},
};
use crate::{
    AppError,
    access::{DEMO_WORKSPACE, WORKSPACE as EXAMPLE_WORKSPACE},
    capabilities::Capability,
    config::invalid_setting,
    errors,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    route_guard::MANAGE_PROGRAM,
};

/// The setting that says how often the signals are read, or that they are not.
pub const SETTING: &str = "OPEN_COMPLIANCE_VENDOR_SIGNAL_READS";

/// How often the schedule looks for domains that are due.
const TICK: Duration = Duration::from_secs(300);

/// Domains read in one look, so at most 5,760 a day; more than that are read in turn, later.
const DOMAINS_PER_TICK: i64 = 20;

/// Domains read at the same time.
const READS_AT_ONCE: usize = 4;

/// Vendors whose website's domain is listed in one look.
const WEBSITES_PER_TICK: i64 = 20;

/// How long the address lookup of a website may take before the vendor is left for a later look.
const LOOKUP_BUDGET: Duration = Duration::from_secs(3);

/// A website that is not public is looked up again after this long; one without an answer after
/// [`RETRY_SECONDS`].
const LOOKUP_AGAIN_SECONDS: f64 = 86_400.0;

/// When a claimed domain or website is due again if nothing is stored for it, because the server
/// stopped or the lookup had no answer.
const RETRY_SECONDS: f64 = 3600.0;

/// After a first sign that a signal was lost, the domain is read again this soon to confirm it.
pub(super) const CONFIRM_SECONDS: f64 = 86_400.0;

/// The share of the interval a domain's next read may move, so domains read together drift apart.
const SPREAD: f64 = 0.1;

/// One person hears of changed signals other than breaches at most this often; what follows is told
/// together.
const QUIET_SECONDS: f64 = 86_400.0;

/// How often every listed domain is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignalSchedule {
    Daily,
    Weekly,
}

impl SignalSchedule {
    const fn seconds(self) -> f64 {
        match self {
            Self::Daily => 86_400.0,
            Self::Weekly => 604_800.0,
        }
    }

    /// The schedule as `workspace` has it: the example workspaces are never read on their own.
    pub(super) fn of(schedule: Option<Extension<Self>>, workspace: &str) -> Option<Self> {
        schedule
            .map(|Extension(schedule)| schedule)
            .filter(|_| ![DEMO_WORKSPACE, EXAMPLE_WORKSPACE].contains(&workspace))
    }
}

/// The schedule [`SETTING`]'s value asks for: daily when it is not set, `None` when it is off. Any
/// other word is refused, so a mistyped "off" stops the server and never sends a domain out.
pub fn configured(value: Option<&str>) -> io::Result<Option<SignalSchedule>> {
    match value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "daily") => Ok(Some(SignalSchedule::Daily)),
        Some("weekly") => Ok(Some(SignalSchedule::Weekly)),
        Some("off") => Ok(None),
        Some(_) => Err(invalid_setting(SETTING, "must be daily, weekly or off")),
    }
}

pub async fn run(pool: PgPool, reader: Arc<dyn PublicSignalReader>, schedule: SignalSchedule) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(error) = run_once(&pool, &reader, schedule).await {
            tracing::warn!(
                ?error,
                "A scheduled read of vendor signals was not completed"
            );
        }
    }
}

/// One look: places new domains in the interval, reads those that are due and tells owners what
/// changed.
pub async fn run_once(
    pool: &PgPool,
    reader: &Arc<dyn PublicSignalReader>,
    schedule: SignalSchedule,
) -> Result<(), AppError> {
    let due = {
        let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
        if installation_identity::is_paused_held(&mut tx)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Ok(());
        }
        place(&mut tx, schedule)
            .await
            .map_err(errors::database_unavailable)?;
        let due = claim(&mut tx).await.map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        due
    };
    stream::iter(due)
        .for_each_concurrent(READS_AT_ONCE, |due| async move {
            if let Err(error) = read_one(pool, reader, schedule, &due).await {
                tracing::warn!(?error, "A vendor domain's signals were not stored");
            }
        })
        .await;
    // Listed after the reads, so a domain listed now takes its place in the interval next time.
    if let Err(error) = list_websites(pool, reader).await {
        tracing::warn!(?error, "Vendors' website domains were not listed");
    }
    announce(pool).await
}

/// SQL predicate: the workspace `workspace` has its vendors read on a schedule.
fn is_read(workspace: &str) -> String {
    format!(
        "{workspace} NOT IN ('{DEMO_WORKSPACE}', '{EXAMPLE_WORKSPACE}')
         AND NOT EXISTS (SELECT 1 FROM workspace_lifecycle lifecycle
                         WHERE lifecycle.workspace_id = {workspace}
                           AND lifecycle.suspended_at IS NOT NULL)"
    )
}

/// Gives each domain without a next read, or with one further away than the interval now allows,
/// a random moment within the interval.
async fn place(connection: &mut PgConnection, schedule: SignalSchedule) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE vendor_signal_domains d
         SET next_read_at = statement_timestamp() + make_interval(secs => $1 * random())
         FROM (SELECT workspace_id, vendor_id, domain FROM vendor_signal_domains
               WHERE next_read_at IS NULL
                  OR next_read_at > statement_timestamp() + make_interval(secs => $1 * (1 + $2))
               FOR UPDATE SKIP LOCKED) unplaced
         WHERE (d.workspace_id, d.vendor_id, d.domain)
             = (unplaced.workspace_id, unplaced.vendor_id, unplaced.domain)",
    )
    .bind(schedule.seconds())
    .bind(SPREAD)
    .execute(connection)
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct Due {
    workspace_id: String,
    vendor_id: i64,
    domain: String,
    known_signals: Option<DbJson<Known>>,
    /// The security and trust pages the vendor's record names.
    pages: Vec<String>,
}

/// Takes the domains that are due and moves them on so that no other server reads them too. Each
/// workspace gets one before any gets its next, longest waiting first, so a workspace with
/// thousands of domains does not hold up the others.
async fn claim(connection: &mut PgConnection) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE vendor_signal_domains d
         SET next_read_at = statement_timestamp() + make_interval(secs => $1)
         FROM (SELECT domain.workspace_id, domain.vendor_id, domain.domain, turn.pages
               FROM (SELECT waiting.workspace_id, waiting.vendor_id, waiting.domain,
                            array_remove(ARRAY[vendor.security_page_url, vendor.trust_page_url], NULL) AS pages,
                            row_number() OVER (PARTITION BY waiting.workspace_id
                                               ORDER BY waiting.next_read_at) AS place
                     FROM vendor_signal_domains waiting
                     JOIN vendor_current vendor USING (workspace_id, vendor_id)
                     WHERE waiting.next_read_at <= statement_timestamp() AND vendor.status <> 'ended'
                       AND {}) turn
               JOIN vendor_signal_domains domain USING (workspace_id, vendor_id, domain)
               WHERE domain.next_read_at <= statement_timestamp()
               ORDER BY turn.place, domain.next_read_at
               LIMIT $2 FOR UPDATE OF domain SKIP LOCKED) due
         WHERE (d.workspace_id, d.vendor_id, d.domain) = (due.workspace_id, due.vendor_id, due.domain)
         RETURNING d.workspace_id, d.vendor_id, d.domain, d.known_signals, due.pages",
        is_read("waiting.workspace_id"),
    )))
    .bind(RETRY_SECONDS)
    .bind(DOMAINS_PER_TICK)
    .fetch_all(connection)
    .await
}

/// Whether this is a restored or drill copy, which must contact nobody. Asked again right before
/// each contact: the copy can be recognised as one after the domains were claimed.
async fn is_paused(pool: &PgPool) -> Result<bool, AppError> {
    installation_identity::is_paused(pool)
        .await
        .map_err(errors::database_unavailable)
}

async fn read_one(
    pool: &PgPool,
    reader: &Arc<dyn PublicSignalReader>,
    schedule: SignalSchedule,
    due: &Due,
) -> Result<(), AppError> {
    if is_paused(pool).await? {
        return Ok(());
    }
    let signals = reader.read(&due.domain).await;
    if is_paused(pool).await? {
        return Ok(());
    }
    let pages = read_pages(reader, due, &signals).await;

    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    let vendor = scope(&mut tx, &due.workspace_id, due.vendor_id, true).await?;
    if vendor.status == VendorStatus::Ended {
        return Ok(());
    }
    let is_loss_open = store_read(
        &mut tx,
        &due.workspace_id,
        due.vendor_id,
        &due.domain,
        &signals,
        Some(&pages),
    )
    .await?;
    let wait = match is_loss_open {
        Some(true) => CONFIRM_SECONDS,
        Some(false) => schedule.seconds(),
        // Somebody's later read is stored already: the claim has this one looked at again soon.
        None => return Ok(()),
    };
    sqlx::query(
        "UPDATE vendor_signal_domains
         SET next_read_at = statement_timestamp()
                 + make_interval(secs => $4 * (1 + $5 * (random() - 0.5)))
         WHERE (workspace_id, vendor_id, domain) = ($1, $2, $3)",
    )
    .bind(&due.workspace_id)
    .bind(due.vendor_id)
    .bind(&due.domain)
    .bind(wait)
    .bind(SPREAD)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)
}

/// Whether each security page of the vendor is still there; `None` for one that could not be read
/// or is not on this domain.
async fn read_pages(
    reader: &Arc<dyn PublicSignalReader>,
    due: &Due,
    signals: &DomainSignals,
) -> BTreeMap<String, Option<bool>> {
    let known = due.known_signals.as_ref().map(|known| known.0.clone());
    let mut pages = BTreeMap::new();
    for page in known.unwrap_or_default().pages_to_read(signals, &due.pages) {
        let is_there = reader.page_exists(&due.domain, &page).await;
        pages.insert(page, is_there);
    }
    pages
}

/// Lists the domain of a vendor's website when nobody listed or removed one: otherwise a vendor
/// would be read only once somebody had opened its signals. An address with a path can belong to a
/// profile on somebody else's site, so it counts only for a vendor from the catalogue. A host that
/// is not public is looked up again a day later, one without an address an hour later; workspaces
/// take turns and vendors never looked up come first, so such hosts never hold up the rest.
async fn list_websites(
    pool: &PgPool,
    reader: &Arc<dyn PublicSignalReader>,
) -> Result<(), AppError> {
    let vendors: Vec<(String, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE vendors looked_up
         SET website_lookup_due_at = statement_timestamp() + make_interval(secs => $2)
         FROM (SELECT base.workspace_id, base.id, turn.website
               FROM (SELECT vendor.workspace_id, vendor.vendor_id, vendor.website,
                            row_number() OVER (
                                PARTITION BY vendor.workspace_id
                                ORDER BY waiting.website_lookup_due_at NULLS FIRST, random()) AS place
                     FROM vendor_current vendor
                     JOIN vendors waiting ON (waiting.workspace_id, waiting.id)
                                           = (vendor.workspace_id, vendor.vendor_id)
                     WHERE waiting.signal_domain_settled_at IS NULL AND vendor.status <> 'ended'
                       AND vendor.website IS NOT NULL
                       AND (waiting.catalog_vendor_id IS NOT NULL OR vendor.website ~* '^https://[^/?#]+/?$')
                       AND NOT EXISTS (SELECT 1 FROM vendor_signal_domains listed
                                       WHERE (listed.workspace_id, listed.vendor_id)
                                           = (vendor.workspace_id, vendor.vendor_id))
                       AND (waiting.website_lookup_due_at IS NULL
                            OR waiting.website_lookup_due_at <= statement_timestamp())
                       AND {}) turn
               JOIN vendors base ON (base.workspace_id, base.id) = (turn.workspace_id, turn.vendor_id)
               WHERE base.website_lookup_due_at IS NULL
                  OR base.website_lookup_due_at <= statement_timestamp()
               ORDER BY turn.place, random()
               LIMIT $1 FOR UPDATE OF base SKIP LOCKED) due
         WHERE (looked_up.workspace_id, looked_up.id) = (due.workspace_id, due.id)
         RETURNING due.workspace_id, due.id, due.website",
        is_read("vendor.workspace_id"),
    )))
    .bind(WEBSITES_PER_TICK)
    .bind(RETRY_SECONDS)
    .fetch_all(pool)
    .await
    .map_err(errors::database_unavailable)?;
    stream::iter(vendors)
        .for_each_concurrent(
            READS_AT_ONCE,
            |(workspace, vendor_id, website)| async move {
                // Looking the address up is a contact too; without an answer the copy counts as paused.
                if is_paused(pool).await.unwrap_or(true) {
                    return;
                }
                // One vendor that cannot be stored must not hold up the others, nor the messages.
                let stored = match look_up(reader, &website).await {
                    Website::Public(domain) => {
                        list_website(pool, &workspace, vendor_id, &website, &domain).await
                    }
                    Website::NotPublic => {
                        leave_website(pool, &workspace, vendor_id, &website).await
                    }
                    Website::Unanswered => Ok(()),
                };
                if let Err(error) = stored {
                    tracing::warn!(?error, "A vendor's website domain was not listed");
                }
            },
        )
        .await;
    Ok(())
}

/// What the address lookup says of a vendor's website.
enum Website {
    /// The first of its domains that is public.
    Public(String),
    NotPublic,
    /// No address was found in time, as while the network is down.
    Unanswered,
}

async fn look_up(reader: &Arc<dyn PublicSignalReader>, website: &str) -> Website {
    let mut answer = Website::NotPublic;
    for domain in website_domains(website) {
        match tokio::time::timeout(LOOKUP_BUDGET, reader.is_public(&domain)).await {
            Ok(Some(true)) => return Website::Public(domain),
            Ok(Some(false)) => {}
            Ok(None) | Err(_) => answer = Website::Unanswered,
        }
    }
    answer
}

/// Leaves a website that is not public for a day, unless somebody corrected it meanwhile: the new
/// one may already wait for another server's lookup.
async fn leave_website(
    pool: &PgPool,
    workspace: &str,
    vendor_id: i64,
    website: &str,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    // Holds the vendor first, so that the website compared is the one the lock was given for.
    scope(&mut tx, workspace, vendor_id, true).await?;
    sqlx::query(
        "UPDATE vendors SET website_lookup_due_at = statement_timestamp() + make_interval(secs => $3)
         WHERE (workspace_id, id) = ($1, $2) AND website_lookup_due_at IS NOT NULL
           AND EXISTS (SELECT 1 FROM vendor_current vendor
                       WHERE (vendor.workspace_id, vendor.vendor_id, vendor.website) = ($1, $2, $4))",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(LOOKUP_AGAIN_SECONDS)
    .bind(website)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)
}

async fn list_website(
    pool: &PgPool,
    workspace: &str,
    vendor_id: i64,
    website: &str,
    domain: &str,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    let vendor = scope(&mut tx, workspace, vendor_id, true).await?;
    if vendor.status == VendorStatus::Ended {
        return Ok(());
    }
    // Somebody may have corrected the website, or listed a domain, during the lookup.
    let listed = sqlx::query(
        "INSERT INTO vendor_signal_domains (workspace_id, vendor_id, domain, added_by_member_id)
         SELECT $1, $2, $3, $4
         FROM vendors base
         JOIN vendor_current vendor ON (vendor.workspace_id, vendor.vendor_id) = (base.workspace_id, base.id)
         WHERE (base.workspace_id, base.id) = ($1, $2) AND base.signal_domain_settled_at IS NULL
           AND vendor.website = $5
           AND NOT EXISTS (SELECT 1 FROM vendor_signal_domains
                           WHERE (workspace_id, vendor_id) = ($1, $2))",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(domain)
    .bind(SYSTEM_MEMBER_ID)
    .bind(website)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if listed.rows_affected() == 0 {
        return Ok(());
    }
    settle_domain(&mut tx, workspace, vendor_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)
}

/// The domains a website address names: without `www` first, where a company keeps its email
/// records, then the host itself.
fn website_domains(website: &str) -> Vec<String> {
    let Ok(url) = Url::parse(website) else {
        return Vec::new();
    };
    let Some(host) = url.domain() else {
        return Vec::new();
    };
    [host.strip_prefix("www."), Some(host)]
        .into_iter()
        .flatten()
        .filter_map(|name| validated_domain(name).ok())
        .collect()
}

/// Takes the domain the server listed off the vendor when its website no longer names it, so the
/// schedule lists the corrected one. A domain a person listed stays, and so does a breach notice
/// nobody has seen: the first read of the new domain would take the same breach for an old one.
/// Called before the vendor's new revision is stored.
pub(super) async fn follow_website(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    website: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE vendors SET website_lookup_due_at = NULL
         WHERE (workspace_id, id) = ($1, $2) AND website_lookup_due_at IS NOT NULL
           AND (SELECT vendor.website FROM vendor_current vendor
                WHERE (vendor.workspace_id, vendor.vendor_id) = ($1, $2)) IS DISTINCT FROM $3",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(website)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let domains = website.map(website_domains).unwrap_or_default();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE vendor_signal_changes c SET outlives_domain = true
         FROM vendor_signal_domains dropped
         WHERE (dropped.workspace_id, dropped.vendor_id, dropped.added_by_member_id) = ($1, $2, $3)
           AND dropped.domain <> ALL($4)
           AND (c.workspace_id, c.vendor_id, c.domain) = ($1, $2, dropped.domain)
           AND c.kind = $5 AND {}",
        open_sql("c"),
    )))
    .bind(workspace)
    .bind(vendor_id)
    .bind(SYSTEM_MEMBER_ID)
    .bind(&domains)
    .bind(SignalChangeKind::BreachListed)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let dropped = sqlx::query(
        "DELETE FROM vendor_signal_domains
         WHERE (workspace_id, vendor_id, added_by_member_id) = ($1, $2, $3)
           AND domain <> ALL($4)",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(SYSTEM_MEMBER_ID)
    .bind(&domains)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if dropped.rows_affected() > 0 {
        sqlx::query(
            "UPDATE vendors SET signal_domain_settled_at = NULL WHERE (workspace_id, id) = ($1, $2)",
        )
        .bind(workspace)
        .bind(vendor_id)
        .execute(connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

/// Leaves it to people from now on which domains the vendor lists.
pub(super) async fn settle_domain(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE vendors SET signal_domain_settled_at = statement_timestamp()
         WHERE (workspace_id, id) = ($1, $2) AND signal_domain_settled_at IS NULL",
    )
    .bind(workspace)
    .bind(vendor_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct Untold {
    workspace_id: String,
    id: i64,
    vendor_id: i64,
    kind: SignalChangeKind,
    domain: String,
    found_at: DateTime<Utc>,
    name: String,
    /// The vendor's owner while they can open its signals; program management is told otherwise.
    recipient: Option<String>,
    /// Whether the recipient was told of other changes within the last day.
    is_recipient_told: bool,
}

/// A workspace's changes by who is told of them and by vendor.
type ByRecipient<'a> = BTreeMap<(Option<&'a str>, i64), Vec<&'a Untold>>;

impl Untold {
    /// The change with where it was read and when, as a message lists it.
    fn line(&self) -> String {
        format!(
            "{} ({}, {})",
            self.kind.summary(),
            self.domain,
            self.found_at.format("%-d %b %Y")
        )
    }

    /// The same in parts, for an email in its reader's language.
    fn parts(&self) -> Value {
        json!({
            "kind": self.kind.as_str(),
            "domain": self.domain,
            "foundOn": self.found_at.date_naive(),
        })
    }
}

/// Tells each owner once about the changes nobody told them of, all of them in one message.
/// An owner told within the last day hears of the next ones when that day has passed; My work
/// lists them at once. Program managers hear of the changes without an owner in the same way. What
/// is told in one look is one message for each person, also for a manager who owns vendors too. A
/// new breach notice is told at the next look, whoever was told before, and starts the day anew:
/// nothing waits longer than a day after it was found.
async fn announce(pool: &PgPool) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    // Two servers that tell at once would not see each other's messages and break the quiet day.
    let is_turn: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('vendor_signal_messages'))")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if !is_turn {
        return Ok(());
    }
    let mut changes: Vec<Untold> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.workspace_id, c.id, c.vendor_id, c.kind, c.domain, c.found_at,
                vendor.name, owner.member_id AS recipient,
                EXISTS (
                    SELECT 1 FROM vendor_signal_changes told
                    WHERE told.workspace_id = c.workspace_id
                      AND told.announced_to IS NOT DISTINCT FROM owner.member_id
                      AND told.announced_at > statement_timestamp() - make_interval(secs => $1)
                ) AS is_recipient_told
         FROM vendor_signal_changes c
         JOIN vendor_current vendor USING (workspace_id, vendor_id)
         LEFT JOIN LATERAL (
             SELECT m.member_id FROM workspace_members m
             LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
             WHERE (m.workspace_id, m.member_id) = (vendor.workspace_id, vendor.owner_member_id)
               AND p.deactivated_at IS NULL AND {manages}
         ) owner ON TRUE
         WHERE c.announced_at IS NULL AND vendor.status <> 'ended' AND {open} AND {read}
         ORDER BY c.workspace_id, c.vendor_id, c.id
         FOR UPDATE OF c SKIP LOCKED",
        manages = MANAGE_PROGRAM.member_sql("m"),
        open = open_sql("c"),
        read = is_read("c.workspace_id"),
    )))
    .bind(QUIET_SECONDS)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    // A breach notice waits for nobody, and what else waits for the same recipient goes with it.
    let with_breach: BTreeSet<(String, Option<String>)> = changes
        .iter()
        .filter(|change| change.kind == SignalChangeKind::BreachListed)
        .map(|change| (change.workspace_id.clone(), change.recipient.clone()))
        .collect();
    changes.retain(|change| {
        !change.is_recipient_told
            || with_breach.contains(&(change.workspace_id.clone(), change.recipient.clone()))
    });

    let mut told: BTreeMap<&str, ByRecipient> = BTreeMap::new();
    for change in &changes {
        told.entry(&change.workspace_id)
            .or_default()
            .entry((change.recipient.as_deref(), change.vendor_id))
            .or_default()
            .push(change);
    }
    for (workspace, vendors) in told {
        let newest = vendors.values().flatten().map(|change| change.id).max();
        // One batch for the workspace: each person gets one message with the vendors they are told of.
        let batch = format!("vendor-signals:{}", newest.unwrap_or_default());
        for ((recipient, vendor_id), changes) in &vendors {
            let kinds: BTreeSet<SignalChangeKind> =
                changes.iter().map(|change| change.kind).collect();
            let summary = match (changes.as_slice(), kinds.first()) {
                ([_], Some(kind)) => kind.summary().to_owned(),
                _ => summary_of_many(changes.len()),
            };
            let scope = match recipient {
                Some(owner) => RecipientScope::members([*owner]),
                None => RecipientScope::capability(Capability::ProgramManagement),
            };
            let event = NewNotificationEvent::new(
                workspace,
                NotificationEventKind::VendorSignalChanged,
                format!("{batch}:{vendor_id}"),
                NotificationTarget::new(
                    "vendor",
                    vendor_id.to_string(),
                    changes[0].name.clone(),
                    format!("/vendors?vendor={vendor_id}&tab=signals"),
                ),
                scope,
            )
            .with_batch_key(&batch)
            .with_payload(Map::from_iter([
                ("summary".to_owned(), Value::String(summary)),
                (
                    "signals".to_owned(),
                    changes.iter().map(|change| change.parts()).collect(),
                ),
                (
                    "changes".to_owned(),
                    changes
                        .iter()
                        .map(|change| Value::String(change.line()))
                        .collect(),
                ),
            ]));
            notification_events::emit_in_connection(&mut tx, event)
                .await
                .map_err(errors::database_unavailable)?;
            let ids: Vec<i64> = changes.iter().map(|change| change.id).collect();
            sqlx::query(
                "UPDATE vendor_signal_changes
                 SET announced_at = statement_timestamp(), announced_to = $3
                 WHERE workspace_id = $1 AND id = ANY($2)",
            )
            .bind(workspace)
            .bind(&ids)
            .bind(recipient)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)
}
