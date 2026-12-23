//! What changed between two reads of a vendor's public signals. Each read is compared with what
//! was last known of the same signal, never with a read that failed, so an unanswered request
//! neither hides a loss nor invents one. The first time a signal is known only sets what later
//! reads are compared with.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Extension, Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use open_compliance_email_domain::public_signals::{
    DomainSignals, HIDDEN_CONTACT, SignalState, TLS_EXPIRED, WebsiteKind, breaches, covers_page,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    public_signals::{VendorPublicSignals, bind_session, respond, scope},
    signal_schedule::SignalSchedule,
};
use crate::{
    ApiError, AppError, AppState, access,
    errors::{self, invalid},
    people::{NamesPeople, PersonRef, person_json},
    validation::positive_id,
};

/// A signal that no longer holds counts as lost only when a read this much later agrees, so a
/// website under maintenance is not a change.
const CONFIRM_LOSS_AFTER: TimeDelta = TimeDelta::hours(12);

/// The most changes the page lists: every one still to be seen comes first.
const CHANGES_LISTED: i64 = 50;

/// What changed.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema, sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SignalChangeKind {
    /// The breach catalogue lists a breach it did not list for the domain before.
    BreachListed,
    /// The certificate the website serves has expired.
    CertificateExpired,
    /// The website no longer serves TLS as it did, for another reason than an expired certificate.
    TlsLost,
    /// A test of the SPF or DMARC records that passed no longer does.
    EmailLost,
    /// security.txt is gone, incomplete or expired.
    SecurityTxtLost,
    /// A security or trust page answers that it does not exist.
    SecurityPageGone,
}

impl SignalChangeKind {
    pub const ALL: [Self; 6] = [
        Self::BreachListed,
        Self::CertificateExpired,
        Self::TlsLost,
        Self::EmailLost,
        Self::SecurityTxtLost,
        Self::SecurityPageGone,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BreachListed => "breach_listed",
            Self::CertificateExpired => "certificate_expired",
            Self::TlsLost => "tls_lost",
            Self::EmailLost => "email_lost",
            Self::SecurityTxtLost => "security_txt_lost",
            Self::SecurityPageGone => "security_page_gone",
        }
    }

    /// The change in a few words, for My work and messages. The web translates these texts.
    pub const fn summary(self) -> &'static str {
        match self {
            Self::BreachListed => "New breach notice on Have I Been Pwned",
            Self::CertificateExpired => "Website certificate expired",
            Self::TlsLost => "Website TLS no longer met",
            Self::EmailLost => "SPF or DMARC test no longer passes",
            Self::SecurityTxtLost => "security.txt no longer met",
            Self::SecurityPageGone => "Security page not found",
        }
    }
}

/// Several changes of one vendor in a few words.
pub fn summary_of_many(count: usize) -> String {
    format!("{count} public signals changed")
}

/// One change found by a read.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorSignalChange {
    id: String,
    domain: String,
    kind: SignalChangeKind,
    /// The public address the change was read from; null for public DNS.
    #[schema(required = true)]
    source_url: Option<String>,
    /// The breach, as the catalogue names it.
    #[schema(required = true)]
    title: Option<String>,
    /// How many accounts the catalogue counts in the breach.
    #[schema(required = true)]
    accounts: Option<i64>,
    /// The day of the breach, or the day the certificate or file expired.
    #[schema(required = true)]
    occurred_on: Option<NaiveDate>,
    /// When the read that found it was made.
    found_at: DateTime<Utc>,
    /// When a later read found the signal in place again.
    #[schema(required = true)]
    ended_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    seen_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    seen_by: Option<PersonRef>,
    /// Whether it still waits for someone to see it.
    open: bool,
}

impl NamesPeople for VendorSignalChange {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.seen_by.iter_mut().collect()
    }
}

/// SQL predicate: the change `change` still waits to be seen. One that ended by itself, or whose
/// domain is no longer listed or was removed and listed again since, does not, unless the server
/// itself took the domain off and the change outlives it.
pub fn open_sql(change: &str) -> String {
    format!(
        "({change}.seen_at IS NULL AND {change}.ended_at IS NULL
          AND ({change}.outlives_domain OR EXISTS (
            SELECT 1 FROM vendor_signal_domains listed
            WHERE (listed.workspace_id, listed.vendor_id, listed.domain)
                = ({change}.workspace_id, {change}.vendor_id, {change}.domain)
              AND listed.added_at <= {change}.found_at)))"
    )
}

/// A signal's last known state.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Held {
    holds: bool,
    /// When a read first found it lost, until a later read confirms or refutes that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lost_since: Option<DateTime<Utc>>,
    /// Whether it held once and was lost since, unlike one that never held.
    #[serde(default)]
    is_lost: bool,
}

/// What reads are compared with. A signal never known is absent.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Known {
    /// Each SPF and DMARC test by its title: a domain that fails one can still lose another.
    email: BTreeMap<String, Held>,
    tls: Option<Held>,
    certificate_expires_at: Option<DateTime<Utc>>,
    security_txt: Option<Held>,
    /// Whether a met security.txt was read since contacts with hidden characters are left out, so
    /// that it had one that is shown. What was known before may rest on such a contact.
    has_shown_contact: bool,
    /// When the catalogue listed each breach already known.
    breaches: Option<BTreeSet<DateTime<Utc>>>,
    /// The security page the website last linked.
    website_page: Option<String>,
    pages: BTreeMap<String, Held>,
    /// The security pages on the domain that the last look could not read.
    pages_unread: BTreeSet<String>,
}

impl Known {
    /// The security pages to look at on this read: the ones the vendor's record names, and the
    /// one its website links or last linked.
    pub(super) fn pages_to_read(
        &self,
        signals: &DomainSignals,
        recorded: &[String],
    ) -> BTreeSet<String> {
        recorded
            .iter()
            .cloned()
            .chain(linked_page(signals).or_else(|| self.website_page.clone()))
            .collect()
    }
}

impl Known {
    /// Whether no signal was ever read, so later reads have nothing to be compared with.
    pub(super) fn is_empty(&self) -> bool {
        self.email.is_empty()
            && self.tls.is_none()
            && self.security_txt.is_none()
            && self.breaches.is_none()
            && self.pages.is_empty()
    }

    /// Whether a signal is known that `before` did not know, so nothing was compared for it yet.
    pub(super) fn has_more_than(&self, before: &Self) -> bool {
        self.email
            .keys()
            .any(|test| !before.email.contains_key(test))
            || self.tls.is_some() && before.tls.is_none()
            || self.security_txt.is_some() && before.security_txt.is_none()
            || self.breaches.is_some() && before.breaches.is_none()
            || self
                .pages
                .keys()
                .any(|page| !before.pages.contains_key(page))
    }

    /// Whether a signal was found lost and waits for a later read to confirm it.
    pub(super) fn has_open_loss(&self) -> bool {
        [self.tls, self.security_txt]
            .into_iter()
            .flatten()
            .chain(self.email.values().copied())
            .chain(self.pages.values().copied())
            .any(|held| held.lost_since.is_some())
    }
}

fn linked_page(signals: &DomainSignals) -> Option<String> {
    signals
        .website
        .iter()
        .flatten()
        .find(|item| item.kind == WebsiteKind::Security)
        .map(|item| item.url.clone())
}

#[derive(Debug, Eq, PartialEq)]
enum Turn {
    Same,
    Lost,
    Back,
}

/// Moves one signal to what a read says of it: `None` when the read could not tell. `is_certain`
/// is a loss that needs no second read.
fn turn(
    held: &mut Option<Held>,
    now_holds: Option<bool>,
    is_certain: bool,
    at: DateTime<Utc>,
) -> Turn {
    let Some(now_holds) = now_holds else {
        return Turn::Same;
    };
    let Some(state) = held else {
        *held = Some(Held {
            holds: now_holds,
            lost_since: None,
            is_lost: false,
        });
        return Turn::Same;
    };
    match (state.holds, now_holds) {
        (true, true) => {
            state.lost_since = None;
            Turn::Same
        }
        (false, false) => Turn::Same,
        (false, true) => {
            state.holds = true;
            state.is_lost = false;
            Turn::Back
        }
        (true, false) => {
            let since = *state.lost_since.get_or_insert(at);
            if !is_certain && at - since < CONFIRM_LOSS_AFTER {
                return Turn::Same;
            }
            *state = Held {
                holds: false,
                lost_since: None,
                is_lost: true,
            };
            Turn::Lost
        }
    }
}

fn holds(state: SignalState) -> Option<bool> {
    match state {
        SignalState::Met => Some(true),
        SignalState::NotMet => Some(false),
        SignalState::Unknown => None,
    }
}

struct Found {
    kind: SignalChangeKind,
    source_url: Option<String>,
    title: Option<String>,
    listed_at: Option<DateTime<Utc>>,
    accounts: Option<i64>,
    occurred_on: Option<NaiveDate>,
}

impl Found {
    fn at(kind: SignalChangeKind, source_url: Option<String>) -> Self {
        Self {
            kind,
            source_url,
            title: None,
            listed_at: None,
            accounts: None,
            occurred_on: None,
        }
    }
}

#[derive(Default)]
struct Compared {
    found: Vec<Found>,
    /// The kinds a read found in place again, with the page for a security page.
    ended: Vec<(SignalChangeKind, Option<String>)>,
}

/// Moves every SPF and DMARC test to what a read says of it. The signal is lost when a test that
/// passed no longer does, and back once no lost test is left.
fn turn_email(known: &mut BTreeMap<String, Held>, signals: &DomainSignals) -> Turn {
    let mut overall = Turn::Same;
    if !signals.email.checks.is_empty() {
        // A test that is no longer read can neither come back nor be confirmed lost.
        known.retain(|title, _| {
            signals
                .email
                .checks
                .iter()
                .any(|check| check.title == *title)
        });
    }
    for check in &signals.email.checks {
        let now_holds = match check.outcome.as_str() {
            "passed" => Some(true),
            "failed" => Some(false),
            _ => None,
        };
        let mut held = known.get(&check.title).copied();
        match turn(&mut held, now_holds, false, signals.read_at) {
            Turn::Lost => overall = Turn::Lost,
            Turn::Back if overall == Turn::Same => overall = Turn::Back,
            Turn::Back | Turn::Same => {}
        }
        if let Some(held) = held {
            known.insert(check.title.clone(), held);
        }
    }
    if overall == Turn::Back && known.values().any(|held| held.is_lost) {
        return Turn::Same;
    }
    overall
}

/// Compares a read with what was known and moves `known` to it. `pages` holds every security page
/// that was looked at: whether it is still there, or `None` when it did not answer.
fn compare(
    known: &mut Known,
    domain: &str,
    signals: &DomainSignals,
    pages: Option<&BTreeMap<String, Option<bool>>>,
) -> Compared {
    use SignalChangeKind as K;
    let at = signals.read_at;
    let mut compared = Compared::default();

    match turn_email(&mut known.email, signals) {
        Turn::Lost => compared.found.push(Found::at(K::EmailLost, None)),
        Turn::Back => compared.ended.push((K::EmailLost, None)),
        Turn::Same => {}
    }

    let is_expired = signals.tls.state == SignalState::NotMet
        && signals.tls.problem.as_deref() == Some(TLS_EXPIRED);
    match turn(&mut known.tls, holds(signals.tls.state), is_expired, at) {
        Turn::Lost => {
            let kind = if is_expired {
                K::CertificateExpired
            } else {
                K::TlsLost
            };
            let mut found = Found::at(kind, Some(format!("https://{domain}/")));
            if is_expired {
                // The refused handshake names no date; the last certificate read does.
                found.occurred_on = known
                    .certificate_expires_at
                    .filter(|expired| *expired <= at)
                    .map(|expired| expired.date_naive());
            }
            compared.found.push(found);
        }
        Turn::Back => {
            compared.ended.push((K::CertificateExpired, None));
            compared.ended.push((K::TlsLost, None));
        }
        Turn::Same => {}
    }
    if signals.tls.certificate_expires_at.is_some() {
        known.certificate_expires_at = signals.tls.certificate_expires_at;
    }

    let file = &signals.security_txt;
    let expired_on = file.expires_at.filter(|expires| *expires <= at);
    known.has_shown_contact |= file.state == SignalState::Met;
    // The file may have held only this contact all along: nothing is lost, and what an earlier read
    // took for a loss is not confirmed.
    let file_holds = if file.problem.as_deref() == Some(HIDDEN_CONTACT) && !known.has_shown_contact
    {
        if let Some(held) = &mut known.security_txt {
            held.lost_since = None;
        }
        None
    } else {
        holds(file.state)
    };
    match turn(
        &mut known.security_txt,
        file_holds,
        expired_on.is_some(),
        at,
    ) {
        Turn::Lost => {
            let address = file
                .url
                .clone()
                .unwrap_or_else(|| format!("https://{domain}/.well-known/security.txt"));
            let mut found = Found::at(K::SecurityTxtLost, Some(address));
            found.occurred_on = expired_on.map(|expired| expired.date_naive());
            compared.found.push(found);
        }
        Turn::Back => compared.ended.push((K::SecurityTxtLost, None)),
        Turn::Same => {}
    }

    if let Some(notices) = &signals.breaches {
        let is_first = known.breaches.is_none();
        let listed = known.breaches.get_or_insert_default();
        for notice in notices {
            if !listed.insert(notice.listed_at) || is_first {
                continue;
            }
            compared.found.push(Found {
                title: Some(notice.title.clone()),
                listed_at: Some(notice.listed_at),
                accounts: Some(notice.accounts),
                occurred_on: Some(notice.breach_date),
                ..Found::at(K::BreachListed, Some(breaches::SOURCE.to_owned()))
            });
        }
    }

    if let Some(page) = linked_page(signals) {
        known.website_page = Some(page);
    }
    if let Some(pages) = pages {
        // A page nobody follows any more can neither be confirmed lost nor come back.
        known.pages.retain(|page, _| pages.contains_key(page));
        known.pages_unread = pages
            .iter()
            .filter(|(page, is_there)| is_there.is_none() && covers_page(domain, page))
            .map(|(page, _)| page.clone())
            .collect();
        for (page, is_there) in pages {
            let Some(is_there) = is_there else { continue };
            let mut held = known.pages.get(page).copied();
            // A page that never answered was not there to disappear.
            let is_known = held.is_some() || *is_there;
            match turn(&mut held, is_known.then_some(*is_there), false, at) {
                Turn::Lost => compared
                    .found
                    .push(Found::at(K::SecurityPageGone, Some(page.clone()))),
                // Also a page that was not followed for a while closes its change once it answers.
                Turn::Back | Turn::Same if *is_there => compared
                    .ended
                    .push((K::SecurityPageGone, Some(page.clone()))),
                Turn::Back | Turn::Same => {}
            }
            if let Some(held) = held {
                known.pages.insert(page.clone(), held);
            }
        }
    }
    compared
}

/// Compares a stored read with what the domain's row knew, keeps the changes, and returns what
/// later reads are compared with. The caller holds the domain's row.
pub(super) async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    domain: &str,
    known: Option<Known>,
    signals: &DomainSignals,
    pages: Option<&BTreeMap<String, Option<bool>>>,
) -> Result<Known, AppError> {
    let mut known = known.unwrap_or_default();
    let compared = compare(&mut known, domain, signals, pages);
    for (kind, page) in compared.ended {
        sqlx::query(
            "UPDATE vendor_signal_changes SET ended_at = $6
             WHERE (workspace_id, vendor_id, domain) = ($1, $2, $3) AND kind = $4
               AND ended_at IS NULL AND ($5::text IS NULL OR source_url = $5)",
        )
        .bind(workspace)
        .bind(vendor_id)
        .bind(domain)
        .bind(kind)
        .bind(page)
        .bind(signals.read_at)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    for found in compared.found {
        // Two domains of one vendor can both be listed with the same breach.
        sqlx::query(
            "INSERT INTO vendor_signal_changes
                 (workspace_id, vendor_id, domain, kind, source_url, title, listed_at, accounts,
                  occurred_on, found_at)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
             WHERE $7::timestamptz IS NULL OR NOT EXISTS (
                 SELECT 1 FROM vendor_signal_changes
                 WHERE (workspace_id, vendor_id, listed_at, title) = ($1, $2, $7, $6))",
        )
        .bind(workspace)
        .bind(vendor_id)
        .bind(domain)
        .bind(found.kind)
        .bind(found.source_url)
        .bind(found.title)
        .bind(found.listed_at)
        .bind(found.accounts)
        .bind(found.occurred_on)
        .bind(signals.read_at)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(known)
}

/// The vendor's changes: those still to be seen first, then the newest.
pub(super) async fn listed(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
) -> Result<Vec<VendorSignalChange>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS id, c.domain, c.kind, c.source_url, c.title, c.accounts,
                c.occurred_on, c.found_at, c.ended_at, c.seen_at, {seen_by} AS seen_by,
                {open} AS open
         FROM vendor_signal_changes c
         WHERE (c.workspace_id, c.vendor_id) = ($1, $2)
         ORDER BY open DESC, c.found_at DESC, c.id DESC
         LIMIT {CHANGES_LISTED}",
        seen_by = person_json("c.workspace_id", "c.seen_by_member_id"),
        open = open_sql("c"),
    )))
    .bind(workspace)
    .bind(vendor_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Marks changes of a vendor's public signals as seen.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkVendorSignalChangesSeen {
    workspace_id: String,
    member_id: String,
    /// The changes the member had in front of them, at most 50.
    ids: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/api/vendors/{id}/public-signals/changes/seen",
    operation_id = "markVendorSignalChangesSeen",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = MarkVendorSignalChangesSeen,
    responses(
        (status = 200, description = "The named changes are seen; one seen before keeps who saw it first", body = VendorPublicSignals),
        (status = 400, description = "Invalid vendor ID or request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 500, description = "The changes could not be marked", body = ApiError)
    )
)]
pub async fn mark_seen(
    State(state): State<AppState>,
    Path(id): Path<String>,
    schedule: Option<Extension<SignalSchedule>>,
    headers: HeaderMap,
    payload: Result<Json<MarkVendorSignalChangesSeen>, JsonRejection>,
) -> Result<Json<VendorPublicSignals>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    if input.ids.is_empty() || input.ids.len() as i64 > CHANGES_LISTED {
        return Err(invalid());
    }
    let ids = input
        .ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let scope = scope(&mut tx, &member.workspace_id, vendor_id, true).await?;
    sqlx::query(
        "UPDATE vendor_signal_changes
         SET seen_at = statement_timestamp(), seen_by_member_id = $4
         WHERE (workspace_id, vendor_id) = ($1, $2) AND id = ANY($3) AND seen_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(&ids)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let response = respond(&mut tx, member, vendor_id, scope, schedule).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
