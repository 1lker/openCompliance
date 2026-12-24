//! A vendor's public security signals: the domains an operator lists for the vendor and what can
//! be read about each from outside without the vendor's help (email-domain protection, the TLS
//! its website serves and its security.txt), plus whether the vendor's record names a trust or
//! security page. The signals are facts with the time they were read, never a security rating.
//!
//! Reading reaches the network, so the writing handlers read with no transaction open and check
//! the member again in the transaction that stores the result.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Datelike, TimeDelta, Utc};
use futures_util::future::join_all;
use open_compliance_core::signin_throttle::SYSTEM_MEMBER_ID;
use open_compliance_email_domain::{
    email_domain::records::domain_valid,
    public_signals::{
        DomainSignals, HIDDEN_CONTACT, PublicSignalReader, READER_VERSION, SignalState,
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{Connection, FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    VendorStatus,
    signal_changes::{self, Known, VendorSignalChange},
    signal_schedule::{CONFIRM_SECONDS, SignalSchedule, settle_domain},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid, not_found},
    people::{self, NamesPeople, PersonRef, person_json},
    validation::positive_id,
};

/// The most domains one vendor may list.
pub const MAX_DOMAINS: i64 = 5;

/// A domain read this recently is not read again: Read again then returns what is stored.
const REREAD_AFTER: TimeDelta = TimeDelta::seconds(60);

/// How many signals the summary counts: email-domain protection, TLS, security.txt and a trust
/// or security page.
pub const SIGNAL_COUNT: i32 = 4;

/// Adds a domain to a vendor and reads its signals.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddVendorSignalDomain {
    workspace_id: String,
    member_id: String,
    /// A public DNS name such as `vendor.example`; a URL's scheme and path are not accepted.
    domain: String,
}

/// Reads every listed domain of a vendor again.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadVendorSignals {
    workspace_id: String,
    member_id: String,
}

/// One listed domain and what was last read for it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorSignalDomain {
    domain: String,
    added_at: DateTime<Utc>,
    #[sqlx(json)]
    added_by: PersonRef,
    /// Null until the first read is stored.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    signals: Option<DomainSignals>,
    /// When the schedule reads it next; null when it is not read on a schedule.
    #[schema(required = true)]
    next_read_at: Option<DateTime<Utc>>,
    /// The read every signal known now has been compared with since; null while the last read is
    /// the first of one of them.
    #[schema(required = true)]
    compared_since: Option<DateTime<Utc>>,
    /// Whether the last read could not compare security.txt with earlier ones, because its only
    /// contact holds hidden characters and no contact was ever shown.
    security_txt_not_compared: bool,
    /// The security and trust pages on this domain that the schedule last looked at and could not
    /// read; empty when the vendor is not read on a schedule.
    #[sqlx(json)]
    pages_unread: Vec<String>,
}

impl NamesPeople for VendorSignalDomain {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.added_by]
    }
}

/// How many of the signals hold for a vendor: email-domain protection, TLS and security.txt
/// each hold when they are met on every listed domain; the trust page when the vendor's record
/// names a trust or security page. A count of facts, never a rating.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorSignalSummary {
    pub met: i32,
    pub total: i32,
    /// When the oldest listed domain was last read; null when one has never been read.
    #[schema(required = true)]
    pub read_at: Option<DateTime<Utc>>,
}

/// A vendor's listed domains with their signals.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorPublicSignals {
    access: Member,
    vendor_id: String,
    domains: Vec<VendorSignalDomain>,
    /// The trust or security page the vendor's record names, when it names one.
    #[schema(required = true)]
    trust_page: Option<String>,
    /// Null while no domain is listed.
    #[schema(required = true)]
    summary: Option<VendorSignalSummary>,
    /// How often the server reads the domains on its own; null when it does not.
    #[schema(required = true)]
    schedule: Option<SignalSchedule>,
    /// What reads found changed, the changes nobody has seen yet first, at most 50.
    changes: Vec<VendorSignalChange>,
}

/// SQL for the summary of the vendor at `vendor` (a `vendor_current` or revision alias with
/// `workspace_id`, `vendor_id`, `trust_page_url` and `security_page_url`), as JSON, or NULL
/// while it lists no domain. Kept in step with [`summary`].
pub(crate) fn summary_sql(vendor: &str) -> String {
    // A stored read stays met only until the certificate or file it saw expires.
    let met = |signal: &str, expiry: &str| {
        format!(
            "COALESCE(bool_and(COALESCE(d.signals->'{signal}'->>'state'='met'
                AND CASE
                    WHEN d.signals->'{signal}'->>'{expiry}' IS NULL THEN true
                    -- A year past 9999 is stored with a sign, which a timestamp cannot read.
                    WHEN d.signals->'{signal}'->>'{expiry}' LIKE '+%' THEN true
                    WHEN d.signals->'{signal}'->>'{expiry}' ~ '^(-|0000)' THEN false
                    ELSE (d.signals->'{signal}'->>'{expiry}')::timestamptz>statement_timestamp()
                END,false)),false)::int"
        )
    };
    format!(
        "(SELECT jsonb_build_object(
            'met', {email}+{tls}+{security_txt}
                   +(({vendor}.trust_page_url IS NOT NULL OR {vendor}.security_page_url IS NOT NULL))::int,
            'total', {SIGNAL_COUNT},
            'readAt', CASE WHEN count(*)=count(d.read_at) THEN min(d.read_at) END)
          FROM vendor_signal_domains d
          WHERE (d.workspace_id,d.vendor_id)=({vendor}.workspace_id,{vendor}.vendor_id)
          HAVING count(*)>0)",
        email = met("email", "expiresAt"),
        tls = met("tls", "certificateExpiresAt"),
        security_txt = met("securityTxt", "expiresAt"),
    )
}

/// The summary at `now` of `domains` for a vendor whose record does or does not name a trust
/// page.
pub fn summary(
    domains: &[Option<&DomainSignals>],
    trust_page: bool,
    now: DateTime<Utc>,
) -> Option<VendorSignalSummary> {
    if domains.is_empty() {
        return None;
    }
    let every = |holds: &dyn Fn(&DomainSignals) -> bool| {
        i32::from(domains.iter().all(|signals| signals.is_some_and(holds)))
    };
    let met = |state: SignalState, expires: Option<DateTime<Utc>>| {
        state == SignalState::Met && expires.is_none_or(|expires| expires > now)
    };
    let read: Option<Vec<_>> = domains
        .iter()
        .map(|signals| signals.map(|signals| signals.read_at))
        .collect();
    Some(VendorSignalSummary {
        met: every(&|signals| met(signals.email.state, None))
            + every(&|signals| met(signals.tls.state, signals.tls.certificate_expires_at))
            + every(&|signals| met(signals.security_txt.state, signals.security_txt.expires_at))
            + i32::from(trust_page),
        total: SIGNAL_COUNT,
        read_at: read.and_then(|read| read.into_iter().min()),
    })
}

/// A stored read shows as met only until the certificate or file it saw expires, so a domain's
/// rows agree with the count above them.
fn expire(signals: &mut DomainSignals, now: DateTime<Utc>) {
    let expired = |expires: Option<DateTime<Utc>>| expires.is_some_and(|expires| expires <= now);
    if signals.tls.state == SignalState::Met && expired(signals.tls.certificate_expires_at) {
        signals.tls.state = SignalState::NotMet;
    }
    if signals.security_txt.state == SignalState::Met && expired(signals.security_txt.expires_at) {
        signals.security_txt.state = SignalState::NotMet;
    }
    // A row stored before the parser refused it may hold a year no screen can show.
    let shown = |at: &DateTime<Utc>| at.year() <= 9999;
    signals.security_txt.expires_at = signals.security_txt.expires_at.filter(shown);
}

pub(super) fn bind_session(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// The lowercased domain a request names, or `invalid_request` when it is not a public DNS name.
pub(super) fn validated_domain(raw: &str) -> Result<String, AppError> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain_valid(&name) {
        Ok(name)
    } else {
        Err(invalid())
    }
}

fn installed(
    reader: Option<Extension<Arc<dyn PublicSignalReader>>>,
) -> Result<Arc<dyn PublicSignalReader>, AppError> {
    reader
        .map(|Extension(reader)| reader)
        .ok_or_else(|| AppError::internal(ErrorCode::ResolverUnavailable))
}

#[derive(FromRow)]
pub(super) struct Scope {
    pub(super) status: VendorStatus,
    trust_page: Option<String>,
}

/// The vendor's status and trust page; `404` when the workspace has no such vendor. With `lock`,
/// the vendor row is held until the transaction ends.
pub(super) async fn scope(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    lock: bool,
) -> Result<Scope, AppError> {
    if lock {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM vendors WHERE (workspace_id, id) = ($1, $2) FOR UPDATE",
        )
        .bind(workspace)
        .bind(vendor_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    sqlx::query_as::<_, Scope>(
        "SELECT status, COALESCE(trust_page_url, security_page_url) AS trust_page
         FROM vendor_current WHERE (workspace_id, vendor_id) = ($1, $2)",
    )
    .bind(workspace)
    .bind(vendor_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn domains(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
) -> Result<Vec<VendorSignalDomain>, AppError> {
    let sql = format!(
        "SELECT d.domain, d.added_at, {added_by} AS added_by, d.signals, d.next_read_at,
                CASE WHEN d.compared_since < d.read_at THEN d.compared_since END AS compared_since,
                COALESCE(d.signals->'securityTxt'->>'problem' = $3, false)
                    AND NOT COALESCE((d.known_signals->>'hasShownContact')::boolean, false)
                    AS security_txt_not_compared,
                -- A page that the record no longer names and the website no longer links is not looked at again.
                (SELECT COALESCE(jsonb_agg(page ORDER BY page), '[]')
                 FROM jsonb_array_elements_text(d.known_signals->'pagesUnread') page
                 WHERE page IN (vendor.security_page_url, vendor.trust_page_url,
                                d.known_signals->>'websitePage')) AS pages_unread
         FROM vendor_signal_domains d
         JOIN vendor_current vendor USING (workspace_id, vendor_id)
         WHERE (d.workspace_id, d.vendor_id) = ($1, $2)
         ORDER BY d.added_at, d.domain",
        added_by = person_json("d.workspace_id", "d.added_by_member_id"),
    );
    sqlx::query_as::<_, VendorSignalDomain>(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .bind(vendor_id)
        .bind(HIDDEN_CONTACT)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

pub(super) async fn respond(
    connection: &mut PgConnection,
    member: Member,
    vendor_id: i64,
    vendor: Scope,
    schedule: Option<Extension<SignalSchedule>>,
) -> Result<VendorPublicSignals, AppError> {
    let trust_page = vendor.trust_page;
    let schedule = SignalSchedule::of(schedule, &member.workspace_id)
        .filter(|_| vendor.status != VendorStatus::Ended);
    let mut domains = domains(&mut *connection, &member.workspace_id, vendor_id).await?;
    people::as_seen_by(member.role, domains.iter_mut());
    for domain in &mut domains {
        domain.next_read_at = domain.next_read_at.filter(|_| schedule.is_some());
        if schedule.is_none() {
            // Only the schedule looks at pages, so nothing would ever take the old answer back.
            domain.pages_unread.clear();
        }
    }
    let mut changes = signal_changes::listed(connection, &member.workspace_id, vendor_id).await?;
    people::as_seen_by(member.role, changes.iter_mut());
    let now = Utc::now();
    for signals in domains
        .iter_mut()
        .filter_map(|domain| domain.signals.as_mut())
    {
        expire(signals, now);
    }
    let summary = summary(
        &domains
            .iter()
            .map(|domain| domain.signals.as_ref())
            .collect::<Vec<_>>(),
        trust_page.is_some(),
        now,
    );
    Ok(VendorPublicSignals {
        access: member,
        vendor_id: vendor_id.to_string(),
        domains,
        trust_page,
        summary,
        schedule,
        changes,
    })
}

/// How long recording a review waits for a domain read: well under the browser's 10-second
/// request timeout, so a vendor host that does not answer never fails the review. A read that
/// takes longer is dropped and the review keeps the stored read, whose time shows its age.
const REVIEW_READ_BUDGET: Duration = Duration::from_secs(4);

/// Reads again, with no transaction open, every domain of `listed` not read in the last minute.
/// With a `budget`, a read that does not finish within it is left out.
async fn read_due(
    reader: &Arc<dyn PublicSignalReader>,
    listed: Vec<VendorSignalDomain>,
    budget: Option<Duration>,
) -> HashMap<String, DomainSignals> {
    let now = Utc::now();
    let due = listed
        .into_iter()
        .filter(|domain| {
            domain
                .signals
                .as_ref()
                .is_none_or(|signals| now - signals.read_at >= REREAD_AFTER)
        })
        .map(|domain| domain.domain);
    join_all(due.map(|domain| {
        let reader = Arc::clone(reader);
        async move {
            let signals = match budget {
                Some(budget) => tokio::time::timeout(budget, reader.read(&domain))
                    .await
                    .ok()?,
                None => reader.read(&domain).await,
            };
            Some((domain, signals))
        }
    }))
    .await
    .into_iter()
    .flatten()
    .collect()
}

/// Stores `reads` for the vendor. A domain removed while it was read is not listed again: the
/// update finds no row.
pub(super) async fn store_reads(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    reads: &HashMap<String, DomainSignals>,
) -> Result<(), AppError> {
    for (domain, signals) in reads {
        store_read(connection, workspace, vendor_id, domain, signals, None).await?;
    }
    Ok(())
}

/// Stores the reads made for a review. The review is the person's work: when a read cannot be
/// stored, the review keeps what was read before.
pub(super) async fn store_for_review(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    reads: &HashMap<String, DomainSignals>,
) -> Result<(), AppError> {
    let mut attempt = connection
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    match store_reads(&mut attempt, workspace, vendor_id, reads).await {
        Ok(()) => attempt.commit().await,
        Err(error) => {
            tracing::warn!(?error, "A review was recorded without its new signal reads");
            attempt.rollback().await
        }
    }
    .map_err(errors::database_unavailable)
}

/// The vendor's listed domains, in the transaction that checks a review before its reads.
pub(super) async fn listed(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
) -> Result<Vec<VendorSignalDomain>, AppError> {
    domains(connection, workspace, vendor_id).await
}

/// Before a review is recorded, with no transaction open: the domains of `listed` not read in
/// the last minute, read again so the review keeps fresh signals, each within
/// [`REVIEW_READ_BUDGET`].
pub(super) async fn read_for_review(
    reader: &Arc<dyn PublicSignalReader>,
    listed: Vec<VendorSignalDomain>,
) -> HashMap<String, DomainSignals> {
    read_due(reader, listed, Some(REVIEW_READ_BUDGET)).await
}

/// What the vendor's public signals showed when a review was recorded.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviewSignals {
    pub met: i32,
    pub total: i32,
    /// When the oldest listed domain was last read; null when one had never been read.
    #[schema(required = true)]
    pub read_at: Option<DateTime<Utc>>,
}

/// Stores a read, unless a later one is stored already, and keeps what changed since the last.
/// `pages` says which security pages are still there, when they were looked at. Returns whether a
/// loss waits for a later read to confirm it, or `None` when a later read was stored already.
pub(super) async fn store_read(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    domain: &str,
    signals: &DomainSignals,
    pages: Option<&BTreeMap<String, Option<bool>>>,
) -> Result<Option<bool>, AppError> {
    let Some(known) = sqlx::query_scalar::<_, Option<sqlx::types::Json<Known>>>(
        "SELECT known_signals FROM vendor_signal_domains
         WHERE (workspace_id, vendor_id, domain) = ($1, $2, $3)
           AND (read_at IS NULL OR read_at <= $4)
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(domain)
    .bind(signals.read_at)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Ok(None);
    };
    let signals = &signals.storable();
    let before = known.map(|known| known.0);
    let known = signal_changes::record(
        &mut *connection,
        workspace,
        vendor_id,
        domain,
        before.clone(),
        signals,
        pages,
    )
    .await?;
    let is_loss_open = known.has_open_loss();
    let is_baseline = known.has_more_than(&before.unwrap_or_default());
    sqlx::query(
        "UPDATE vendor_signal_domains
         SET read_at = $4, reader_version = $6, known_signals = $7,
             -- A signal read for the first time has nothing before it, so the comparison of them
             -- all starts at this read.
             compared_since = CASE WHEN $7::jsonb IS NULL THEN NULL
                                   WHEN $10 OR compared_since IS NULL THEN $4
                                   ELSE compared_since END,
             -- On the schedule, a loss is read again soon to confirm it, whoever's read found it.
             next_read_at = CASE WHEN $8 AND next_read_at IS NOT NULL THEN LEAST(next_read_at,
                 statement_timestamp() + make_interval(secs => $9)) ELSE next_read_at END,
             -- A breach catalogue that was not read keeps the notices known before, with their date.
             signals = CASE
                 WHEN $5::jsonb->>'breaches' IS NULL AND signals->>'breaches' IS NOT NULL
                 THEN $5::jsonb || jsonb_build_object(
                     'breaches', signals->'breaches',
                     'breachesReadAt', COALESCE(signals->'breachesReadAt', signals->'readAt'))
                     || jsonb_strip_nulls(jsonb_build_object(
                         'breachesUnreadable', signals->'breachesUnreadable'))
                 ELSE $5::jsonb
             END
         WHERE (workspace_id, vendor_id, domain) = ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(domain)
    .bind(signals.read_at)
    .bind(sqlx::types::Json(signals))
    .bind(READER_VERSION)
    .bind((!known.is_empty()).then_some(sqlx::types::Json(known)))
    .bind(is_loss_open)
    .bind(CONFIRM_SECONDS)
    .bind(is_baseline)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(Some(is_loss_open))
}

#[utoipa::path(
    get,
    path = "/api/vendors/{id}/public-signals",
    operation_id = "getVendorPublicSignals",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "The vendor's listed domains with their last read signals", body = VendorPublicSignals),
        (status = 400, description = "Invalid vendor ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read vendor public signals", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 500, description = "The signals could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    schedule: Option<Extension<SignalSchedule>>,
    headers: HeaderMap,
) -> Result<Json<VendorPublicSignals>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let scope = scope(&mut tx, &member.workspace_id, vendor_id, false).await?;
    let response = respond(&mut tx, member, vendor_id, scope, schedule).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/vendors/{id}/public-signals/domains",
    operation_id = "addVendorSignalDomain",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = AddVendorSignalDomain,
    responses(
        (status = 200, description = "The domain is listed and its signals were read; adding a listed domain reads it again", body = VendorPublicSignals),
        (status = 400, description = "Invalid vendor ID or a domain that is not a public DNS name", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 409, description = "The vendor has ended, or already lists five domains", body = ApiError),
        (status = 500, description = "The domain could not be added", body = ApiError)
    )
)]
pub async fn add_domain(
    State(state): State<AppState>,
    Path(id): Path<String>,
    reader: Option<Extension<Arc<dyn PublicSignalReader>>>,
    schedule: Option<Extension<SignalSchedule>>,
    headers: HeaderMap,
    payload: Result<Json<AddVendorSignalDomain>, JsonRejection>,
) -> Result<Json<VendorPublicSignals>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let domain = validated_domain(&input.domain)?;
    let reader = installed(reader)?;

    // Refuse before reaching the network when the write would be refused anyway.
    let mut check = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut check, &state, &headers, &member).await?;
    admit_domain(&mut check, &member.workspace_id, vendor_id, &domain, false).await?;
    check
        .rollback()
        .await
        .map_err(errors::database_unavailable)?;

    let signals = reader.read(&domain).await;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let vendor = admit_domain(&mut tx, &member.workspace_id, vendor_id, &domain, true).await?;
    sqlx::query(
        "INSERT INTO vendor_signal_domains (workspace_id, vendor_id, domain, added_by_member_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, vendor_id, domain)
             -- What the server listed is this person's choice from now on.
             DO UPDATE SET added_by_member_id = EXCLUDED.added_by_member_id
             WHERE vendor_signal_domains.added_by_member_id = $5",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(&domain)
    .bind(&member.member_id)
    .bind(SYSTEM_MEMBER_ID)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    store_read(
        &mut tx,
        &member.workspace_id,
        vendor_id,
        &domain,
        &signals,
        None,
    )
    .await?;
    let response = respond(&mut tx, member, vendor_id, vendor, schedule).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

/// Whether `domain` may be listed for the vendor: the vendor exists and has not ended, and it
/// lists fewer than [`MAX_DOMAINS`] other domains.
async fn admit_domain(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    domain: &str,
    lock: bool,
) -> Result<Scope, AppError> {
    let scope = scope(connection, workspace, vendor_id, lock).await?;
    if scope.status == VendorStatus::Ended {
        return Err(conflict(ErrorCode::VendorEnded));
    }
    let others = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM vendor_signal_domains
         WHERE (workspace_id, vendor_id) = ($1, $2) AND domain <> $3",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(domain)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if others >= MAX_DOMAINS {
        return Err(conflict(ErrorCode::VendorDomainLimit));
    }
    Ok(scope)
}

#[utoipa::path(
    delete,
    path = "/api/vendors/{id}/public-signals/domains/{domain}",
    operation_id = "removeVendorSignalDomain",
    params(
        ("id" = String, Path, description = "Vendor ID"),
        ("domain" = String, Path, description = "The listed domain")
    ),
    responses(
        (status = 200, description = "The domain and its signals are removed from the vendor", body = VendorPublicSignals),
        (status = 400, description = "Invalid vendor ID or domain", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace, or the domain is not listed", body = ApiError),
        (status = 500, description = "The domain could not be removed", body = ApiError)
    )
)]
pub async fn remove_domain(
    State(state): State<AppState>,
    Path((id, domain)): Path<(String, String)>,
    schedule: Option<Extension<SignalSchedule>>,
    headers: HeaderMap,
) -> Result<Json<VendorPublicSignals>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let domain = validated_domain(&domain)?;
    let scope = scope(&mut tx, &member.workspace_id, vendor_id, true).await?;
    let removed = sqlx::query(
        "DELETE FROM vendor_signal_domains WHERE (workspace_id, vendor_id, domain) = ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(&domain)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if removed.rows_affected() == 0 {
        return Err(not_found());
    }
    // A person's removal closes the domain's changes, also one that outlived a corrected website.
    sqlx::query(
        "UPDATE vendor_signal_changes SET outlives_domain = false
         WHERE (workspace_id, vendor_id, domain) = ($1, $2, $3) AND outlives_domain",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(&domain)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    settle_domain(&mut tx, &member.workspace_id, vendor_id).await?;
    let response = respond(&mut tx, member, vendor_id, scope, schedule).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/vendors/{id}/public-signals/read",
    operation_id = "readVendorPublicSignals",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = ReadVendorSignals,
    responses(
        (status = 200, description = "Every listed domain not read in the last minute was read again", body = VendorPublicSignals),
        (status = 400, description = "Invalid vendor ID or request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 409, description = "The vendor has ended", body = ApiError),
        (status = 500, description = "The signals could not be read", body = ApiError)
    )
)]
pub async fn read_again(
    State(state): State<AppState>,
    Path(id): Path<String>,
    reader: Option<Extension<Arc<dyn PublicSignalReader>>>,
    schedule: Option<Extension<SignalSchedule>>,
    headers: HeaderMap,
    payload: Result<Json<ReadVendorSignals>, JsonRejection>,
) -> Result<Json<VendorPublicSignals>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let reader = installed(reader)?;

    let mut check = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut check, &state, &headers, &member).await?;
    if scope(&mut check, &member.workspace_id, vendor_id, false)
        .await?
        .status
        == VendorStatus::Ended
    {
        return Err(conflict(ErrorCode::VendorEnded));
    }
    let listed = domains(&mut check, &member.workspace_id, vendor_id).await?;
    check
        .rollback()
        .await
        .map_err(errors::database_unavailable)?;

    let reads = read_due(&reader, listed, None).await;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let scope = scope(&mut tx, &member.workspace_id, vendor_id, true).await?;
    if scope.status == VendorStatus::Ended {
        return Err(conflict(ErrorCode::VendorEnded));
    }
    store_reads(&mut tx, &member.workspace_id, vendor_id, &reads).await?;
    let response = respond(&mut tx, member, vendor_id, scope, schedule).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
