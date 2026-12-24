//! Immutable workspace notices and anonymous, origin-bound visitor reports.
use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use open_compliance_core::signin_throttle::{PeerAddr, SignInThrottle, counted_source};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use std::{
    collections::BTreeMap,
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use url::Url;
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode, access,
    errors::{conflict, database_unavailable as db, forbidden, invalid, not_found},
};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BannerText {
    language: String,
    title: String,
    message: String,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BannerSettings {
    origin: String,
    categories: Vec<String>,
    texts: Vec<BannerText>,
}

fn subset(items: &[String], allowed: &[&str]) -> bool {
    items.len() <= allowed.len()
        && items
            .iter()
            .enumerate()
            .all(|(i, item)| allowed.contains(&item.as_str()) && !items[..i].contains(item))
}

impl BannerSettings {
    fn valid(&self) -> bool {
        let Ok(url) = Url::parse(&self.origin) else {
            return false;
        };
        let languages: Vec<_> = self.texts.iter().map(|t| t.language.clone()).collect();
        url.scheme() == "https"
            && url.origin().ascii_serialization() == self.origin
            && self.origin.len() <= 255
            && !self.categories.is_empty()
            && subset(&self.categories, &["preferences", "analytics", "marketing"])
            && !languages.is_empty()
            && subset(&languages, &["en", "tr"])
            && self.texts.iter().all(|t| {
                !t.title.trim().is_empty()
                    && t.title.chars().count() <= 100
                    && !t.message.trim().is_empty()
                    && t.message.chars().count() <= 600
            })
    }
}

#[derive(Serialize, FromRow, ToSchema)]
pub struct CookieNotice {
    site_key: String,
    version: i32,
    #[sqlx(json)]
    settings: BannerSettings,
}

#[derive(Serialize, FromRow, ToSchema)]
struct CookieDecision {
    visitor: String,
    version: i32,
    language: String,
    accepted: Vec<String>,
    recorded_at: DateTime<Utc>,
}

#[derive(Serialize, FromRow, ToSchema)]
struct CookieObservation {
    name: String,
    seen_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct CookieDashboard {
    access: access::Member,
    notice: Option<CookieNotice>,
    decisions: Vec<CookieDecision>,
    observations: Vec<CookieObservation>,
}

async fn latest(conn: &mut PgConnection, site: &str) -> Result<Option<CookieNotice>, AppError> {
    sqlx::query_as(
        "SELECT site_key, version, settings FROM cookie_notices
         WHERE site_key = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(site)
    .fetch_optional(conn)
    .await
    .map_err(db)
}

#[utoipa::path(
    get,
    path = "/api/cookie-banner",
    operation_id = "cookieDashboard",
    responses((status = 200, description = "Published notice, last 100 choices and current cookie names", body = CookieDashboard))
)]
pub async fn dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CookieDashboard>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let data = read_dashboard(&mut tx, member).await?;
    tx.commit().await.map_err(db)?;
    Ok(Json(data))
}

async fn read_dashboard(
    conn: &mut PgConnection,
    member: access::Member,
) -> Result<CookieDashboard, AppError> {
    let site: Option<String> =
        sqlx::query_scalar("SELECT site_key FROM cookie_sites WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
    let mut data = CookieDashboard {
        access: member,
        notice: None,
        decisions: vec![],
        observations: vec![],
    };
    if let Some(site) = site {
        data.notice = latest(conn, &site).await?;
        data.decisions = sqlx::query_as(
            "SELECT visitor, version, language, accepted, recorded_at FROM cookie_decisions
             WHERE site_key = $1 ORDER BY id DESC LIMIT 100",
        )
        .bind(&site)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        if let Some(notice) = &data.notice {
            data.observations = sqlx::query_as(
                "SELECT name, seen_at FROM cookie_observations
                 WHERE site_key = $1 AND version = $2 ORDER BY name",
            )
            .bind(&site)
            .bind(notice.version)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
        }
    }
    Ok(data)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublishBanner {
    workspace_id: String,
    member_id: String,
    version: i32,
    settings: BannerSettings,
}

#[utoipa::path(
    put,
    path = "/api/cookie-banner",
    operation_id = "publishCookieBanner",
    request_body = PublishBanner,
    responses(
        (status = 200, description = "Updated cookie dashboard", body = CookieDashboard),
        (status = 409, description = "A newer notice exists")
    )
)]
pub async fn publish(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<PublishBanner>, JsonRejection>,
) -> Result<Json<CookieDashboard>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = input.map_err(|_| invalid())?;
    crate::data_subject_requests::types::bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
    )?;
    if !input.settings.valid() {
        return Err(invalid());
    }
    // Serialize publishers, including simultaneous first publications.
    let site: String = sqlx::query_scalar(
        "INSERT INTO cookie_sites (workspace_id) VALUES ($1)
         ON CONFLICT (workspace_id) DO UPDATE SET workspace_id = excluded.workspace_id
         RETURNING site_key",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    let current = latest(&mut tx, &site).await?.map_or(0, |n| n.version);
    if current != input.version {
        return Err(conflict(ErrorCode::StaleRevision));
    }
    sqlx::query("INSERT INTO cookie_notices (site_key, version, settings) VALUES ($1, $2, $3)")
        .bind(site)
        .bind(current + 1)
        .bind(sqlx::types::Json(input.settings))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "cookie_banner_published",
        None,
    )
    .await
    .map_err(db)?;
    let data = read_dashboard(&mut tx, member).await?;
    tx.commit().await.map_err(db)?;
    Ok(Json(data))
}

fn allow(headers: &HeaderMap, notice: &CookieNotice) -> Result<HeaderMap, AppError> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next().ok_or_else(invalid)?;
    if origins.next().is_some() {
        return Err(invalid());
    }
    if origin.as_bytes() != notice.settings.origin.as_bytes() {
        return Err(forbidden(ErrorCode::OriginNotAllowed));
    }
    let mut response = HeaderMap::new();
    response.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    response.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/cookie-banner/{site}",
    operation_id = "publishedCookieNotice",
    params(("site" = String, Path, description = "Public site key")),
    responses((status = 200, description = "Current notice for the configured origin", body = CookieNotice))
)]
pub async fn notice(
    State(state): State<AppState>,
    Path(site): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let mut conn = state.pool.acquire().await.map_err(db)?;
    let notice = latest(&mut conn, &site).await?.ok_or_else(not_found)?;
    Ok((allow(&headers, &notice)?, Json(notice)).into_response())
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum VisitorReport {
    Scan {
        version: i32,
        names: Vec<String>,
    },
    Choice {
        version: i32,
        visitor: String,
        language: String,
        accepted: Vec<String>,
    },
}

/// Choices and scans one address may report to one site in a minute.
const CHOICES_PER_MINUTE: u16 = 60;
const SCANS_PER_MINUTE: u16 = 180;
/// Choices one address may report to one site in a day. An office behind one address stays well
/// under it.
const CHOICES_PER_DAY: u16 = 1_000;
/// Choices one site takes in a minute from all addresses together. A site keeps every choice until
/// its workspace sets a period, so this bounds how fast the records grow. The banner sends a
/// refused choice again while the visitor stays or when they return; a visitor who does neither
/// leaves no record.
const SITE_CHOICES_PER_MINUTE: u16 = 300;
const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Addresses counted at once in each window.
const MINUTE_SOURCES: usize = 65_536;
const DAY_SOURCES: usize = 262_144;
/// Sites counted at once.
const COUNTED_SITES: usize = 65_536;

/// Reports counted per hashed source since the window began.
struct ReportWindow {
    start: Instant,
    counts: BTreeMap<u64, u16>,
    length: Duration,
    sources: usize,
}

impl ReportWindow {
    fn new(length: Duration, sources: usize) -> Self {
        Self {
            start: Instant::now(),
            counts: BTreeMap::new(),
            length,
            sources,
        }
    }

    fn admit(&mut self, key: u64, limit: u16) -> bool {
        if self.start.elapsed() >= self.length {
            self.start = Instant::now();
            self.counts.clear();
        }
        if self.counts.len() >= self.sources && !self.counts.contains_key(&key) {
            self.counts.pop_first();
        }
        let count = self.counts.entry(key).or_default();
        if *count >= limit {
            return false;
        }
        *count += 1;
        true
    }
}

// Separate per-source budgets for choices and scans. A process-random hash keeps
// raw addresses out of the counters. Never charge the sign-in throttle itself.
struct ReportLimits {
    minute: ReportWindow,
    day: ReportWindow,
    site: ReportWindow,
    hash: RandomState,
}

impl ReportLimits {
    fn new() -> Self {
        Self {
            minute: ReportWindow::new(MINUTE, MINUTE_SOURCES),
            day: ReportWindow::new(DAY, DAY_SOURCES),
            site: ReportWindow::new(MINUTE, COUNTED_SITES),
            hash: RandomState::new(),
        }
    }

    /// `visitor` is the visitor's own address, or `None` when it cannot be told. The minute is
    /// then counted under `source`, and the day not at all: everyone behind an unknown proxy
    /// would share it.
    fn admit(&mut self, site: &str, source: IpAddr, visitor: Option<IpAddr>, scan: bool) -> bool {
        let key = self
            .hash
            .hash_one((site, counted_source(visitor.unwrap_or(source)), scan));
        let limit = if scan {
            SCANS_PER_MINUTE
        } else {
            CHOICES_PER_MINUTE
        };
        if !self.minute.admit(key, limit) {
            return false;
        }
        if scan {
            return true;
        }
        if let Some(visitor) = visitor {
            let key = self.hash.hash_one((site, counted_source(visitor)));
            if !self.day.admit(key, CHOICES_PER_DAY) {
                return false;
            }
        }
        // Last, so an address over its own limits uses up nothing of what the site takes.
        let key = self.hash.hash_one(site);
        self.site.admit(key, SITE_CHOICES_PER_MINUTE)
    }
}

static REPORT_LIMITS: LazyLock<Mutex<ReportLimits>> =
    LazyLock::new(|| Mutex::new(ReportLimits::new()));

fn cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[utoipa::path(
    post,
    path = "/api/cookie-banner/{site}",
    operation_id = "reportCookies",
    params(("site" = String, Path, description = "Public site key")),
    request_body(content = VisitorReport, content_type = "text/plain"),
    responses(
        (status = 204, description = "Recorded"),
        (status = 429, description = "This address reported too much in the last minute or day, or the site took too many choices in the last minute; the banner sends a refused choice again later")
    )
)]
pub async fn report(
    State(state): State<AppState>,
    Path(site): Path<String>,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, AppError> {
    // A simple cross-origin POST needs no credentials or global OPTIONS policy.
    let report: VisitorReport = serde_json::from_str(&body).map_err(|_| invalid())?;
    let mut tx = state.pool.begin().await.map_err(db)?;
    let notice = latest(&mut tx, &site).await?.ok_or_else(not_found)?;
    let cors = allow(&headers, &notice)?;
    // Honor forwarded addresses only through the configured trusted proxy policy.
    let (source, visitor) = match throttle {
        Some(Extension(throttle)) => (
            throttle.source_ip(peer, &headers),
            throttle.visitor_source(peer, &headers),
        ),
        None => (
            peer.0
                .map_or(IpAddr::from([127, 0, 0, 1]), |addr| addr.ip()),
            None,
        ),
    };
    let scan = matches!(report, VisitorReport::Scan { .. });
    if !REPORT_LIMITS
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .admit(&site, source, visitor, scan)
    {
        return Ok((cors, StatusCode::TOO_MANY_REQUESTS).into_response());
    }
    let version = match &report {
        VisitorReport::Choice { version, .. } | VisitorReport::Scan { version, .. } => *version,
    };
    if version != notice.version {
        return Ok((cors, StatusCode::CONFLICT).into_response());
    }
    match report {
        VisitorReport::Scan { names, .. } => {
            if names.len() > 100 || !names.iter().all(|name| cookie_name(name)) {
                return Err(invalid());
            }
            // Unique numbered slots enforce the inventory bound even when scans race.
            // A conflicting sample can be observed again on a later page load.
            sqlx::query(
                "WITH candidates AS (
                    SELECT name, row_number() OVER (ORDER BY name) AS position
                    FROM (SELECT DISTINCT unnest($3::text[]) AS name) n
                    WHERE NOT EXISTS (SELECT 1 FROM cookie_observations o
                        WHERE o.site_key = $1 AND o.version = $2 AND o.name = n.name)
                 ), available AS (
                    SELECT slot, row_number() OVER (ORDER BY slot) AS position
                    FROM generate_series(1, 500) AS slots(slot)
                    WHERE NOT EXISTS (SELECT 1 FROM cookie_observations o
                        WHERE o.site_key = $1 AND o.version = $2 AND o.slot = slots.slot)
                 )
                 INSERT INTO cookie_observations (site_key, version, name, slot)
                 SELECT $1, $2, name, slot FROM candidates JOIN available USING (position)
                 ORDER BY slot ON CONFLICT DO NOTHING",
            )
            .bind(&site)
            .bind(version)
            .bind(names)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        VisitorReport::Choice {
            visitor,
            language,
            accepted,
            ..
        } => {
            let settings = notice.settings;
            let allowed: Vec<_> = settings.categories.iter().map(String::as_str).collect();
            if visitor.len() != 32
                || !visitor.bytes().all(|b| b.is_ascii_hexdigit())
                || !settings.texts.iter().any(|t| t.language == language)
                || !subset(&accepted, &allowed)
            {
                return Err(invalid());
            }
            sqlx::query(
                "INSERT INTO cookie_decisions (site_key, version, visitor, language, accepted)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&site)
            .bind(version)
            .bind(visitor)
            .bind(language)
            .bind(accepted)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
    }
    tx.commit().await.map_err(db)?;
    Ok((cors, StatusCode::NO_CONTENT).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_limits_isolate_sources_sites_and_report_kinds() {
        let mut limits = ReportLimits::new();
        let first = IpAddr::from([192, 0, 2, 1]);
        let second = IpAddr::from([192, 0, 2, 2]);
        for _ in 0..180 {
            assert!(limits.admit("one", first, None, true));
        }
        assert!(!limits.admit("one", first, None, true));
        for _ in 0..60 {
            assert!(limits.admit("one", first, None, false));
        }
        assert!(!limits.admit("one", first, None, false));
        assert!(limits.admit("one", second, None, false));
        assert!(limits.admit("one", second, None, true));
        assert!(limits.admit("two", first, None, false));
        limits.minute.start -= MINUTE;
        assert!(limits.admit("one", first, None, false));

        // Minute after minute, one IPv6 subscriber reaches the day's budget and nobody else does.
        let subscriber = |host: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, host]);
        let mut report = |host: u16| {
            limits.minute.counts.clear();
            limits.site.counts.clear();
            limits.admit("one", first, Some(subscriber(host)), false)
        };
        for host in 0..CHOICES_PER_DAY {
            assert!(report(host));
        }
        assert!(!report(0));
        assert!(limits.admit("one", second, Some(second), false));
        assert!(limits.admit("one", second, None, false));

        // Many addresses together reach what one site takes in a minute; another site is unaffected.
        limits.site.counts.clear();
        let address = |host: u16| IpAddr::from([0x2001, 0xdb8, 1, host, 0, 0, 0, 1]);
        for host in 0..SITE_CHOICES_PER_MINUTE {
            assert!(limits.admit("one", first, Some(address(host)), false));
        }
        let next = Some(address(SITE_CHOICES_PER_MINUTE));
        assert!(!limits.admit("one", first, next, false));
        assert!(limits.admit("two", first, next, false));
        limits.site.start -= MINUTE;
        assert!(limits.admit("one", first, next, false));
    }

    #[test]
    fn reports_reject_cookie_values_and_unoffered_or_duplicate_choices() {
        assert!(cookie_name("__Host-session"));
        assert!(!cookie_name("session=secret"));
        assert!(!subset(&["marketing".into()], &["analytics"]));
        assert!(!subset(
            &["analytics".into(), "analytics".into()],
            &["analytics"]
        ));
    }
}
