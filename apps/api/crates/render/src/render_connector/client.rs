//! Strictly non-secret read-only HTTP client for the Render Public API v1.
//!
//! By design this client NEVER calls `GET /v1/webhooks` (exposes webhook signing secrets),
//! `/connection-info` (exposes database passwords), `/exports` or `/export` (exposes database
//! dump URLs), `/env-vars`, or `/secret-files` (expose plaintext environment secrets).

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    AuditLogEntry, AuditLogWindow, CidrEntry, CustomDomain, Disk, DiskSnapshot, EnvGroup,
    EnvGroupLink, Environment, HeaderRule, KeyValueInstance, Owner, OwnerLogStream,
    OwnerLogStreamConfig, PostgresCredential, PostgresInstance, PostgresRecovery, Project,
    ResourceLogStream, Service, SourceError, TeamMember,
};
use crate::oidc_provider::REQUEST_TIMEOUT;

/// Default Render Public API origin.
pub const API_ORIGIN: &str = "https://api.render.com/";
/// Standard cursor-paged list limit (Render max 100).
const DEFAULT_PAGE_LIMIT: usize = 100;
/// Audit log cursor-paged list limit (Render max 1000).
const DEFAULT_AUDIT_LOG_PAGE_LIMIT: usize = 1000;
/// Maximum pages walked on a single listing to guarantee bounded memory and runtime.
const MAX_PAGES: usize = 100;
/// Maximum retries on HTTP 429 before stopping as rate limited.
const MAX_RATE_LIMIT_RETRIES: u32 = 4;
/// Base backoff when `Retry-After` is zero.
const DEFAULT_BACKOFF_UNIT: Duration = Duration::from_millis(250);
/// Longest token accepted by the connector.
const MAX_TOKEN_LENGTH: usize = 8192;

/// A Render workspace-scoped API key or Organization Audit log API key.
/// Never prints, never formats as Display, and never serializes.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(..)")
    }
}

impl ApiKey {
    /// Parses a raw Render API key after trimming surrounding whitespace.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.to_owned()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    fn bearer(&self) -> Result<header::HeaderValue, SourceError> {
        let mut header = header::HeaderValue::from_str(&format!("Bearer {}", self.0))
            .map_err(|_| SourceError::Authentication)?;
        header.set_sensitive(true);
        Ok(header)
    }
}

/// Items read from one Render listing together with the error that stopped it early, if any.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Parses a `Retry-After` header (delay-seconds or RFC 9110 HTTP-date).
pub(crate) fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
}

fn http_date(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT") {
        return Some(at.and_utc());
    }
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a %b %e %H:%M:%S %Y") {
        return Some(at.and_utc());
    }
    let at = NaiveDateTime::parse_from_str(value, "%A, %d-%b-%y %H:%M:%S GMT").ok()?;
    let mut year = now.year() - now.year().rem_euclid(100) + at.year().rem_euclid(100);
    if year > now.year() + 50 {
        year -= 100;
    }
    at.with_year(year).map(|at| at.and_utc())
}

fn looks_plan_gated(body: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    if lower.contains("insufficient_token_scope") {
        return false;
    }
    [
        "plan_not_included",
        "not available on your",
        "not included in your",
        "upgrade your plan",
        "upgrade to pro",
        "upgrade to scale",
        "requires a pro",
        "requires a scale",
        "requires pro",
        "requires scale",
        "requires enterprise",
        "requires an enterprise",
        "require enterprise",
        "require organization",
        "enterprise plan",
        "organization plan",
        "pro plan",
        "scale plan",
        "hobby plan",
        "paid plan",
        "plan does not",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn classify_forbidden(body: &[u8]) -> SourceError {
    if looks_plan_gated(body) {
        SourceError::PlanNotIncluded
    } else {
        SourceError::PermissionDenied
    }
}

/// Read-only Render Public API v1 HTTP client bound to one origin.
#[derive(Clone)]
pub struct Render {
    http: Client,
    origin: Url,
    page_limit: usize,
    audit_log_page_limit: usize,
    backoff_unit: Duration,
}

impl fmt::Debug for Render {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Render")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Render {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let http = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            http,
            origin,
            page_limit: DEFAULT_PAGE_LIMIT,
            audit_log_page_limit: DEFAULT_AUDIT_LOG_PAGE_LIMIT,
            backoff_unit: DEFAULT_BACKOFF_UNIT,
        })
    }

    pub fn production() -> Result<Self, SourceError> {
        Self::new(Url::parse(API_ORIGIN).expect("valid Render API origin"))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_page_limit(mut self, limit: usize) -> Self {
        self.page_limit = limit.max(1);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn endpoint(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| SourceError::Unavailable)?;
            path.pop_if_empty();
            path.push("v1");
            for segment in segments {
                path.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Executes one GET request, respecting HTTP 429 `Retry-After` up to `deadline`.
    async fn fetch_raw(
        &self,
        url: Url,
        token: &ApiKey,
        accept_created: bool,
        allow_not_found: bool,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        let bearer = token.bearer()?;
        let mut rate_limited = false;
        let mut retries: u32 = 0;
        loop {
            let request = self
                .http
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, bearer.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            let status = response.status();
            if status == StatusCode::OK || (accept_created && status == StatusCode::CREATED) {
                let bytes = match tokio::time::timeout_at(deadline, response.bytes()).await {
                    Ok(Ok(bytes)) => bytes.to_vec(),
                    Ok(Err(_)) | Err(_) => return Err(SourceError::Unavailable),
                };
                return Ok(Some(bytes));
            }
            match status {
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::PAYMENT_REQUIRED => return Err(SourceError::PlanNotIncluded),
                StatusCode::FORBIDDEN => {
                    let body = response
                        .bytes()
                        .await
                        .map(|b| b.to_vec())
                        .unwrap_or_default();
                    return Err(classify_forbidden(&body));
                }
                StatusCode::NOT_FOUND if allow_not_found => return Ok(None),
                StatusCode::NOT_FOUND => {
                    let body = response
                        .bytes()
                        .await
                        .map(|b| b.to_vec())
                        .unwrap_or_default();
                    if looks_plan_gated(&body) {
                        return Err(SourceError::PlanNotIncluded);
                    }
                    return Err(SourceError::Unavailable);
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    let named = response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| retry_after(value, Utc::now()))
                        .ok_or(SourceError::RateLimited)?;
                    if retries >= MAX_RATE_LIMIT_RETRIES {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = if named.is_zero() {
                        self.backoff_unit.saturating_mul(1u32 << retries)
                    } else {
                        named
                    };
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries = retries.saturating_add(1);
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    async fn fetch_json<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
        token: &ApiKey,
        accept_created: bool,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let url = self.endpoint(segments, query)?;
        let bytes = self
            .fetch_raw(url, token, accept_created, false, deadline)
            .await?
            .ok_or(SourceError::Unavailable)?;
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Standard cursor-paginated listing (`?limit=N&cursor=...`) for `*WithCursor` responses.
    async fn list_cursor<W, T>(
        &self,
        segments: &[&str],
        base_query: &[(&str, &str)],
        limit: usize,
        token: &ApiKey,
        deadline: Instant,
        extract: fn(W) -> (Option<String>, T),
    ) -> Listing<T>
    where
        W: DeserializeOwned,
    {
        let limit_str = limit.to_string();
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        let mut pages: usize = 0;
        loop {
            if pages >= MAX_PAGES {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let first = pages == 0;
            let mut query: Vec<(&str, &str)> = base_query.to_vec();
            query.push(("limit", limit_str.as_str()));
            if let Some(current) = cursor.as_deref() {
                query.push(("cursor", current));
            }
            let url = match self.endpoint(segments, &query) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let bytes = match self.fetch_raw(url, token, false, false, deadline).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::Unavailable
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
                Err(error) => {
                    let mapped = if first {
                        error
                    } else {
                        match error {
                            SourceError::Unavailable => SourceError::PaginationGap,
                            other => other,
                        }
                    };
                    return Listing {
                        items,
                        error: Some(mapped),
                    };
                }
            };
            let raw_page: Vec<W> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                }
            };
            pages = pages.saturating_add(1);
            let page_len = raw_page.len();
            let mut last_cursor: Option<String> = None;
            for wrapped in raw_page {
                let (item_cursor, item) = extract(wrapped);
                if let Some(c) = item_cursor.filter(|c| !c.trim().is_empty()) {
                    last_cursor = Some(c);
                }
                items.push(item);
            }
            if page_len < limit {
                return Listing { items, error: None };
            }
            let Some(next) = last_cursor else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            if !seen.insert(next.clone()) {
                return Listing {
                    items,
                    error: Some(SourceError::InvalidResponse),
                };
            }
            cursor = Some(next);
        }
    }

    /// Cursor-or-bare-array listing for Render endpoints whose OpenAPI 200 schemas omit
    /// `*WithCursor` wrappers (`GET /v1/env-groups`, `GET /v1/logs/streams/resource`).
    async fn list_maybe_wrapped<T>(
        &self,
        segments: &[&str],
        base_query: &[(&str, &str)],
        wrapper_key: &str,
        token: &ApiKey,
        deadline: Instant,
    ) -> Listing<T>
    where
        T: DeserializeOwned,
    {
        let limit = self.page_limit;
        let limit_str = limit.to_string();
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        let mut pages: usize = 0;
        loop {
            if pages >= MAX_PAGES {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let first = pages == 0;
            let mut query: Vec<(&str, &str)> = base_query.to_vec();
            query.push(("limit", limit_str.as_str()));
            if let Some(current) = cursor.as_deref() {
                query.push(("cursor", current));
            }
            let url = match self.endpoint(segments, &query) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let bytes = match self.fetch_raw(url, token, false, false, deadline).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::Unavailable
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
                Err(error) => {
                    let mapped = if first {
                        error
                    } else {
                        match error {
                            SourceError::Unavailable => SourceError::PaginationGap,
                            other => other,
                        }
                    };
                    return Listing {
                        items,
                        error: Some(mapped),
                    };
                }
            };
            let raw_entries: Vec<serde_json::Value> = match serde_json::from_slice(&bytes) {
                Ok(entries) => entries,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                }
            };
            pages = pages.saturating_add(1);
            let page_len = raw_entries.len();
            let mut last_cursor: Option<String> = None;
            for entry in raw_entries {
                let (entry_cursor, payload) = match entry {
                    serde_json::Value::Object(mut map) if map.contains_key(wrapper_key) => {
                        let c = map
                            .remove("cursor")
                            .and_then(|v| v.as_str().map(str::to_owned));
                        let inner = map.remove(wrapper_key).unwrap_or(serde_json::Value::Null);
                        (c, inner)
                    }
                    other => (None, other),
                };
                if let Some(c) = entry_cursor.filter(|c| !c.trim().is_empty()) {
                    last_cursor = Some(c);
                }
                match serde_json::from_value::<T>(payload) {
                    Ok(item) => items.push(item),
                    Err(_) => {
                        return Listing {
                            items,
                            error: Some(SourceError::InvalidResponse),
                        };
                    }
                }
            }
            if page_len < limit {
                return Listing { items, error: None };
            }
            let Some(next) = last_cursor else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            if !seen.insert(next.clone()) {
                return Listing {
                    items,
                    error: Some(SourceError::InvalidResponse),
                };
            }
            cursor = Some(next);
        }
    }

    pub async fn owners(&self, token: &ApiKey, deadline: Instant) -> Listing<Owner> {
        self.list_cursor::<OwnerWithCursor, Owner>(
            &["owners"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.owner.into()),
        )
        .await
    }

    pub async fn owner(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Result<Owner, SourceError> {
        let raw: RawOwner = self
            .fetch_json(&["owners", owner_id], &[], token, false, deadline)
            .await?;
        Ok(raw.into())
    }

    /// Unpaged endpoint: `GET /v1/owners/{ownerId}/members`.
    pub async fn members(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<TeamMember> {
        match self
            .fetch_json::<Vec<RawTeamMember>>(
                &["owners", owner_id, "members"],
                &[],
                token,
                false,
                deadline,
            )
            .await
        {
            Ok(raw) => Listing {
                items: raw.into_iter().map(Into::into).collect(),
                error: None,
            },
            Err(error) => Listing {
                items: Vec::new(),
                error: Some(error),
            },
        }
    }

    pub async fn workspace_audit_logs(
        &self,
        token: &ApiKey,
        owner_id: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        deadline: Instant,
    ) -> Result<AuditLogWindow, SourceError> {
        let start = start_time.to_rfc3339();
        let end = end_time.to_rfc3339();
        let listing = self
            .list_cursor::<AuditLogWithCursor, AuditLogEntry>(
                &["owners", owner_id, "audit-logs"],
                &[
                    ("startTime", start.as_str()),
                    ("endTime", end.as_str()),
                    ("direction", "backward"),
                ],
                self.audit_log_page_limit,
                token,
                deadline,
                |wrapped| (wrapped.cursor, wrapped.audit_log.into()),
            )
            .await;
        if let Some(error) = listing.error {
            return Err(error);
        }
        Ok(AuditLogWindow {
            start_time,
            end_time,
            events: listing.items,
        })
    }

    pub async fn org_audit_logs(
        &self,
        org_audit_token: &ApiKey,
        org_id: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        deadline: Instant,
    ) -> Result<AuditLogWindow, SourceError> {
        let start = start_time.to_rfc3339();
        let end = end_time.to_rfc3339();
        let listing = self
            .list_cursor::<AuditLogWithCursor, AuditLogEntry>(
                &["organizations", org_id, "audit-logs"],
                &[
                    ("startTime", start.as_str()),
                    ("endTime", end.as_str()),
                    ("direction", "backward"),
                ],
                self.audit_log_page_limit,
                org_audit_token,
                deadline,
                |wrapped| (wrapped.cursor, wrapped.audit_log.into()),
            )
            .await;
        if let Some(error) = listing.error {
            return Err(error);
        }
        Ok(AuditLogWindow {
            start_time,
            end_time,
            events: listing.items,
        })
    }

    pub async fn probe_org_audit_logs(
        &self,
        org_audit_token: &ApiKey,
        org_id: &str,
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let url = self.endpoint(
            &["organizations", org_id, "audit-logs"],
            &[("limit", "1"), ("direction", "backward")],
        )?;
        self.fetch_raw(url, org_audit_token, false, false, deadline)
            .await?;
        Ok(())
    }

    pub async fn projects(&self, token: &ApiKey, deadline: Instant) -> Listing<Project> {
        self.list_cursor::<ProjectWithCursor, Project>(
            &["projects"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.project.into()),
        )
        .await
    }

    pub async fn environments(&self, token: &ApiKey, deadline: Instant) -> Listing<Environment> {
        self.list_cursor::<EnvironmentWithCursor, Environment>(
            &["environments"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.environment.into()),
        )
        .await
    }

    pub async fn services(
        &self,
        token: &ApiKey,
        include_previews: bool,
        deadline: Instant,
    ) -> Listing<Service> {
        let previews = if include_previews { "true" } else { "false" };
        self.list_cursor::<ServiceWithCursor, Service>(
            &["services"],
            &[("includePreviews", previews)],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.service.into()),
        )
        .await
    }

    pub async fn custom_domains(
        &self,
        token: &ApiKey,
        service_id: &str,
        deadline: Instant,
    ) -> Listing<CustomDomain> {
        self.list_cursor::<CustomDomainWithCursor, CustomDomain>(
            &["services", service_id, "custom-domains"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.custom_domain.into()),
        )
        .await
    }

    pub async fn service_headers(
        &self,
        token: &ApiKey,
        service_id: &str,
        deadline: Instant,
    ) -> Listing<HeaderRule> {
        self.list_cursor::<HeaderWithCursor, HeaderRule>(
            &["services", service_id, "headers"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.header.into()),
        )
        .await
    }

    pub async fn postgres(&self, token: &ApiKey, deadline: Instant) -> Listing<PostgresInstance> {
        self.list_cursor::<PostgresWithCursor, PostgresInstance>(
            &["postgres"],
            &[("includeReplicas", "true")],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.postgres.into()),
        )
        .await
    }

    pub async fn postgres_recovery(
        &self,
        token: &ApiKey,
        postgres_id: &str,
        deadline: Instant,
    ) -> Result<PostgresRecovery, SourceError> {
        let raw: RawPostgresRecovery = self
            .fetch_json(
                &["postgres", postgres_id, "recovery"],
                &[],
                token,
                false,
                deadline,
            )
            .await?;
        Ok(raw.into())
    }

    /// Calls `GET /v1/postgres/{id}/credentials` (returns metadata only: `username`, `default`,
    /// `createdAt`, `openConnections` — NEVER passwords).
    pub async fn postgres_credentials(
        &self,
        token: &ApiKey,
        postgres_id: &str,
        deadline: Instant,
    ) -> Listing<PostgresCredential> {
        match self
            .fetch_json::<Vec<RawPostgresCredential>>(
                &["postgres", postgres_id, "credentials"],
                &[],
                token,
                false,
                deadline,
            )
            .await
        {
            Ok(raw) => Listing {
                items: raw.into_iter().map(Into::into).collect(),
                error: None,
            },
            Err(error) => Listing {
                items: Vec::new(),
                error: Some(error),
            },
        }
    }

    pub async fn key_value(&self, token: &ApiKey, deadline: Instant) -> Listing<KeyValueInstance> {
        self.list_cursor::<KeyValueWithCursor, KeyValueInstance>(
            &["key-value"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.key_value.into()),
        )
        .await
    }

    pub async fn disks(&self, token: &ApiKey, deadline: Instant) -> Listing<Disk> {
        self.list_cursor::<DiskWithCursor, Disk>(
            &["disks"],
            &[],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.disk.into()),
        )
        .await
    }

    /// Accepts HTTP 200 OR HTTP 201 per Render OpenAPI quirk on `GET /v1/disks/{diskId}/snapshots`.
    pub async fn disk_snapshots(
        &self,
        token: &ApiKey,
        disk_id: &str,
        deadline: Instant,
    ) -> Listing<DiskSnapshot> {
        match self
            .fetch_json::<Vec<RawDiskSnapshot>>(
                &["disks", disk_id, "snapshots"],
                &[],
                token,
                true,
                deadline,
            )
            .await
        {
            Ok(raw) => Listing {
                items: raw.into_iter().map(Into::into).collect(),
                error: None,
            },
            Err(error) => Listing {
                items: Vec::new(),
                error: Some(error),
            },
        }
    }

    /// Reads strictly non-secret environment group metadata from `GET /v1/env-groups`
    /// (handles both unwrapped OpenAPI 200 array and `*WithCursor` wrapped responses).
    pub async fn env_groups(&self, token: &ApiKey, deadline: Instant) -> Listing<EnvGroup> {
        let raw = self
            .list_maybe_wrapped::<RawEnvGroup>(&["env-groups"], &[], "envGroup", token, deadline)
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    /// Reads `GET /v1/logs/streams/owner/{ownerId}`. HTTP 404 maps to [`OwnerLogStream::NotConfigured`].
    pub async fn owner_log_stream(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> OwnerLogStream {
        let url = match self.endpoint(&["logs", "streams", "owner", owner_id], &[]) {
            Ok(url) => url,
            Err(error) => return OwnerLogStream::Error(error),
        };
        match self.fetch_raw(url, token, false, true, deadline).await {
            Ok(None) => OwnerLogStream::NotConfigured,
            Ok(Some(bytes)) => match serde_json::from_slice::<RawOwnerLogStream>(&bytes) {
                Ok(raw) => OwnerLogStream::Configured(OwnerLogStreamConfig {
                    endpoint: raw
                        .endpoint
                        .as_deref()
                        .map(redact_log_endpoint)
                        .unwrap_or_default(),
                    preview: raw.preview,
                }),
                Err(_) => OwnerLogStream::Error(SourceError::InvalidResponse),
            },
            Err(error) => OwnerLogStream::Error(error),
        }
    }

    /// Reads `GET /v1/logs/streams/resource?ownerId={ownerId}` (handles both bare array and
    /// cursor-wrapped responses).
    pub async fn resource_log_streams(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<ResourceLogStream> {
        let raw = self
            .list_maybe_wrapped::<RawResourceLogStream>(
                &["logs", "streams", "resource"],
                &[("ownerId", owner_id)],
                "logStream",
                token,
                deadline,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }
}

// =============================================================================
// Wire deserialization types (strictly discarding any secret fields)
// =============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCidrEntry {
    cidr_block: String,
    #[serde(default)]
    description: Option<String>,
}

impl From<RawCidrEntry> for CidrEntry {
    fn from(raw: RawCidrEntry) -> Self {
        Self {
            cidr_block: raw.cidr_block,
            description: raw.description,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnerWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    owner: RawOwner,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOwner {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, rename = "type")]
    owner_type: String,
    #[serde(default)]
    two_factor_auth_enabled: Option<bool>,
    #[serde(default)]
    ip_allow_list: Option<Vec<RawCidrEntry>>,
}

impl From<RawOwner> for Owner {
    fn from(raw: RawOwner) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            email: raw.email,
            owner_type: raw.owner_type,
            two_factor_auth_enabled: raw.two_factor_auth_enabled,
            ip_allow_list: raw
                .ip_allow_list
                .map(|entries| entries.into_iter().map(Into::into).collect()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTeamMember {
    user_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default, rename = "role")]
    workspace_role: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    mfa_enabled: Option<bool>,
}

impl From<RawTeamMember> for TeamMember {
    fn from(raw: RawTeamMember) -> Self {
        Self {
            user_id: raw.user_id,
            name: raw.name,
            email: raw.email,
            workspace_role: raw.workspace_role,
            status: raw.status,
            mfa_enabled: raw.mfa_enabled,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditLogWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    audit_log: RawAuditLog,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuditLog {
    id: String,
    timestamp: DateTime<Utc>,
    event: String,
    #[serde(default)]
    status: Option<String>,
}

impl From<RawAuditLog> for AuditLogEntry {
    fn from(raw: RawAuditLog) -> Self {
        Self {
            id: raw.id,
            timestamp: raw.timestamp,
            event: raw.event,
            status: raw.status,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    project: RawProject,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProject {
    id: String,
    name: String,
    #[serde(default)]
    environment_ids: Vec<String>,
}

impl From<RawProject> for Project {
    fn from(raw: RawProject) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            environment_ids: raw.environment_ids,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnvironmentWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    environment: RawEnvironment,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEnvironment {
    id: String,
    name: String,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    protected_status: Option<String>,
    #[serde(default)]
    network_isolation_enabled: Option<bool>,
    #[serde(default)]
    ip_allow_list: Option<Vec<RawCidrEntry>>,
    #[serde(default)]
    service_ids: Vec<String>,
    #[serde(default)]
    databases_ids: Vec<String>,
    #[serde(default)]
    redis_ids: Vec<String>,
    #[serde(default)]
    env_group_ids: Vec<String>,
}

impl From<RawEnvironment> for Environment {
    fn from(raw: RawEnvironment) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            project_id: raw.project_id,
            protected_status: raw.protected_status,
            network_isolation_enabled: raw.network_isolation_enabled,
            ip_allow_list: raw
                .ip_allow_list
                .map(|entries| entries.into_iter().map(Into::into).collect()),
            service_ids: raw.service_ids,
            database_ids: raw.databases_ids,
            redis_ids: raw.redis_ids,
            env_group_ids: raw.env_group_ids,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    service: RawService,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawService {
    id: String,
    name: String,
    #[serde(default)]
    slug: Option<String>,
    #[serde(rename = "type")]
    service_type: String,
    #[serde(default)]
    environment_id: Option<String>,
    #[serde(default)]
    suspended: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    auto_deploy: Option<String>,
    #[serde(default)]
    auto_deploy_trigger: Option<String>,
    #[serde(default)]
    build_source_id: Option<String>,
    #[serde(default)]
    service_details: Option<RawServiceDetails>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawServiceDetails {
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    render_subdomain_policy: Option<String>,
    #[serde(default)]
    ip_allow_list: Option<Vec<RawCidrEntry>>,
}

impl From<RawService> for Service {
    fn from(raw: RawService) -> Self {
        let details = raw.service_details;
        Self {
            id: raw.id,
            name: raw.name,
            slug: raw.slug,
            service_type: raw.service_type,
            environment_id: raw.environment_id,
            suspended: raw.suspended,
            plan: details.as_ref().and_then(|d| d.plan.clone()),
            url: details.as_ref().and_then(|d| d.url.clone()),
            repo: raw.repo,
            branch: raw.branch,
            auto_deploy: raw.auto_deploy,
            auto_deploy_trigger: raw.auto_deploy_trigger,
            build_source_id: raw.build_source_id,
            render_subdomain_policy: details
                .as_ref()
                .and_then(|d| d.render_subdomain_policy.clone()),
            ip_allow_list: details.and_then(|d| {
                d.ip_allow_list
                    .map(|entries| entries.into_iter().map(Into::into).collect())
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomDomainWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    custom_domain: RawCustomDomain,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCustomDomain {
    id: String,
    name: String,
    #[serde(default)]
    domain_type: Option<String>,
    #[serde(default)]
    verification_status: Option<String>,
    #[serde(default)]
    redirect_for_name: Option<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
}

impl From<RawCustomDomain> for CustomDomain {
    fn from(raw: RawCustomDomain) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            domain_type: raw.domain_type,
            verification_status: raw.verification_status,
            redirect_for_name: raw.redirect_for_name,
            created_at: raw.created_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    header: RawHeader,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHeader {
    #[serde(default)]
    id: Option<String>,
    path: String,
    name: String,
    value: String,
}

impl From<RawHeader> for HeaderRule {
    fn from(raw: RawHeader) -> Self {
        Self {
            id: raw.id,
            path: raw.path,
            name: raw.name,
            value: raw.value,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostgresWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    postgres: RawPostgres,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPostgres {
    id: String,
    name: String,
    #[serde(default)]
    environment_id: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default, rename = "role")]
    instance_role: Option<String>,
    #[serde(default)]
    suspended: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    high_availability_enabled: Option<bool>,
    #[serde(default, rename = "diskSizeGB")]
    disk_size_gb: Option<i64>,
    #[serde(default)]
    disk_autoscaling_enabled: Option<bool>,
    #[serde(default)]
    ip_allow_list: Option<Vec<RawCidrEntry>>,
}

impl From<RawPostgres> for PostgresInstance {
    fn from(raw: RawPostgres) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            environment_id: raw.environment_id,
            region: raw.region,
            instance_role: raw.instance_role,
            suspended: raw.suspended,
            status: raw.status,
            plan: raw.plan,
            version: raw.version,
            created_at: raw.created_at,
            expires_at: raw.expires_at,
            high_availability_enabled: raw.high_availability_enabled,
            disk_size_gb: raw.disk_size_gb,
            disk_autoscaling_enabled: raw.disk_autoscaling_enabled,
            ip_allow_list: raw
                .ip_allow_list
                .map(|entries| entries.into_iter().map(Into::into).collect()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPostgresRecovery {
    recovery_status: String,
    #[serde(default)]
    starts_at: Option<DateTime<Utc>>,
}

impl From<RawPostgresRecovery> for PostgresRecovery {
    fn from(raw: RawPostgresRecovery) -> Self {
        Self {
            recovery_status: raw.recovery_status,
            starts_at: raw.starts_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPostgresCredential {
    username: String,
    #[serde(default, rename = "default")]
    is_default: bool,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    open_connections: Option<u64>,
}

impl From<RawPostgresCredential> for PostgresCredential {
    fn from(raw: RawPostgresCredential) -> Self {
        Self {
            username: raw.username,
            is_default: raw.is_default,
            created_at: raw.created_at,
            open_connections: raw.open_connections,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyValueWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(alias = "redis")]
    key_value: RawKeyValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawKeyValue {
    id: String,
    name: String,
    #[serde(default)]
    environment_id: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    ip_allow_list: Option<Vec<RawCidrEntry>>,
    #[serde(default)]
    options: Option<RawKeyValueOptions>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawKeyValueOptions {
    #[serde(default)]
    persistence_mode: Option<String>,
    #[serde(default)]
    maxmemory_policy: Option<String>,
}

impl From<RawKeyValue> for KeyValueInstance {
    fn from(raw: RawKeyValue) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            environment_id: raw.environment_id,
            region: raw.region,
            status: raw.status,
            plan: raw.plan,
            version: raw.version,
            ip_allow_list: raw
                .ip_allow_list
                .map(|entries| entries.into_iter().map(Into::into).collect()),
            persistence_mode: raw
                .options
                .as_ref()
                .and_then(|o| o.persistence_mode.clone()),
            maxmemory_policy: raw.options.and_then(|o| o.maxmemory_policy),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskWithCursor {
    #[serde(default)]
    cursor: Option<String>,
    disk: RawDisk,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDisk {
    id: String,
    name: String,
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default)]
    mount_path: Option<String>,
    #[serde(default, rename = "sizeGB")]
    size_gb: Option<i64>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
}

impl From<RawDisk> for Disk {
    fn from(raw: RawDisk) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            service_id: raw.service_id,
            mount_path: raw.mount_path,
            size_gb: raw.size_gb,
            created_at: raw.created_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDiskSnapshot {
    snapshot_key: String,
    #[serde(default)]
    instance_id: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<RawDiskSnapshot> for DiskSnapshot {
    fn from(raw: RawDiskSnapshot) -> Self {
        Self {
            snapshot_key: raw.snapshot_key,
            instance_id: raw.instance_id,
            created_at: raw.created_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEnvGroupLink {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    service_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEnvGroup {
    id: String,
    name: String,
    #[serde(default)]
    environment_id: Option<String>,
    #[serde(default)]
    service_links: Vec<RawEnvGroupLink>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

impl From<RawEnvGroup> for EnvGroup {
    fn from(raw: RawEnvGroup) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            environment_id: raw.environment_id,
            service_links: raw
                .service_links
                .into_iter()
                .map(|link| EnvGroupLink {
                    id: link.id,
                    name: link.name,
                    service_type: link.service_type,
                })
                .collect(),
            created_at: raw.created_at,
            updated_at: raw.updated_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOwnerLogStream {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    preview: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawResourceLogStream {
    resource_id: String,
    setting: String,
    #[serde(default)]
    endpoint: Option<String>,
}

fn redact_log_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(url) = Url::parse(trimmed)
        && let Some(host) = url.host_str()
    {
        return match url.port() {
            Some(port) => format!("{}://{host}:{port}", url.scheme()),
            None => format!("{}://{host}", url.scheme()),
        };
    }
    // Render syslog endpoints may be `host:port` without a scheme: strip any credentials/path/query.
    let without_creds = trimmed.rsplit('@').next().unwrap_or(trimmed);
    without_creds
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_owned()
}

impl From<RawResourceLogStream> for ResourceLogStream {
    fn from(raw: RawResourceLogStream) -> Self {
        Self {
            resource_id: raw.resource_id,
            setting: raw.setting,
            endpoint: raw.endpoint.as_deref().map(redact_log_endpoint),
        }
    }
}
