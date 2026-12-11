//! Read-only HTTP client for the Render Public API v1.
//!
//! This client never reads or stores secrets: it NEVER calls `GET /v1/webhooks` (which exposes
//! `webhook.secret` under Render's `Workspaces > Members, notifications, webhooks, and log and
//! metric streams: Read` permission), `/connection-info` (database passwords), `/exports` or
//! `/export` (database dump URLs), `/env-vars`, or `/secret-files` (plaintext environment
//! secrets). Because Render bundles `View webhooks` into that Workspaces Read row, operators
//! must still treat the workspace API key as carrying webhook-secret read authority.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    AuditLogEntry, AuditLogWindow, CidrEntry, CustomDomain, Disk, DiskSnapshot, EnvGroup,
    EnvGroupLink, Environment, HeaderRule, KeyValueInstance, Owner, OwnerLogStream,
    OwnerLogStreamConfig, PostgresCredential, PostgresInstance, PostgresRecovery, Project,
    ResourceLogStream, Service, SourceError, TeamMember,
};
use crate::oidc_provider::REQUEST_TIMEOUT;

#[cfg(test)]
pub(crate) use open_compliance_connectors::http::retry_after;

/// Default Render Public API origin.
/// Source: https://api-docs.render.com/openapi/render-public-api-1.json
pub(crate) const API_ORIGIN: &str = "https://api.render.com/";
/// Standard cursor-paged list limit (Render `limitParam` maximum 100).
/// Source: https://api-docs.render.com/openapi/render-public-api-1.json
const DEFAULT_PAGE_LIMIT: usize = 100;
/// Audit log single-page sample limit (Render `auditLogLimitParam` default 20, max 1000).
/// Source: https://api-docs.render.com/openapi/render-public-api-1.json
const DEFAULT_AUDIT_LOG_SAMPLE_LIMIT: usize = 20;
/// Maximum pages walked on a single listing to guarantee bounded memory and runtime.
const MAX_PAGES: usize = 100;
/// Maximum retries on HTTP 429 before stopping as rate limited.
const MAX_RATE_LIMIT_RETRIES: u32 = 4;
/// Base backoff when `Retry-After` / `RateLimit-Reset` is absent or zero.
const DEFAULT_BACKOFF_UNIT: Duration = Duration::from_millis(250);
/// Longest token accepted by the connector.
const MAX_TOKEN_LENGTH: usize = 8192;
/// Minimum value treated as a Unix epoch timestamp (seconds since 1970-01-01) rather than a
/// relative reset delta when parsing `RateLimit-Reset`.
/// Source: https://api-docs.render.com/reference/rate-limiting.md and
/// https://api-docs.render.com/openapi/render-public-api-1.json (`429RateLimit`)
const EPOCH_TIMESTAMP_THRESHOLD: u64 = 1_000_000_000;

/// A Render workspace-scoped API key or Organization Audit log API key.
/// Never prints, never formats as Display, never serializes, and wipes its bytes on Drop.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ApiKey(Vec<u8>);

impl Drop for ApiKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(..)")
    }
}

impl ApiKey {
    /// Parses a raw Render API key after trimming surrounding whitespace.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.as_bytes().to_vec()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    fn bearer(&self) -> Result<header::HeaderValue, SourceError> {
        let mut raw = Vec::with_capacity(7 + self.0.len());
        raw.extend_from_slice(b"Bearer ");
        raw.extend_from_slice(&self.0);
        let parsed = header::HeaderValue::from_bytes(&raw);
        raw.fill(0);
        let mut header = parsed.map_err(|_| SourceError::Authentication)?;
        header.set_sensitive(true);
        Ok(header)
    }
}

/// Items read from one Render listing together with the error that stopped it early, if any.
#[derive(Debug)]
pub(crate) struct Listing<T> {
    pub(crate) items: Vec<T>,
    pub(crate) error: Option<SourceError>,
}

/// Parses Render's `RateLimit-Reset` header, accepting either seconds-until-reset (per
/// `https://api-docs.render.com/openapi/render-public-api-1.json` `429RateLimit`) or UTC epoch
/// seconds (per `https://api-docs.render.com/reference/rate-limiting.md`).
pub(crate) fn rate_limit_reset(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let raw = value.parse::<u64>().ok()?;
    if raw >= EPOCH_TIMESTAMP_THRESHOLD {
        let now_secs = u64::try_from(now.timestamp()).unwrap_or(0);
        Some(Duration::from_secs(raw.saturating_sub(now_secs)))
    } else {
        Some(Duration::from_secs(raw))
    }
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
pub(crate) struct Render {
    http: Client,
    origin: Url,
    page_limit: usize,
    audit_log_sample_limit: usize,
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
    pub(crate) fn new(origin: Url) -> Result<Self, SourceError> {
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
            audit_log_sample_limit: DEFAULT_AUDIT_LOG_SAMPLE_LIMIT,
            backoff_unit: DEFAULT_BACKOFF_UNIT,
        })
    }

    pub(crate) fn production() -> Result<Self, SourceError> {
        Self::new(Url::parse(API_ORIGIN).expect("valid Render API origin"))
    }

    #[cfg(test)]
    pub(crate) fn with_page_limit(mut self, limit: usize) -> Self {
        self.page_limit = limit.max(1);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    pub(crate) fn endpoint(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| SourceError::Unavailable)?;
            path.push("v1");
            for segment in segments {
                if segment.is_empty()
                    || *segment == "."
                    || *segment == ".."
                    || segment.contains('/')
                {
                    return Err(SourceError::InvalidResponse);
                }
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

    /// Executes one GET request, respecting HTTP 429 `Retry-After`, `RateLimit-Reset`
    /// (delta or UTC epoch seconds), and bounded exponential backoff up to `deadline`.
    /// Sources:
    /// - https://api-docs.render.com/openapi/render-public-api-1.json (`429RateLimit`)
    /// - https://api-docs.render.com/reference/rate-limiting.md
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
                let bytes = match open_compliance_core::connector_response_limit::read_response_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                        return Err(SourceError::ResponseTooLarge);
                    }
                    Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
                        return Err(SourceError::Unavailable);
                    }
                    Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut)
                        if rate_limited =>
                    {
                        return Err(SourceError::RateLimited);
                    }
                    Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
                        return Err(SourceError::Unavailable);
                    }
                };
                return Ok(Some(bytes));
            }
            match status {
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::PAYMENT_REQUIRED => return Err(SourceError::PlanNotIncluded),
                StatusCode::FORBIDDEN => {
                    let body =
                        match open_compliance_core::connector_response_limit::read_response_body(
                            response,
                            Some(deadline),
                            None,
                        )
                        .await
                        {
                            Ok(bytes) => bytes,
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                            ) => return Err(SourceError::ResponseTooLarge),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::Transport,
                            ) => Vec::new(),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) if rate_limited => return Err(SourceError::RateLimited),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) => return Err(SourceError::Unavailable),
                        };
                    return Err(classify_forbidden(&body));
                }
                StatusCode::NOT_FOUND if allow_not_found => return Ok(None),
                StatusCode::NOT_FOUND => {
                    let body =
                        match open_compliance_core::connector_response_limit::read_response_body(
                            response,
                            Some(deadline),
                            None,
                        )
                        .await
                        {
                            Ok(bytes) => bytes,
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                            ) => return Err(SourceError::ResponseTooLarge),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::Transport,
                            ) => Vec::new(),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) if rate_limited => return Err(SourceError::RateLimited),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) => return Err(SourceError::Unavailable),
                        };
                    if looks_plan_gated(&body) {
                        return Err(SourceError::PlanNotIncluded);
                    }
                    return Err(SourceError::Unavailable);
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries >= MAX_RATE_LIMIT_RETRIES {
                        return Err(SourceError::RateLimited);
                    }
                    let now = Utc::now();
                    let header_wait = retry_after_header(response.headers(), now).or_else(|| {
                        response
                            .headers()
                            .get("ratelimit-reset")
                            .and_then(|value| value.to_str().ok())
                            .and_then(|value| rate_limit_reset(value, now))
                    });
                    let wait = match header_wait {
                        Some(wait) if !wait.is_zero() => wait,
                        _ => self.backoff_unit.saturating_mul(1u32 << retries),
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

    pub(crate) async fn owners(&self, token: &ApiKey, deadline: Instant) -> Listing<Owner> {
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

    /// Reads `GET /v1/owners/{ownerId}`. Returns `Ok(None)` on HTTP 404 (owner not found / not
    /// visible to this API key), and `Err(SourceError::*)` on 401/403/429/5xx/timeouts/malformed
    /// JSON so callers distinguish missing owners from transient upstream failures.
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn owner(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Result<Option<Owner>, SourceError> {
        let url = self.endpoint(&["owners", owner_id], &[])?;
        let Some(bytes) = self.fetch_raw(url, token, false, true, deadline).await? else {
            return Ok(None);
        };
        let raw: RawOwner =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(Some(raw.into()))
    }

    /// Unpaged endpoint: `GET /v1/owners/{ownerId}/members`.
    pub(crate) async fn members(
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

    /// Fetches a single newest-first page (`limit=20`, Render's `auditLogLimitParam` default) of
    /// workspace audit logs to verify active logging inside `[start_time, end_time]` without
    /// exhausting pagination or receipt storage budgets.
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn workspace_audit_logs(
        &self,
        token: &ApiKey,
        owner_id: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        deadline: Instant,
    ) -> Result<AuditLogWindow, SourceError> {
        let start = start_time.to_rfc3339();
        let end = end_time.to_rfc3339();
        let limit = self.audit_log_sample_limit.to_string();
        let raw_page: Vec<AuditLogWithCursor> = self
            .fetch_json(
                &["owners", owner_id, "audit-logs"],
                &[
                    ("startTime", start.as_str()),
                    ("endTime", end.as_str()),
                    ("direction", "backward"),
                    ("limit", limit.as_str()),
                ],
                token,
                false,
                deadline,
            )
            .await?;
        let sampled = raw_page.len() >= self.audit_log_sample_limit;
        let events: Vec<AuditLogEntry> = raw_page
            .into_iter()
            .map(|wrapped| wrapped.audit_log.into())
            .collect();
        Ok(AuditLogWindow {
            start_time,
            end_time,
            events,
            sampled,
        })
    }

    /// Fetches a single newest-first page (`limit=20`, Render's `auditLogLimitParam` default) of
    /// organization audit logs to verify active logging inside `[start_time, end_time]`.
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn org_audit_logs(
        &self,
        org_audit_token: &ApiKey,
        org_id: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        deadline: Instant,
    ) -> Result<AuditLogWindow, SourceError> {
        let start = start_time.to_rfc3339();
        let end = end_time.to_rfc3339();
        let limit = self.audit_log_sample_limit.to_string();
        let raw_page: Vec<AuditLogWithCursor> = self
            .fetch_json(
                &["organizations", org_id, "audit-logs"],
                &[
                    ("startTime", start.as_str()),
                    ("endTime", end.as_str()),
                    ("direction", "backward"),
                    ("limit", limit.as_str()),
                ],
                org_audit_token,
                false,
                deadline,
            )
            .await?;
        let sampled = raw_page.len() >= self.audit_log_sample_limit;
        let events: Vec<AuditLogEntry> = raw_page
            .into_iter()
            .map(|wrapped| wrapped.audit_log.into())
            .collect();
        Ok(AuditLogWindow {
            start_time,
            end_time,
            events,
            sampled,
        })
    }

    pub(crate) async fn probe_org_audit_logs(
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

    /// Lists projects scoped strictly to `owner_id` (`ownerIdParam`).
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn projects(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<Project> {
        self.list_cursor::<ProjectWithCursor, Project>(
            &["projects"],
            &[("ownerId", owner_id)],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.project.into()),
        )
        .await
    }

    /// Lists environments scoped strictly to `owner_id` (`ownerIdParam`) and required `projectId`
    /// (`projectIdParam`, `style: form, explode: false`, required: true). Skips cleanly when
    /// `project_ids` is empty and batches by `page_limit` (Render's `limitParam` max 100).
    /// Sources:
    /// - https://api-docs.render.com/openapi/render-public-api-1.json
    /// - https://api-docs.render.com/reference/list-environments.md
    pub(crate) async fn environments(
        &self,
        token: &ApiKey,
        owner_id: &str,
        project_ids: &[&str],
        deadline: Instant,
    ) -> Listing<Environment> {
        let mut unique_ids: Vec<&str> = Vec::new();
        let mut seen_projects = BTreeSet::new();
        for id in project_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen_projects.insert(trimmed) {
                unique_ids.push(trimmed);
            }
        }
        if unique_ids.is_empty() {
            return Listing {
                items: Vec::new(),
                error: None,
            };
        }
        let mut items = Vec::new();
        let mut seen_envs = BTreeSet::new();
        for (batch_idx, chunk) in unique_ids.chunks(self.page_limit).enumerate() {
            let project_csv = chunk.join(",");
            let batch = self
                .list_cursor::<EnvironmentWithCursor, Environment>(
                    &["environments"],
                    &[("ownerId", owner_id), ("projectId", project_csv.as_str())],
                    self.page_limit,
                    token,
                    deadline,
                    |wrapped| (wrapped.cursor, wrapped.environment.into()),
                )
                .await;
            for env in batch.items {
                if seen_envs.insert(env.id.clone()) {
                    items.push(env);
                }
            }
            if let Some(error) = batch.error {
                let mapped = if batch_idx == 0 {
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
        }
        Listing { items, error: None }
    }

    /// Lists services scoped strictly to `owner_id` (`ownerIdParam`).
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn services(
        &self,
        token: &ApiKey,
        owner_id: &str,
        include_previews: bool,
        deadline: Instant,
    ) -> Listing<Service> {
        let previews = if include_previews { "true" } else { "false" };
        self.list_cursor::<ServiceWithCursor, Service>(
            &["services"],
            &[("ownerId", owner_id), ("includePreviews", previews)],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.service.into()),
        )
        .await
    }

    pub(crate) async fn custom_domains(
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

    pub(crate) async fn service_headers(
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

    /// Lists Postgres instances scoped strictly to `owner_id` (`ownerIdParam`).
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn postgres(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<PostgresInstance> {
        self.list_cursor::<PostgresWithCursor, PostgresInstance>(
            &["postgres"],
            &[("ownerId", owner_id), ("includeReplicas", "true")],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.postgres.into()),
        )
        .await
    }

    pub(crate) async fn postgres_recovery(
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
    pub(crate) async fn postgres_credentials(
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

    /// Lists Key Value instances scoped strictly to `owner_id` (`ownerIdParam`).
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn key_value(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<KeyValueInstance> {
        self.list_cursor::<KeyValueWithCursor, KeyValueInstance>(
            &["key-value"],
            &[("ownerId", owner_id)],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.key_value.into()),
        )
        .await
    }

    /// Lists persistent disks scoped strictly to `owner_id` (`ownerIdParam`).
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn disks(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<Disk> {
        self.list_cursor::<DiskWithCursor, Disk>(
            &["disks"],
            &[("ownerId", owner_id)],
            self.page_limit,
            token,
            deadline,
            |wrapped| (wrapped.cursor, wrapped.disk.into()),
        )
        .await
    }

    /// Accepts HTTP 200 OR HTTP 201 per Render OpenAPI quirk on `GET /v1/disks/{diskId}/snapshots`.
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn disk_snapshots(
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

    /// Reads environment group metadata (without variable values or secret files) from `GET /v1/env-groups` scoped
    /// strictly to `owner_id` (`ownerIdParam`), handling both unwrapped OpenAPI 200 arrays and
    /// `*WithCursor` wrapped responses.
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn env_groups(
        &self,
        token: &ApiKey,
        owner_id: &str,
        deadline: Instant,
    ) -> Listing<EnvGroup> {
        let raw = self
            .list_maybe_wrapped::<RawEnvGroup>(
                &["env-groups"],
                &[("ownerId", owner_id)],
                "envGroup",
                token,
                deadline,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    /// Reads `GET /v1/logs/streams/owner/{ownerId}`. HTTP 404 maps to [`OwnerLogStream::NotConfigured`].
    pub(crate) async fn owner_log_stream(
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
    /// Source: https://api-docs.render.com/openapi/render-public-api-1.json
    pub(crate) async fn resource_log_streams(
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

/// Deserializes JSON `null` or an absent field as `T::default()` for Go nil-slice array fields
/// emitted by the Render API (`environmentIds`, `serviceIds`, `databasesIds`, `redisIds`,
/// `envGroupIds`, `serviceLinks`).
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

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
    #[serde(default, deserialize_with = "deserialize_null_default")]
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    service_ids: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    databases_ids: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    redis_ids: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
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

/// Per Render OpenAPI (`https://api-docs.render.com/openapi/render-public-api-1.json`),
/// `GET /v1/postgres/{postgresId}/credentials` marks all properties optional.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPostgresCredential {
    #[serde(default)]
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

/// Per Render OpenAPI (`https://api-docs.render.com/openapi/render-public-api-1.json`),
/// `GET /v1/disks/{diskId}/snapshots` marks `snapshotKey`, `instanceId`, and `createdAt` optional.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDiskSnapshot {
    #[serde(default)]
    snapshot_key: Option<String>,
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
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

pub(crate) fn redact_log_endpoint(raw: &str) -> String {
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
