//! Strictly read-only HTTP GET client for the Netlify public REST API (Swagger v2.65.0).
//!
//! Security invariants:
//! - Issues only HTTP `GET` requests with redirects disabled (`Policy::none()`) so `Authorization`
//!   headers are never forwarded to third-party origins.
//! - Wraps the API token in [`Token`] with `set_sensitive(true)` and a redacted `Debug` impl.
//! - Discards arbitrary environment variable values and legacy `build_settings.env` values during
//!   deserialization so secret values never exist in domain structs, receipts, or observations.
//! - Never calls database endpoints that return Postgres `connection_string` credentials.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    Account, AuditEvent, Certificate, CertificateRead, CurrentUser, DatabaseRead, DatabaseSnapshot,
    EnvContext, EnvVar, Member, ScanOverrides, Site, SourceError,
};

/// The production Netlify API origin.
pub const API_ORIGIN: &str = "https://api.netlify.com";
/// Maximum page size documented by Netlify's REST API.
const PAGE_SIZE: &str = "100";
/// Hard cap on pagination loops to prevent unbounded memory growth.
const MAX_PAGES: usize = 500;

/// Bearer API token. Its value never prints and is marked sensitive for HTTP tracing.
pub struct Token(header::HeaderValue);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

impl Token {
    /// Parses a raw token read from the server token file. Returns `None` if empty or invalid in
    /// an HTTP header.
    pub fn new(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {value}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }
}

/// One paginated listing result: items collected so far and the error that stopped it, if any.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Environment variable metadata listing plus extracted `SECRETS_SCAN_*` flag state.
#[derive(Debug)]
pub struct EnvListing {
    pub vars: Vec<EnvVar>,
    pub scan_overrides: ScanOverrides,
    pub error: Option<SourceError>,
}

/// How long a `Retry-After` header asks to wait: delay-seconds or RFC 9110 HTTP-date.
pub(crate) fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
}

/// Parses `X-RateLimit-Reset` as a Unix epoch timestamp in seconds into a wait duration from `now`.
pub(crate) fn rate_limit_reset(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let epoch = value.parse::<i64>().ok()?;
    let reset = DateTime::from_timestamp(epoch, 0)?;
    Some((reset - now).to_std().unwrap_or(Duration::ZERO))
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

/// Extracts the `rel="next"` target URI from RFC 5988 `Link` response headers.
pub(crate) fn next_link(headers: &header::HeaderMap) -> Option<String> {
    for raw in headers.get_all(header::LINK) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        if let Some(target) = parse_link_header_next(text) {
            return Some(target);
        }
    }
    None
}

fn parse_link_header_next(header_value: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_angle = false;
    let mut in_quote = false;
    let mut escaped = false;
    for (idx, ch) in header_value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quote => escaped = true,
            '"' if !in_angle => in_quote = !in_quote,
            '<' if !in_quote => in_angle = true,
            '>' if !in_quote => in_angle = false,
            ',' if !in_angle && !in_quote => {
                parts.push(&header_value[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&header_value[start..]);

    for part in parts {
        let part = part.trim();
        let Some(after_open) = part.strip_prefix('<') else {
            continue;
        };
        let Some((uri, params)) = after_open.split_once('>') else {
            continue;
        };
        let uri = uri.trim();
        if uri.is_empty() {
            continue;
        }
        for param in params.split(';') {
            let Some((key, val)) = param.split_once('=') else {
                continue;
            };
            if !key.trim().eq_ignore_ascii_case("rel") {
                continue;
            }
            let val = val.trim().trim_matches('"');
            if val
                .split_ascii_whitespace()
                .any(|token| token.eq_ignore_ascii_case("next"))
            {
                return Some(uri.to_owned());
            }
        }
    }
    None
}

/// Deserializes optional fields that Netlify's Swagger v2.65.0 schema
/// (`https://open-api.netlify.com/swagger.json`) allows to be omitted or explicitly `null`
/// (such as `domain_aliases`, `owner_ids`, `roles_allowed`, `domains`, `is_secret`, `scopes`,
/// and `values`) into `T::default()`, while still rejecting mismatched JSON types.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// --- Private raw wire types (strictly discarding secret values during deserialization) ---

/// Authenticated caller from `GET /api/v1/user` (`getCurrentUser` in
/// `https://open-api.netlify.com/swagger.json`).
#[derive(Deserialize)]
struct RawUser {
    id: String,
    #[serde(default)]
    email: Option<String>,
}

/// Team membership metadata from `GET /api/v1/accounts` and `GET /api/v1/accounts/{account_id}`
/// (`definitions.accountMembership` in `https://open-api.netlify.com/swagger.json` defines `type`,
/// `type_name`, `type_id`, `owner_ids`, and `roles_allowed`; live responses may also include
/// `type_slug`).
#[derive(Deserialize)]
struct RawAccount {
    id: String,
    slug: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    account_type: Option<String>,
    #[serde(default)]
    type_name: Option<String>,
    #[serde(default)]
    type_slug: Option<String>,
    #[serde(default)]
    type_id: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    owner_ids: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    roles_allowed: Vec<String>,
}

impl From<RawAccount> for Account {
    fn from(raw: RawAccount) -> Self {
        Self {
            id: raw.id,
            slug: raw.slug,
            name: raw.name,
            account_type: raw.account_type,
            type_name: raw.type_name,
            type_slug: raw.type_slug,
            type_id: raw.type_id,
            owner_ids: raw.owner_ids,
            roles_allowed: raw.roles_allowed,
        }
    }
}

#[derive(Deserialize)]
struct RawMember {
    id: String,
    #[serde(default)]
    full_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, rename = "role")]
    team_role: Option<String>,
}

#[derive(Deserialize)]
struct RawAuditEvent {
    id: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    payload: Option<RawAuditPayload>,
}

#[derive(Deserialize)]
struct RawAuditPayload {
    #[serde(default)]
    actor_email: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    log_type: Option<String>,
}

/// Deserializes a JSON object map into ONLY its keys, skipping every value without allocating it.
fn deserialize_map_keys_only<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct KeysOnlyVisitor;

    impl<'de> Visitor<'de> for KeysOnlyVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut keys = Vec::new();
            while let Some((key, _)) = map.next_entry::<String, IgnoredAny>()? {
                keys.push(key);
            }
            Ok(keys)
        }
    }

    deserializer.deserialize_any(KeysOnlyVisitor)
}

#[derive(Deserialize)]
struct RawBuildSettings {
    #[serde(default, deserialize_with = "deserialize_map_keys_only")]
    env: Vec<String>,
}

#[derive(Deserialize)]
struct RawSite {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    custom_domain: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    domain_aliases: Vec<String>,
    #[serde(default)]
    ssl: Option<bool>,
    #[serde(default)]
    force_ssl: Option<bool>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    ssl_url: Option<String>,
    #[serde(default)]
    managed_dns: Option<bool>,
    #[serde(default)]
    build_settings: Option<RawBuildSettings>,
}

#[derive(Deserialize)]
struct RawCertificate {
    #[serde(default)]
    state: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    domains: Vec<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

/// Reduces an environment variable `values[].value` during JSON parsing to a 3-state flag so no
/// arbitrary secret string is ever allocated or retained in memory, while distinguishing
/// redacted/omitted values (`Missing`) from non-false plaintext (`Other`).
///
/// Under Netlify Secrets Controller (`https://open-api.netlify.com/swagger.json`, `envVar.is_secret`;
/// `https://docs.netlify.com/build/environment-variables/secrets-controller/`), variables with
/// `is_secret: true` redact `values[].value` to `null` outside the `dev` context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RawFlag {
    False,
    #[default]
    Missing,
    Other,
}

impl<'de> Deserialize<'de> for RawFlag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FlagVisitor;

        impl Visitor<'_> for FlagVisitor {
            type Value = RawFlag;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string, boolean, or null")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(if value {
                    RawFlag::Other
                } else {
                    RawFlag::False
                })
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                if value.trim().eq_ignore_ascii_case("false") {
                    Ok(RawFlag::False)
                } else {
                    Ok(RawFlag::Other)
                }
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(RawFlag::Missing)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawFlag::Missing)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawFlag::Other)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawFlag::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawFlag::Other)
            }
        }

        deserializer.deserialize_any(FlagVisitor)
    }
}

#[derive(Deserialize)]
struct RawEnvVarValue {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    context_parameter: Option<String>,
    #[serde(default)]
    value: RawFlag,
}

#[derive(Deserialize)]
struct RawEnvVarUpdatedBy {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct RawEnvVar {
    key: String,
    #[serde(default, deserialize_with = "null_as_default")]
    is_secret: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    scopes: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    values: Vec<RawEnvVarValue>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_by: Option<RawEnvVarUpdatedBy>,
}

#[derive(Deserialize)]
struct RawSnapshotMetadata {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    branch: Option<String>,
}

#[derive(Deserialize)]
struct RawDatabaseSnapshot {
    id: String,
    #[serde(default)]
    source_branch_id: Option<String>,
    #[serde(default)]
    manual: Option<bool>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    metadata: Option<RawSnapshotMetadata>,
}

// Swagger v2.65.0 (`https://open-api.netlify.com/swagger.json`, `listSiteDatabaseSnapshots`)
// returns `{ "snapshots": [...] }`. Never default `snapshots` to an empty `Vec` so an unexpected
// object `{}` missing `"snapshots"` returns `SourceError::InvalidResponse` rather than passing.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawSnapshotsResponse {
    Envelope { snapshots: Vec<RawDatabaseSnapshot> },
    List(Vec<RawDatabaseSnapshot>),
}

/// Read-only Netlify REST API client bound to one origin.
pub struct Netlify {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Netlify {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Netlify")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

struct Fetched {
    bytes: Vec<u8>,
    headers: header::HeaderMap,
}

impl Netlify {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_google_workspace::REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn endpoint(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("");
        url.set_query(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.push("api");
            path.push("v1");
            for segment in segments {
                path.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Executes one strictly read-only GET request with bounded 429 retry honoring `Retry-After`
    /// or `X-RateLimit-Reset` within `deadline`.
    async fn fetch(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
        bad_request_is_plan_gate: bool,
    ) -> Result<Fetched, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.0.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    let headers = response.headers().clone();
                    let bytes = match tokio::time::timeout_at(deadline, response.bytes()).await {
                        Ok(Ok(bytes)) => bytes.to_vec(),
                        _ => return Err(SourceError::Unavailable),
                    };
                    return Ok(Fetched { bytes, headers });
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::PAYMENT_REQUIRED => return Err(SourceError::OutOfLicence),
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::NOT_FOUND => return Err(SourceError::NotFound),
                StatusCode::BAD_REQUEST if bad_request_is_plan_gate => {
                    return Err(SourceError::OutOfLicence);
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    let now = Utc::now();
                    let named = response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| retry_after(value, now))
                        .or_else(|| {
                            response
                                .headers()
                                .get("x-ratelimit-reset")
                                .and_then(|value| value.to_str().ok())
                                .and_then(|value| rate_limit_reset(value, now))
                        })
                        .ok_or(SourceError::RateLimited)?;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = if named.is_zero() {
                        self.backoff_unit * 2u32.pow(retries)
                    } else {
                        named
                    };
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    /// Paginates a GET list endpoint following RFC 5988 `Link` `rel="next"` headers on the same
    /// origin with loop and page-count guards.
    async fn list<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        extra_query: &[(&str, &str)],
        token: &Token,
        deadline: Instant,
    ) -> Listing<T> {
        let mut query = Vec::with_capacity(extra_query.len() + 2);
        query.extend_from_slice(extra_query);
        query.push(("page", "1"));
        query.push(("per_page", PAGE_SIZE));
        let Ok(mut url) = self.endpoint(segments, &query) else {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::Unavailable),
            };
        };
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut pages = 0usize;
        loop {
            let first = pages == 0;
            let error = match self.fetch(url.clone(), token, deadline, false).await {
                Ok(fetched) => match serde_json::from_slice::<Vec<T>>(&fetched.bytes) {
                    Ok(page_items) => {
                        pages += 1;
                        items.extend(page_items);
                        let Some(next_raw) = next_link(&fetched.headers) else {
                            return Listing { items, error: None };
                        };
                        if pages >= MAX_PAGES {
                            SourceError::PaginationGap
                        } else {
                            match url.join(&next_raw) {
                                Ok(next)
                                    if next.origin() == self.origin.origin()
                                        && seen.insert(next.to_string()) =>
                                {
                                    url = next;
                                    continue;
                                }
                                _ => SourceError::InvalidResponse,
                            }
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) if first => error,
                Err(SourceError::RateLimited) => SourceError::RateLimited,
                Err(_) => SourceError::PaginationGap,
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    /// `GET /api/v1/user` (`getCurrentUser` in `https://open-api.netlify.com/swagger.json`).
    pub async fn current_user(
        &self,
        token: &Token,
        deadline: Instant,
    ) -> Result<CurrentUser, SourceError> {
        let url = self.endpoint(&["user"], &[])?;
        let fetched = self.fetch(url, token, deadline, false).await?;
        let raw: RawUser =
            serde_json::from_slice(&fetched.bytes).map_err(|_| SourceError::InvalidResponse)?;
        if raw.id.trim().is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        Ok(CurrentUser {
            id: raw.id,
            email: raw.email,
        })
    }

    /// `GET /api/v1/accounts`
    pub async fn accounts(&self, token: &Token, deadline: Instant) -> Listing<Account> {
        let listing = self
            .list::<RawAccount>(&["accounts"], &[], token, deadline)
            .await;
        Listing {
            items: listing.items.into_iter().map(Account::from).collect(),
            error: listing.error,
        }
    }

    /// `GET /api/v1/accounts/{account_id}`
    pub async fn account(
        &self,
        account_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Account, SourceError> {
        let url = self.endpoint(&["accounts", account_id], &[])?;
        let fetched = self.fetch(url, token, deadline, false).await?;
        let raw: RawAccount =
            serde_json::from_slice(&fetched.bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(Account::from(raw))
    }

    /// `GET /api/v1/{account_slug}/members`
    pub async fn members(
        &self,
        account_slug: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<Member> {
        let listing = self
            .list::<RawMember>(&[account_slug, "members"], &[], token, deadline)
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|raw| Member {
                    id: raw.id,
                    full_name: raw.full_name,
                    email: raw.email,
                    team_role: raw.team_role,
                })
                .collect(),
            error: listing.error,
        }
    }

    /// `GET /api/v1/accounts/{account_id}/audit?page=1&per_page=100` (page 1 liveness sample).
    pub async fn audit_events(
        &self,
        account_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<AuditEvent>, SourceError> {
        let url = self.endpoint(
            &["accounts", account_id, "audit"],
            &[("page", "1"), ("per_page", PAGE_SIZE)],
        )?;
        let fetched = match self.fetch(url, token, deadline, true).await {
            Ok(fetched) => fetched,
            Err(SourceError::NotFound) => return Err(SourceError::OutOfLicence),
            Err(err) => return Err(err),
        };
        let raw: Vec<RawAuditEvent> =
            serde_json::from_slice(&fetched.bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(raw
            .into_iter()
            .map(|item| {
                let payload = item.payload;
                let timestamp = payload
                    .as_ref()
                    .and_then(|p| p.timestamp)
                    .or(item.created_at);
                AuditEvent {
                    id: item.id,
                    action: payload.as_ref().and_then(|p| p.action.clone()),
                    log_type: payload.as_ref().and_then(|p| p.log_type.clone()),
                    actor_email: payload.as_ref().and_then(|p| p.actor_email.clone()),
                    timestamp,
                }
            })
            .collect())
    }

    /// `GET /api/v1/{account_slug}/sites`
    pub async fn sites(
        &self,
        account_slug: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<Site> {
        let listing = self
            .list::<RawSite>(&[account_slug, "sites"], &[], token, deadline)
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|raw| Site {
                    id: raw.id,
                    name: raw.name,
                    state: raw.state,
                    custom_domain: raw.custom_domain,
                    domain_aliases: raw.domain_aliases,
                    ssl: raw.ssl,
                    force_ssl: raw.force_ssl,
                    url: raw.url,
                    ssl_url: raw.ssl_url,
                    managed_dns: raw.managed_dns,
                    legacy_env_keys: raw.build_settings.map_or_else(Vec::new, |bs| bs.env),
                })
                .collect(),
            error: listing.error,
        }
    }

    /// `GET /api/v1/sites/{site_id}/ssl`
    pub async fn site_ssl(
        &self,
        site_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> CertificateRead {
        let url = match self.endpoint(&["sites", site_id, "ssl"], &[]) {
            Ok(url) => url,
            Err(error) => return CertificateRead::Error { error },
        };
        match self.fetch(url, token, deadline, false).await {
            Ok(fetched) => match serde_json::from_slice::<RawCertificate>(&fetched.bytes) {
                Ok(raw) => CertificateRead::Present {
                    certificate: Certificate {
                        state: raw.state,
                        domains: raw.domains,
                        created_at: raw.created_at,
                        updated_at: raw.updated_at,
                        expires_at: raw.expires_at,
                    },
                },
                Err(_) => CertificateRead::Error {
                    error: SourceError::InvalidResponse,
                },
            },
            Err(SourceError::NotFound) => CertificateRead::Missing,
            Err(error) => CertificateRead::Error { error },
        }
    }

    /// `GET /api/v1/accounts/{account_id}/env` (team-level) or with `?site_id={site_id}`.
    /// Discards all arbitrary values during parsing; records only metadata and `SECRETS_SCAN_*`
    /// flag states.
    pub async fn env_vars(
        &self,
        account_id: &str,
        site_id: Option<&str>,
        token: &Token,
        deadline: Instant,
    ) -> EnvListing {
        let extra = site_id.map(|id| ("site_id", id));
        let slice = extra.as_slice();
        let listing = self
            .list::<RawEnvVar>(&["accounts", account_id, "env"], slice, token, deadline)
            .await;

        let mut vars = Vec::with_capacity(listing.items.len());
        let mut scan_disabled = BTreeSet::new();
        let mut smart_disabled = BTreeSet::new();
        let mut scan_redacted = BTreeSet::new();
        let mut smart_redacted = BTreeSet::new();
        let mut omit_keys_present = false;
        let mut omit_paths_present = false;
        let mut omit_values_present = false;

        for raw in listing.items {
            let key_upper = raw.key.trim().to_ascii_uppercase();
            let is_scan_enabled = key_upper == "SECRETS_SCAN_ENABLED";
            let is_smart_enabled = key_upper == "SECRETS_SCAN_SMART_DETECTION_ENABLED";
            if key_upper == "SECRETS_SCAN_OMIT_KEYS" {
                omit_keys_present = true;
            } else if key_upper == "SECRETS_SCAN_OMIT_PATHS" {
                omit_paths_present = true;
            } else if key_upper == "SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES" {
                omit_values_present = true;
            }

            if raw.is_secret && raw.values.is_empty() {
                if is_scan_enabled {
                    scan_redacted.insert("all".to_owned());
                } else if is_smart_enabled {
                    smart_redacted.insert("all".to_owned());
                }
            }

            let mut contexts = Vec::with_capacity(raw.values.len());
            for entry in raw.values {
                let ctx_name = entry.context.unwrap_or_else(|| "all".to_owned());
                match entry.value {
                    RawFlag::False => {
                        if is_scan_enabled {
                            scan_disabled.insert(ctx_name.clone());
                        } else if is_smart_enabled {
                            smart_disabled.insert(ctx_name.clone());
                        }
                    }
                    RawFlag::Missing if raw.is_secret => {
                        if is_scan_enabled {
                            scan_redacted.insert(ctx_name.clone());
                        } else if is_smart_enabled {
                            smart_redacted.insert(ctx_name.clone());
                        }
                    }
                    RawFlag::Missing | RawFlag::Other => {}
                }
                contexts.push(EnvContext {
                    context: ctx_name,
                    context_parameter: entry.context_parameter,
                    value_id: entry.id,
                });
            }

            vars.push(EnvVar {
                key: raw.key,
                is_secret: raw.is_secret,
                scopes: raw.scopes,
                contexts,
                updated_at: raw.updated_at,
                updated_by_email: raw.updated_by.and_then(|u| u.email),
            });
        }

        EnvListing {
            vars,
            scan_overrides: ScanOverrides {
                scan_disabled_contexts: scan_disabled.into_iter().collect(),
                smart_detection_disabled_contexts: smart_disabled.into_iter().collect(),
                scan_redacted_contexts: scan_redacted.into_iter().collect(),
                smart_detection_redacted_contexts: smart_redacted.into_iter().collect(),
                omit_keys_present,
                omit_paths_present,
                omit_values_present,
            },
            error: listing.error,
        }
    }

    /// `GET /api/v1/sites/{site_id}/database/snapshots`.
    /// Never calls endpoints that return Postgres `connection_string` credentials.
    pub async fn database_snapshots(
        &self,
        site_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> DatabaseRead {
        let url = match self.endpoint(&["sites", site_id, "database", "snapshots"], &[]) {
            Ok(url) => url,
            Err(error) => return DatabaseRead::Error { error },
        };
        match self.fetch(url, token, deadline, true).await {
            Ok(fetched) => match serde_json::from_slice::<RawSnapshotsResponse>(&fetched.bytes) {
                Ok(parsed) => {
                    let raw = match parsed {
                        RawSnapshotsResponse::Envelope { snapshots } => snapshots,
                        RawSnapshotsResponse::List(snapshots) => snapshots,
                    };
                    let snapshots = raw
                        .into_iter()
                        .map(|snap| DatabaseSnapshot {
                            id: snap.id,
                            source_branch_id: snap.source_branch_id,
                            manual: snap.manual,
                            created_at: snap.created_at,
                            expires_at: snap.expires_at,
                            timestamp: snap.timestamp,
                            status: snap.status,
                            metadata_source: snap.metadata.as_ref().and_then(|m| m.source.clone()),
                            metadata_branch: snap.metadata.as_ref().and_then(|m| m.branch.clone()),
                        })
                        .collect();
                    DatabaseRead::Provisioned { snapshots }
                }
                Err(_) => DatabaseRead::Error {
                    error: SourceError::InvalidResponse,
                },
            },
            Err(SourceError::NotFound) => DatabaseRead::NotProvisioned,
            Err(error) => DatabaseRead::Error { error },
        }
    }
}
