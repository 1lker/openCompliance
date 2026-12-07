//! Read-only calls to the CrowdStrike Falcon API: OAuth2 client-credentials token issuance and
//! paginated GET listings of `/devices/combined/devices/v1`. Client secrets and bearer access
//! tokens stay in memory only: they are never stored, returned or logged.

use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;
use url::Url;

use super::rules::{Host, SourceError};

/// Official CrowdStrike Falcon cloud API origins and their region labels.
pub const CLOUD_ORIGINS: [(&str, &str); 4] = [
    ("https://api.crowdstrike.com", "us-1"),
    ("https://api.us-2.crowdstrike.com", "us-2"),
    ("https://api.eu-1.crowdstrike.com", "eu-1"),
    ("https://api.laggar.gcw.crowdstrike.com", "us-gov-1"),
];

/// OAuth2 client-credentials token endpoint path.
const TOKEN_PATH: &str = "/oauth2/token";
/// Combined hosts endpoint path (`Hosts: READ`).
const HOSTS_PATH: &str = "/devices/combined/devices/v1";
/// Maximum page size documented by CrowdStrike's Hosts collection (`limit` 1..=10000).
pub(crate) const PAGE_LIMIT: usize = 10_000;
/// Documented lifetime of a Falcon OAuth2 bearer token, in minutes (CrowdStrike reference).
pub const TOKEN_LIFETIME_MINUTES: u32 = 30;

/// Returns the CrowdStrike cloud label if `origin` matches one of the four official cloud base
/// URLs.
pub fn cloud_label(origin: &Url) -> Option<&'static str> {
    let serialized = origin.origin().ascii_serialization();
    CLOUD_ORIGINS
        .iter()
        .find(|(allowed, _)| *allowed == serialized)
        .map(|(_, label)| *label)
}

/// Canonical base URL without trailing slash (for example `https://api.crowdstrike.com`).
pub fn canonical_base_url(origin: &Url) -> String {
    origin.origin().ascii_serialization()
}

/// Validates an operator-configured CrowdStrike Falcon cloud base URL: must be one of the four
/// official HTTPS origins with no path, query, fragment, userinfo or explicit port.
pub fn parse_cloud_origin(value: &str) -> Option<(Url, &'static str)> {
    let url = Url::parse(value.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let label = cloud_label(&url)?;
    Some((url, label))
}

/// The OAuth2 client secret held in memory only. Its value never prints.
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl ClientSecret {
    /// Trims surrounding whitespace from the secret file contents; returns `None` if blank or
    /// containing control characters.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }
}

/// A short-lived OAuth2 bearer token (30-minute lifetime). Marked sensitive on the HTTP header and
/// redacted in `Debug`.
pub struct AccessToken(header::HeaderValue);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    fn from_bearer(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {trimmed}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }
}

/// Why obtaining an OAuth2 access token failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// CrowdStrike refused the client ID or secret (invalid, revoked or expired).
    Refused,
    /// CrowdStrike explicitly refused token issuance for a missing scope.
    ScopeDenied,
    /// The token endpoint throttled the request beyond the retry budget or run deadline.
    RateLimited,
    /// Transient OAuth error, 5xx, network failure, timeout or unreadable token response.
    Unavailable,
}

/// One host listing as far as it was read: the collected hosts and any error that stopped it.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct ApiErrorItem {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default)]
    errors: Option<Vec<ApiErrorItem>>,
}

#[derive(Deserialize)]
struct HostsPage {
    #[serde(default)]
    meta: Option<PageMeta>,
    #[serde(default)]
    resources: Option<Vec<RawHost>>,
    #[serde(default)]
    errors: Option<Vec<ApiErrorItem>>,
}

#[derive(Deserialize)]
struct PageMeta {
    #[serde(default)]
    pagination: Option<Pagination>,
}

#[derive(Deserialize)]
struct Pagination {
    #[serde(default, deserialize_with = "deserialize_cursor")]
    next: Option<String>,
    #[serde(default, deserialize_with = "deserialize_cursor")]
    offset: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    total: Option<usize>,
}

#[derive(Deserialize)]
struct RawHost {
    device_id: String,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    platform_name: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    reduced_functionality_mode: Option<String>,
}

/// Accepts `null`, a JSON string (empty string -> `None`), or a non-negative JSON integer cursor.
fn deserialize_cursor<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct CursorVisitor;

    impl<'de> de::Visitor<'de> for CursorVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a pagination cursor string, non-negative integer, or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            let trimmed = value.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_str(&value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(Some(value.to_string()))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value < 0 {
                return Err(E::custom("pagination cursor must not be negative"));
            }
            Ok(Some(value.to_string()))
        }
    }

    deserializer.deserialize_option(CursorVisitor)
}

/// Parses an optional RFC 3339 timestamp; null, empty or unparseable strings yield `None` so one
/// host with a malformed `last_seen` stays undecided rather than failing the whole page.
fn deserialize_lossy_timestamp<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return None;
        }
        DateTime::parse_from_rfc3339(trimmed)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    }))
}

/// Parses a `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date. A date already in
/// the past returns `Some(Duration::ZERO)`. Returns `None` if neither format matches.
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

fn classify_api_errors(errors: &[ApiErrorItem]) -> SourceError {
    if errors.iter().any(|item| item.code == Some(401)) {
        SourceError::Authentication
    } else if errors.iter().any(|item| item.code == Some(403)) {
        SourceError::ScopeDenied
    } else if errors.iter().any(|item| item.code == Some(429)) {
        SourceError::RateLimited
    } else {
        SourceError::InvalidResponse
    }
}

fn body_mentions_scope(body: &TokenErrorBody) -> bool {
    let mentions = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains("scope") || lower.contains("hosts: read")
    };
    body.error
        .as_deref()
        .is_some_and(|code| code.eq_ignore_ascii_case("invalid_scope") || mentions(code))
        || body.error_description.as_deref().is_some_and(mentions)
        || body.errors.as_ref().is_some_and(|errors| {
            errors
                .iter()
                .any(|item| item.message.as_deref().is_some_and(mentions))
        })
}

fn classify_token_bad_request(bytes: &[u8]) -> TokenFailure {
    let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) else {
        return TokenFailure::Unavailable;
    };
    if let Some(error) = body.error.as_deref() {
        let lower = error.to_ascii_lowercase();
        if matches!(lower.as_str(), "temporarily_unavailable" | "server_error") {
            return TokenFailure::Unavailable;
        }
        if matches!(
            lower.as_str(),
            "invalid_client" | "unauthorized_client" | "access_denied"
        ) {
            return TokenFailure::Refused;
        }
        if lower == "invalid_scope" {
            return TokenFailure::ScopeDenied;
        }
    }
    if let Some(errors) = body.errors.as_ref() {
        if errors
            .iter()
            .any(|item| matches!(item.code, Some(401 | 403)))
        {
            return TokenFailure::Refused;
        }
        if errors.iter().any(|item| item.code == Some(429)) {
            return TokenFailure::RateLimited;
        }
    }
    TokenFailure::Unavailable
}

fn classify_token_forbidden(bytes: &[u8]) -> TokenFailure {
    if let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes)
        && body_mentions_scope(&body)
    {
        return TokenFailure::ScopeDenied;
    }
    TokenFailure::Refused
}

/// The CrowdStrike Falcon REST API at one cloud origin.
pub struct Falcon {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Falcon {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Falcon")
            .field("origin", &canonical_base_url(&self.origin))
            .finish_non_exhaustive()
    }
}

impl Falcon {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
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

    fn wait_for_retry(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| retry_after(value, Utc::now()))
            .filter(|wait| !wait.is_zero())
            .unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries))
    }

    fn token_url(&self) -> Url {
        let mut url = self.origin.clone();
        url.set_path(TOKEN_PATH);
        url.set_query(None);
        url
    }

    fn hosts_url(&self, offset: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(HOSTS_PATH);
        url.set_query(None);
        {
            let mut pairs = url.query_pairs_mut();
            let limit = PAGE_LIMIT.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(cursor) = offset {
                pairs.append_pair("offset", cursor);
            }
        }
        url
    }

    /// Obtains a short-lived OAuth2 bearer token via `POST /oauth2/token`.
    pub async fn token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, TokenFailure> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", client_id),
                ("client_secret", secret.0.as_str()),
            ])
            .finish();
        let url = self.token_url();
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .post(url.clone())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body(body.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(TokenFailure::Unavailable),
                Err(_) if rate_limited => return Err(TokenFailure::RateLimited),
                Err(_) => return Err(TokenFailure::Unavailable),
            };
            let status = response.status();
            if status.is_success() {
                let bytes = match tokio::time::timeout_at(deadline, response.bytes()).await {
                    Ok(Ok(bytes)) => bytes,
                    _ => return Err(TokenFailure::Unavailable),
                };
                let parsed: TokenResponse =
                    serde_json::from_slice(&bytes).map_err(|_| TokenFailure::Unavailable)?;
                return AccessToken::from_bearer(&parsed.access_token)
                    .ok_or(TokenFailure::Unavailable);
            }
            match status {
                StatusCode::UNAUTHORIZED => return Err(TokenFailure::Refused),
                StatusCode::BAD_REQUEST => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_token_bad_request(&bytes));
                }
                StatusCode::FORBIDDEN => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_token_forbidden(&bytes));
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(TokenFailure::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(TokenFailure::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(TokenFailure::Unavailable),
            }
        }
    }

    async fn fetch_page(
        &self,
        url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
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
                    return match tokio::time::timeout_at(deadline, response.bytes()).await {
                        Ok(Ok(bytes)) => Ok(bytes.to_vec()),
                        Err(_) if rate_limited => Err(SourceError::RateLimited),
                        Ok(Err(_)) | Err(_) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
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

    /// Lists every host in the tenant through `GET /devices/combined/devices/v1?limit=10000`,
    /// following `meta.pagination.next` (falling back to `meta.pagination.offset`) until absent.
    pub async fn hosts(&self, token: &AccessToken, deadline: Instant) -> Listing<Host> {
        let mut offset: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut seen_ids = HashSet::new();
        let mut items = Vec::new();
        let mut expected_total: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let url = self.hosts_url(offset.as_deref());
            let bytes = match self.fetch_page(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) if first => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
                Err(SourceError::RateLimited) => {
                    return Listing {
                        items,
                        error: Some(SourceError::RateLimited),
                    };
                }
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            };

            let page: HostsPage = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                let classified = classify_api_errors(errors);
                let error = if first || classified == SourceError::RateLimited {
                    classified
                } else {
                    SourceError::PaginationGap
                };
                return Listing {
                    items,
                    error: Some(error),
                };
            }

            let Some(resources) = page.resources else {
                return Listing {
                    items,
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };

            let Some(pagination) = page.meta.as_ref().and_then(|meta| meta.pagination.as_ref())
            else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };

            let page_len = resources.len();
            let page_empty = resources.is_empty();
            for host in resources {
                if host.device_id.trim().is_empty() {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
                seen_ids.insert(host.device_id.clone());
                items.push(Host {
                    device_id: host.device_id,
                    serial_number: host.serial_number,
                    hostname: host.hostname,
                    platform_name: host.platform_name,
                    os_version: host.os_version,
                    agent_version: host.agent_version,
                    last_seen: host.last_seen,
                    status: host.status,
                    reduced_functionality_mode: host.reduced_functionality_mode,
                });
            }

            if let Some(total) = pagination.total {
                expected_total = Some(total);
            }
            let next_cursor = if let Some(next) = pagination.next.clone() {
                Some(next)
            } else if let Some(offset) = pagination.offset.as_deref() {
                if page_empty && offset == "0" && expected_total.is_none_or(|total| total == 0) {
                    None
                } else if page_empty && expected_total.is_some_and(|total| seen_ids.len() >= total)
                {
                    None
                } else if let Some(total) = expected_total
                    && seen_ids.len() >= total
                    && ((first && offset == "0") || offset.parse::<usize>().ok() == Some(total))
                {
                    None
                } else {
                    Some(offset.to_owned())
                }
            } else {
                None
            };
            match next_cursor {
                Some(cursor) => {
                    if !seen_cursors.insert(cursor.clone()) {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    offset = Some(cursor);
                }
                None => {
                    let effective_limit = pagination
                        .limit
                        .filter(|&limit| limit > 0)
                        .map_or(PAGE_LIMIT, |limit| limit.min(PAGE_LIMIT));
                    if expected_total.is_some_and(|total| seen_ids.len() < total)
                        || (pagination.total.is_none() && page_len >= effective_limit)
                    {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    return Listing { items, error: None };
                }
            }
        }
    }
}
