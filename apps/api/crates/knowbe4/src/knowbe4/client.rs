//! Read-only calls to the KnowBe4 Reporting API: `GET /v1/account`, `GET /v1/users`,
//! `GET /v1/training/campaigns`, and `GET /v1/training/enrollments`. All requests use a
//! Reporting API Bearer token over HTTPS with redirects disabled; the token stays in memory only
//! and is never stored, returned, or logged.

use std::{
    collections::{HashSet, VecDeque},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de};
use serde_json::Value;
use tokio::{sync::Mutex, time::Instant};
use url::Url;

use super::rules::{Account, KnowBe4User, SourceError, TrainingCampaign, TrainingEnrollment};

#[cfg(test)]
pub(crate) use open_compliance_connectors::http::retry_after;

/// Official KnowBe4 Reporting API regional HTTPS origins and their region labels.
pub const REGION_ORIGINS: [(&str, &str); 5] = [
    ("https://us.api.knowbe4.com", "us"),
    ("https://eu.api.knowbe4.com", "eu"),
    ("https://ca.api.knowbe4.com", "ca"),
    ("https://uk.api.knowbe4.com", "uk"),
    ("https://de.api.knowbe4.com", "de"),
];

const ACCOUNT_PATH: &str = "/v1/account";
const USERS_PATH: &str = "/v1/users";
const CAMPAIGNS_PATH: &str = "/v1/training/campaigns";
const ENROLLMENTS_PATH: &str = "/v1/training/enrollments";

/// Maximum `per_page` documented by KnowBe4's Reporting API (`elvis-swagger.yml`).
pub(crate) const PAGE_LIMIT: usize = 500;

/// KnowBe4 Reporting API documented burst limits (`elvis-swagger.yml`).
const MAX_REQUESTS_PER_SECOND: usize = 4;
const MAX_REQUESTS_PER_MINUTE: usize = 50;
const SECOND_WINDOW: Duration = Duration::from_secs(1);
const MINUTE_WINDOW: Duration = Duration::from_secs(60);

/// Returns the KnowBe4 region label if `origin` matches one of the five official regional origins.
pub fn region_label(origin: &Url) -> Option<&'static str> {
    let serialized = origin.origin().ascii_serialization();
    REGION_ORIGINS
        .iter()
        .find(|(allowed, _)| *allowed == serialized)
        .map(|(_, label)| *label)
}

/// Canonical base URL without trailing slash (for example `https://us.api.knowbe4.com`).
pub fn canonical_base_url(origin: &Url) -> String {
    origin.origin().ascii_serialization()
}

/// Validates an operator-configured KnowBe4 regional base URL: must be one of the five official
/// HTTPS origins with no path, query, fragment, userinfo, or explicit port.
pub fn parse_region_origin(value: &str) -> Option<(Url, &'static str)> {
    let trimmed = value.trim();
    let url = Url::parse(trimmed).ok()?;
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
    let normalized = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let canonical = canonical_base_url(&url);
    if !normalized.eq_ignore_ascii_case(&canonical) {
        return None;
    }
    let label = region_label(&url)?;
    Some((url, label))
}

/// KnowBe4 Reporting API Bearer token held in memory only. Marked sensitive on the HTTP header
/// and redacted in `Debug`.
pub struct ApiKey(header::HeaderValue);

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(..)")
    }
}

impl ApiKey {
    /// Trims surrounding whitespace from the Reporting API key file contents; returns `None` if
    /// blank, containing control characters or internal whitespace, or not a valid HTTP header
    /// value.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return None;
        }
        let mut header_value = header::HeaderValue::from_str(&format!("Bearer {trimmed}")).ok()?;
        header_value.set_sensitive(true);
        Some(Self(header_value))
    }
}

/// One paginated listing as far as it was read: the collected items, any error that stopped it,
/// and whether any page or record arrived before stopping.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
    pub observed_any: bool,
}

#[derive(Deserialize)]
struct RawAccount {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    account_type: Option<String>,
    #[serde(default)]
    subscription_level: Option<String>,
    #[serde(default)]
    number_of_seats: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_string_vec")]
    domains: Vec<String>,
}

#[derive(Deserialize)]
struct RawUser {
    id: i64,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_string_vec")]
    aliases: Vec<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_string")]
    employee_number: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    department: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    joined_on: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    employee_start_date: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    archived_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    last_sign_in: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawCampaign {
    campaign_id: i64,
    #[serde(default, deserialize_with = "deserialize_null_string")]
    name: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    duration_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    start_date: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    end_date: Option<DateTime<Utc>>,
    #[serde(default)]
    relative_duration: Option<String>,
    #[serde(default)]
    auto_enroll: Option<bool>,
}

#[derive(Deserialize)]
struct RawEnrollmentUser {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_string")]
    employee_number: Option<String>,
}

#[derive(Deserialize)]
struct RawEnrollment {
    enrollment_id: i64,
    #[serde(default)]
    campaign_id: Option<i64>,
    #[serde(default)]
    campaign_name: Option<String>,
    #[serde(default)]
    store_purchase_id: Option<i64>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    module_name: Option<String>,
    #[serde(default)]
    user: Option<RawEnrollmentUser>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    enrollment_date: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    start_date: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    completion_date: Option<DateTime<Utc>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    time_spent: Option<i64>,
    #[serde(default)]
    policy_acknowledged: Option<bool>,
}

fn deserialize_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<Vec<Option<String>>>::deserialize(deserializer)?;
    Ok(raw
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>())
}

/// Accepts null, a JSON string, or a JSON integer (KnowBe4's OpenAPI spec documents
/// `employee_number` as string but uses an unquoted integer example).
fn deserialize_lossy_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Visitor;

    impl<'de> de::Visitor<'de> for Visitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string, integer, or null")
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

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
            Ok(Some(value.to_owned()))
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
            Ok(Some(value.to_string()))
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(Some(value.to_string()))
        }
    }

    deserializer.deserialize_option(Visitor)
}

/// Parses an optional RFC 3339 timestamp; null, empty, or malformed strings yield `None` so an
/// enrolment with a missing or unreadable `completion_date` is evaluated explicitly as
/// `CompletionDateUnknown` rather than silently passing or failing.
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

/// Classifies a KnowBe4 HTTP `403 Forbidden` response body: subscription/plan/tier/licence
/// exclusions map to [`SourceError::OutOfLicence`]; everything else maps to
/// [`SourceError::AccessDenied`].
fn classify_forbidden(bytes: &[u8]) -> SourceError {
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let has_phrase = text.contains("sat foundation")
        || text.contains("sat advanced")
        || text.contains("not included");
    let has_token = text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|word| {
            matches!(
                word,
                "subscription"
                    | "subscriptions"
                    | "plan"
                    | "plans"
                    | "tier"
                    | "tiers"
                    | "licence"
                    | "licences"
                    | "license"
                    | "licenses"
                    | "licensed"
                    | "unlicensed"
                    | "platinum"
                    | "diamond"
                    | "upgrade"
                    | "entitlement"
                    | "entitlements"
            )
        });
    if has_phrase || has_token {
        SourceError::OutOfLicence
    } else {
        SourceError::AccessDenied
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CursorSignal {
    Found(String),
    ExplicitEnd,
    Absent,
}

fn parse_cursor_value(value: &Value) -> Result<Option<String>, SourceError> {
    match value {
        Value::Null => Ok(None),
        Value::String(raw) => {
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Value::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Ok(Some(unsigned.to_string()))
            } else {
                Err(SourceError::PaginationGap)
            }
        }
        _ => Err(SourceError::PaginationGap),
    }
}

fn extract_keys_cursor(
    object: &serde_json::Map<String, Value>,
    keys: &[&str],
) -> Result<CursorSignal, SourceError> {
    let mut seen = false;
    let mut found: Option<String> = None;
    for &key in keys {
        let Some(value) = object.get(key) else {
            continue;
        };
        seen = true;
        if let Some(cursor) = parse_cursor_value(value)? {
            if let Some(existing) = &found {
                if *existing != cursor {
                    return Err(SourceError::PaginationGap);
                }
            } else {
                found = Some(cursor);
            }
        }
    }
    match (seen, found) {
        (_, Some(cursor)) => Ok(CursorSignal::Found(cursor)),
        (true, None) => Ok(CursorSignal::ExplicitEnd),
        (false, None) => Ok(CursorSignal::Absent),
    }
}

fn extract_envelope_cursor(
    object: &serde_json::Map<String, Value>,
) -> Result<CursorSignal, SourceError> {
    let mut pagination_null = false;
    let pagination = match object.get("pagination") {
        None => None,
        Some(Value::Null) => {
            pagination_null = true;
            None
        }
        Some(Value::Object(pag_obj)) => Some(pag_obj),
        Some(_) => return Err(SourceError::PaginationGap),
    };
    let next_keys = ["next_cursor", "nextCursor"];
    match extract_keys_cursor(object, &next_keys)? {
        CursorSignal::Absent => {}
        signal => return Ok(signal),
    }
    if let Some(pag_obj) = pagination {
        match extract_keys_cursor(pag_obj, &next_keys)? {
            CursorSignal::Absent => {}
            signal => return Ok(signal),
        }
    }
    match extract_keys_cursor(object, &["cursor"])? {
        CursorSignal::Absent => {}
        signal => return Ok(signal),
    }
    if let Some(pag_obj) = pagination {
        return extract_keys_cursor(pag_obj, &["cursor"]);
    }
    if pagination_null {
        return Ok(CursorSignal::ExplicitEnd);
    }
    Ok(CursorSignal::Absent)
}

fn single_header_cursor(
    headers: &header::HeaderMap,
    name: &'static str,
) -> Result<CursorSignal, SourceError> {
    let mut seen = false;
    let mut found: Option<String> = None;
    for value in headers.get_all(name) {
        seen = true;
        let raw = value.to_str().map_err(|_| SourceError::PaginationGap)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(existing) = &found {
            if existing != trimmed {
                return Err(SourceError::PaginationGap);
            }
        } else {
            found = Some(trimmed.to_owned());
        }
    }
    match (seen, found) {
        (_, Some(cursor)) => Ok(CursorSignal::Found(cursor)),
        (true, None) => Ok(CursorSignal::ExplicitEnd),
        (false, None) => Ok(CursorSignal::Absent),
    }
}

/// Parses RFC 8288 `Link` header entries, returning target URLs whose `rel` includes `next`.
fn parse_link_next_urls(header_value: &str) -> Result<Vec<String>, SourceError> {
    let mut urls = Vec::new();
    let bytes = header_value.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] != b'<' {
            return Err(SourceError::PaginationGap);
        }
        pos += 1;
        let url_start = pos;
        while pos < bytes.len() && bytes[pos] != b'>' {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(SourceError::PaginationGap);
        }
        let target = header_value[url_start..pos].trim();
        pos += 1; // consume '>'

        // Parse ';' parameters until ',' or end-of-header, respecting quoted strings.
        let mut is_next = false;
        while pos < bytes.len() {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() || bytes[pos] == b',' {
                if pos < bytes.len() {
                    pos += 1;
                }
                break;
            }
            if bytes[pos] != b';' {
                return Err(SourceError::PaginationGap);
            }
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            let name_start = pos;
            while pos < bytes.len() && !matches!(bytes[pos], b'=' | b';' | b',') {
                pos += 1;
            }
            let param_name = header_value[name_start..pos].trim();
            let mut param_value = String::new();
            if pos < bytes.len() && bytes[pos] == b'=' {
                pos += 1;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == b'"' {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos] != b'"' {
                        if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                            pos += 1;
                        }
                        param_value.push(bytes[pos] as char);
                        pos += 1;
                    }
                    if pos >= bytes.len() {
                        return Err(SourceError::PaginationGap);
                    }
                    pos += 1; // consume closing '"'
                } else {
                    let val_start = pos;
                    while pos < bytes.len() && !matches!(bytes[pos], b';' | b',') {
                        pos += 1;
                    }
                    param_value.push_str(header_value[val_start..pos].trim());
                }
            }
            if param_name.eq_ignore_ascii_case("rel")
                && param_value
                    .split_ascii_whitespace()
                    .any(|token| token.eq_ignore_ascii_case("next"))
            {
                is_next = true;
            }
        }
        if is_next {
            urls.push(target.to_owned());
        }
    }
    Ok(urls)
}

fn extract_link_cursor(
    headers: &header::HeaderMap,
    origin: &Url,
    expected_path: &str,
) -> Result<Option<String>, SourceError> {
    let mut found: Option<String> = None;
    for value in headers.get_all(header::LINK) {
        let raw = value.to_str().map_err(|_| SourceError::PaginationGap)?;
        for target in parse_link_next_urls(raw)? {
            let parsed = if target.starts_with('/') {
                origin
                    .join(&target)
                    .map_err(|_| SourceError::PaginationGap)?
            } else {
                Url::parse(&target).map_err(|_| SourceError::PaginationGap)?
            };
            if parsed.scheme() != origin.scheme()
                || parsed.origin() != origin.origin()
                || parsed.path() != expected_path
            {
                return Err(SourceError::PaginationGap);
            }
            let cursor = parsed
                .query_pairs()
                .find(|(k, _)| k == "cursor")
                .map(|(_, v)| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or(SourceError::PaginationGap)?;
            if let Some(existing) = &found {
                if *existing != cursor {
                    return Err(SourceError::PaginationGap);
                }
            } else {
                found = Some(cursor);
            }
        }
    }
    Ok(found)
}

/// Extracts the next pagination cursor from response headers in priority order:
/// `x-next-cursor`, `x-cursor`, or same-origin RFC 8288 `Link` (`rel="next"`).
fn extract_header_cursor(
    headers: &header::HeaderMap,
    origin: &Url,
    expected_path: &str,
) -> Result<CursorSignal, SourceError> {
    match single_header_cursor(headers, "x-next-cursor")? {
        CursorSignal::Absent => {}
        signal => return Ok(signal),
    }
    match single_header_cursor(headers, "x-cursor")? {
        CursorSignal::Absent => {}
        signal => return Ok(signal),
    }
    Ok(match extract_link_cursor(headers, origin, expected_path)? {
        Some(cursor) => CursorSignal::Found(cursor),
        None => CursorSignal::Absent,
    })
}

struct PaceWindow {
    timestamps: VecDeque<Instant>,
    second_window: Duration,
    minute_window: Duration,
}

impl PaceWindow {
    fn new(second_window: Duration, minute_window: Duration) -> Self {
        Self {
            timestamps: VecDeque::with_capacity(MAX_REQUESTS_PER_MINUTE),
            second_window,
            minute_window,
        }
    }

    fn try_acquire(&mut self, now: Instant) -> Result<(), Duration> {
        while let Some(&oldest) = self.timestamps.front() {
            if now.saturating_duration_since(oldest) >= self.minute_window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        let second_wait = if self.timestamps.len() >= MAX_REQUESTS_PER_SECOND {
            let boundary = self.timestamps[self.timestamps.len() - MAX_REQUESTS_PER_SECOND];
            self.second_window
                .saturating_sub(now.saturating_duration_since(boundary))
        } else {
            Duration::ZERO
        };
        let minute_wait = if self.timestamps.len() >= MAX_REQUESTS_PER_MINUTE {
            let boundary = self.timestamps[self.timestamps.len() - MAX_REQUESTS_PER_MINUTE];
            self.minute_window
                .saturating_sub(now.saturating_duration_since(boundary))
        } else {
            Duration::ZERO
        };
        let wait = second_wait.max(minute_wait);
        if wait.is_zero() {
            self.timestamps.push_back(now);
            Ok(())
        } else {
            Err(wait)
        }
    }
}

struct RequestPacer {
    window: Mutex<PaceWindow>,
}

impl RequestPacer {
    fn new(second_window: Duration, minute_window: Duration) -> Self {
        Self {
            window: Mutex::new(PaceWindow::new(second_window, minute_window)),
        }
    }

    async fn acquire(&self, deadline: Instant) -> Result<(), SourceError> {
        let mut waited = false;
        loop {
            let wait = {
                let mut window = self.window.lock().await;
                let now = Instant::now();
                if waited && now >= deadline {
                    return Err(SourceError::RateLimited);
                }
                match window.try_acquire(now) {
                    Ok(()) => return Ok(()),
                    Err(wait) => {
                        if wait >= deadline.saturating_duration_since(now) {
                            return Err(SourceError::RateLimited);
                        }
                        wait
                    }
                }
            };
            waited = true;
            tokio::time::sleep(wait).await;
        }
    }
}

/// The KnowBe4 Reporting API client bound to one regional origin.
pub struct KnowBe4 {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
    pacer: Option<RequestPacer>,
}

impl fmt::Debug for KnowBe4 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KnowBe4")
            .field("origin", &canonical_base_url(&self.origin))
            .finish_non_exhaustive()
    }
}

impl KnowBe4 {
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
            pacer: Some(RequestPacer::new(SECOND_WINDOW, MINUTE_WINDOW)),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn without_pacing(mut self) -> Self {
        self.pacer = None;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_pacing_windows(
        mut self,
        second_window: Duration,
        minute_window: Duration,
    ) -> Self {
        self.pacer = Some(RequestPacer::new(second_window, minute_window));
        self
    }

    #[cfg(test)]
    pub(crate) fn has_pacer(&self) -> bool {
        self.pacer.is_some()
    }

    fn wait_for_retry(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        retry_after_header(headers, Utc::now())
            .filter(|wait| !wait.is_zero())
            .unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries))
    }

    fn endpoint_url(&self, path: &str, query: &[(&str, &str)]) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        url
    }

    async fn fetch_json(
        &self,
        url: Url,
        key: &ApiKey,
        deadline: Instant,
    ) -> Result<(Vec<u8>, header::HeaderMap), SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            if Instant::now() >= deadline {
                return Err(if rate_limited {
                    SourceError::RateLimited
                } else {
                    SourceError::Unavailable
                });
            }
            if let Some(pacer) = &self.pacer {
                pacer.acquire(deadline).await?;
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, key.0.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    let headers = response.headers().clone();
                    return match open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    {
                        Ok(bytes) => Ok((bytes, headers)),
                        Err(
                            open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                        ) => Err(SourceError::ResponseTooLarge),
                        Err(
                            open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                        ) if rate_limited => Err(SourceError::RateLimited),
                        Err(
                            open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                            | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                        ) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => {
                    let bytes =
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
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                                | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                            ) => Vec::new(),
                        };
                    return Err(classify_forbidden(&bytes));
                }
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

    /// Reads KnowBe4 account metadata via `GET /v1/account`.
    pub async fn account(&self, key: &ApiKey, deadline: Instant) -> Result<Account, SourceError> {
        let url = self.endpoint_url(ACCOUNT_PATH, &[]);
        let (bytes, _) = self.fetch_json(url, key, deadline).await?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if !value.is_object() {
            return Err(SourceError::InvalidResponse);
        }
        let raw: RawAccount =
            serde_json::from_value(value).map_err(|_| SourceError::InvalidResponse)?;
        Ok(Account {
            name: raw.name,
            account_type: raw.account_type,
            subscription_level: raw.subscription_level,
            number_of_seats: raw.number_of_seats,
            domains: raw.domains,
        })
    }

    async fn paginate<Raw, T>(
        &self,
        path: &str,
        extra_query: &[(&str, &str)],
        convert: fn(Raw) -> T,
        key: &ApiKey,
        deadline: Instant,
    ) -> Listing<T>
    where
        Raw: for<'de> Deserialize<'de>,
    {
        let mut cursor = "0".to_owned();
        let mut seen_cursors: HashSet<String> = HashSet::from(["0".to_owned(), "true".to_owned()]);
        let mut items = Vec::new();
        let mut page_number = 0usize;
        let per_page = PAGE_LIMIT.to_string();

        loop {
            page_number += 1;
            let first = page_number == 1;
            let mut query: Vec<(&str, &str)> = Vec::with_capacity(extra_query.len() + 2);
            query.extend_from_slice(extra_query);
            query.push(("cursor", cursor.as_str()));
            query.push(("per_page", per_page.as_str()));
            let url = self.endpoint_url(path, &query);

            let (bytes, headers) = match self.fetch_json(url, key, deadline).await {
                Ok(ok) => ok,
                Err(error) if first => {
                    return Listing {
                        items,
                        error: Some(error),
                        observed_any: false,
                    };
                }
                Err(
                    error @ (SourceError::Authentication
                    | SourceError::RateLimited
                    | SourceError::AccessDenied
                    | SourceError::OutOfLicence
                    | SourceError::ResponseTooLarge),
                ) => {
                    return Listing {
                        items,
                        error: Some(error),
                        observed_any: true,
                    };
                }
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                        observed_any: true,
                    };
                }
            };

            let value: Value = match serde_json::from_slice(&bytes) {
                Ok(value) => value,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                        observed_any: !first,
                    };
                }
            };

            let (array_value, envelope_cursor) = match value {
                Value::Array(arr) => (Value::Array(arr), CursorSignal::Absent),
                Value::Object(mut obj) => {
                    let Some(data) = obj.remove("data").filter(Value::is_array) else {
                        return Listing {
                            items,
                            error: Some(if first {
                                SourceError::InvalidResponse
                            } else {
                                SourceError::PaginationGap
                            }),
                            observed_any: !first,
                        };
                    };
                    let envelope_cursor = match extract_envelope_cursor(&obj) {
                        Ok(cursor) => cursor,
                        Err(error) => {
                            let observed_any = !items.is_empty() || !first;
                            return Listing {
                                items,
                                error: Some(error),
                                observed_any,
                            };
                        }
                    };
                    (data, envelope_cursor)
                }
                _ => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                        observed_any: !first,
                    };
                }
            };

            let raw_items: Vec<Raw> = match serde_json::from_value(array_value) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                        observed_any: !first,
                    };
                }
            };

            let page_len = raw_items.len();
            items.extend(raw_items.into_iter().map(convert));

            let next_signal = match envelope_cursor {
                CursorSignal::Absent => match extract_header_cursor(&headers, &self.origin, path) {
                    Ok(signal) => signal,
                    Err(error) => {
                        let observed_any = !items.is_empty() || !first;
                        return Listing {
                            items,
                            error: Some(error),
                            observed_any,
                        };
                    }
                },
                signal => signal,
            };

            match next_signal {
                CursorSignal::Found(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        let observed_any = !items.is_empty() || !first;
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                            observed_any,
                        };
                    }
                    cursor = next;
                }
                CursorSignal::ExplicitEnd => {
                    let observed_any = !items.is_empty() || !first;
                    return Listing {
                        items,
                        error: None,
                        observed_any,
                    };
                }
                CursorSignal::Absent => {
                    if page_len >= PAGE_LIMIT {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                            observed_any: true,
                        };
                    }
                    let observed_any = !items.is_empty() || !first;
                    return Listing {
                        items,
                        error: None,
                        observed_any,
                    };
                }
            }
        }
    }

    /// Lists all KnowBe4 users (`active` and `archived`) via
    /// `GET /v1/users?cursor=0&per_page=500`.
    pub async fn users(&self, key: &ApiKey, deadline: Instant) -> Listing<KnowBe4User> {
        self.paginate::<RawUser, KnowBe4User>(
            USERS_PATH,
            &[],
            |raw| KnowBe4User {
                id: raw.id,
                email: raw.email,
                aliases: raw.aliases,
                first_name: raw.first_name,
                last_name: raw.last_name,
                employee_number: raw.employee_number,
                status: raw.status,
                department: raw.department,
                joined_on: raw.joined_on,
                employee_start_date: raw.employee_start_date,
                archived_at: raw.archived_at,
                last_sign_in: raw.last_sign_in,
            },
            key,
            deadline,
        )
        .await
    }

    /// Lists all training campaigns via
    /// `GET /v1/training/campaigns?exclude_percentages=true&cursor=0&per_page=500`.
    pub async fn campaigns(&self, key: &ApiKey, deadline: Instant) -> Listing<TrainingCampaign> {
        self.paginate::<RawCampaign, TrainingCampaign>(
            CAMPAIGNS_PATH,
            &[("exclude_percentages", "true")],
            |raw| TrainingCampaign {
                campaign_id: raw.campaign_id,
                name: raw.name,
                status: raw.status,
                duration_type: raw.duration_type,
                start_date: raw.start_date,
                end_date: raw.end_date,
                relative_duration: raw.relative_duration,
                auto_enroll: raw.auto_enroll,
            },
            key,
            deadline,
        )
        .await
    }

    /// Lists all non-archived training enrolments via
    /// `GET /v1/training/enrollments?exclude_archived_users=true&include_campaign_id=true&include_store_purchase_id=true&include_employee_number=true&cursor=0&per_page=500`.
    pub async fn enrollments(
        &self,
        key: &ApiKey,
        deadline: Instant,
    ) -> Listing<TrainingEnrollment> {
        self.paginate::<RawEnrollment, TrainingEnrollment>(
            ENROLLMENTS_PATH,
            &[
                ("exclude_archived_users", "true"),
                ("include_campaign_id", "true"),
                ("include_store_purchase_id", "true"),
                ("include_employee_number", "true"),
            ],
            |raw| {
                let (user_id, user_email, user_employee_number) = match raw.user {
                    Some(user) => (user.id, user.email, user.employee_number),
                    None => (None, None, None),
                };
                TrainingEnrollment {
                    enrollment_id: raw.enrollment_id,
                    campaign_id: raw.campaign_id,
                    campaign_name: raw.campaign_name,
                    store_purchase_id: raw.store_purchase_id,
                    content_type: raw.content_type,
                    module_name: raw.module_name,
                    user_id,
                    user_email,
                    user_employee_number,
                    enrollment_date: raw.enrollment_date,
                    start_date: raw.start_date,
                    completion_date: raw.completion_date,
                    status: raw.status,
                    time_spent: raw.time_spent,
                    policy_acknowledged: raw.policy_acknowledged,
                }
            },
            key,
            deadline,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pace_window_enforces_4_per_second_50_per_minute_and_eviction() {
        let mut window = PaceWindow::new(SECOND_WINDOW, MINUTE_WINDOW);
        let base = Instant::now();

        // Permits 1..=4 succeed immediately at `base`.
        for _ in 0..MAX_REQUESTS_PER_SECOND {
            assert_eq!(window.try_acquire(base), Ok(()));
        }
        // 5th permit at base + 100ms must wait the remaining 900ms of the 1s window.
        assert_eq!(
            window.try_acquire(base + Duration::from_millis(100)),
            Err(Duration::from_millis(900))
        );
        // At base + 1s the 5th permit succeeds.
        assert_eq!(window.try_acquire(base + Duration::from_secs(1)), Ok(()));

        // Drive to 50 total permits by stepping synthetic time by exact returned waits;
        // verify no sliding 1s window ever holds more than 4 permits.
        let mut granted = vec![
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_secs(1),
        ];
        let mut elapsed = Duration::from_secs(1);
        while granted.len() < MAX_REQUESTS_PER_MINUTE {
            match window.try_acquire(base + elapsed) {
                Ok(()) => granted.push(elapsed),
                Err(wait) => {
                    assert!(wait > Duration::ZERO);
                    elapsed += wait;
                }
            }
        }
        assert_eq!(granted.len(), MAX_REQUESTS_PER_MINUTE);
        assert!(
            elapsed < MINUTE_WINDOW,
            "50 permits should finish inside 60s, took {elapsed:?}"
        );
        for (idx, &at) in granted.iter().enumerate() {
            let in_second = granted[..=idx]
                .iter()
                .filter(|&&prior| at.saturating_sub(prior) < SECOND_WINDOW)
                .count();
            assert!(
                in_second <= MAX_REQUESTS_PER_SECOND,
                "sliding 1s window held {in_second} permits at {at:?}"
            );
        }

        // 51st permit before base + 60s waits until base + 60s (first permit eviction).
        let before_eviction = base + Duration::from_secs(55);
        assert_eq!(
            window.try_acquire(before_eviction),
            Err(Duration::from_secs(5))
        );
        // At base + 60s, the four permits from `base` evict and the 51st succeeds.
        assert_eq!(window.try_acquire(base + MINUTE_WINDOW), Ok(()));
    }
}
