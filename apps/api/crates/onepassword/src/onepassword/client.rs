//! Read-only calls to the 1Password Users API v1 and Events API v3: OAuth 2.0 client-credentials
//! token issuance (`POST /v1/oauth/token`), paginated user listings
//! (`GET /v1/accounts/{account}/users`), and paginated 120-day audit event metadata
//! (`GET /v3/accounts/{account}/audit-events`).
//!
//! Client secrets and bearer access tokens stay in memory only: they are never stored, returned or
//! logged. Vault item contents and secrets are never requested, deserialized, or stored.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Datelike, NaiveDateTime, SecondsFormat, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    AUDIT_EVENTS_SCOPE, AuditEventsSummary, SourceError, USERS_SCOPE, User, UserEventMetadata,
    VaultState,
};
use crate::connector_contract::leavers;

/// Official 1Password regional HTTPS API origins and their region labels.
pub const REGION_ORIGINS: [(&str, &str); 4] = [
    ("https://api.1password.com", "1Password.com (US)"),
    ("https://api.1password.ca", "1Password.ca (CA)"),
    ("https://api.1password.eu", "1Password.eu (EU)"),
    ("https://api.ent.1password.com", "ent.1password.com (Enterprise)"),
];

/// OAuth 2.0 client-credentials token endpoint path.
const TOKEN_PATH: &str = "/v1/oauth/token";
/// Maximum page size documented by both 1Password Users API v1 and Events API v3.
pub(crate) const MAX_PAGE_SIZE: usize = 1000;
/// Audit event lookback window in days (per 1Password Events API v3 conventions).
pub const LOOKBACK_DAYS: i64 = 120;
/// Documented lifetime of a 1Password OAuth 2.0 access token, in seconds (15 minutes).
pub const TOKEN_LIFETIME_SECONDS: u32 = 900;

/// Returns the 1Password region label if `origin` matches one of the four official HTTPS origins.
pub fn region_label(origin: &Url) -> Option<&'static str> {
    let serialized = origin.origin().ascii_serialization();
    REGION_ORIGINS
        .iter()
        .find(|(allowed, _)| *allowed == serialized)
        .map(|(_, label)| *label)
}

/// Canonical base URL without trailing slash (for example `https://api.1password.com`).
pub fn canonical_base_url(origin: &Url) -> String {
    origin.origin().ascii_serialization()
}

/// Validates an operator-configured 1Password API base URL: must be one of the four official HTTPS
/// origins with no path, query, fragment, userinfo or explicit port.
pub fn parse_region_origin(value: &str) -> Option<(Url, &'static str)> {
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
    let label = region_label(&url)?;
    Some((url, label))
}

/// Validates a 1Password Account ID: exactly 26 uppercase ASCII alphanumeric characters (`A-Z0-9`).
pub fn valid_account_id(value: &str) -> bool {
    value.len() == 26
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

/// The OAuth 2.0 client secret held in memory only. Its value never prints.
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

/// A short-lived OAuth 2.0 bearer token (15-minute lifetime). Marked sensitive on the HTTP header
/// and redacted in `Debug`.
pub struct AccessToken {
    header: header::HeaderValue,
    granted_scopes: Option<BTreeSet<String>>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccessToken")
            .field("granted_scopes", &self.granted_scopes)
            .finish_non_exhaustive()
    }
}

impl AccessToken {
    fn from_response(raw: &str, scope: Option<&str>) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {trimmed}")).ok()?;
        header.set_sensitive(true);
        let granted_scopes = scope.and_then(|value| {
            let scopes: BTreeSet<String> = value
                .split_ascii_whitespace()
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect();
            (!scopes.is_empty()).then_some(scopes)
        });
        Some(Self {
            header,
            granted_scopes,
        })
    }

    /// Returns `Some(true)` / `Some(false)` when the token response explicitly listed granted
    /// scopes, or `None` when the token omitted `scope`.
    pub fn grants_scope(&self, scope: &str) -> Option<bool> {
        self.granted_scopes
            .as_ref()
            .map(|scopes| scopes.contains(scope))
    }

    /// The explicit space-separated scopes reported on the OAuth token response, if any.
    pub fn granted_scopes(&self) -> Option<&BTreeSet<String>> {
        self.granted_scopes.as_ref()
    }
}

/// Why obtaining an OAuth 2.0 access token failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// 1Password refused the client ID or secret (`401` or `400 unauthorized_client`/`invalid_client`).
    Refused,
    /// The token endpoint throttled the request beyond the retry budget or run deadline.
    RateLimited,
    /// Transient OAuth error, 5xx, network failure, timeout or unreadable token response.
    Unavailable,
}

/// One user listing as far as it was read: the deduplicated users and any error that stopped it.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// One 120-day audit event metadata read: per-user sign-in and MFA metadata and any error.
#[derive(Debug)]
pub struct AuditEventsListing {
    pub summary: AuditEventsSummary,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorBody {
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct ListUsersResponse {
    #[serde(default)]
    results: Option<Vec<RawUser>>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct RawUser {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    create_time: Option<DateTime<Utc>>,
}

/// Strictly narrowed audit event projection: omits `diff`, `vault_item`, vault item contents,
/// titles, concealed fields, and secrets so they are never deserialized or retained in memory.
#[derive(Deserialize)]
struct ListAuditEventsResponse {
    #[serde(default)]
    results: Option<Vec<RawAuditEvent>>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct RawAuditEvent {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    create_time: Option<DateTime<Utc>>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    actor: Option<RawEventActor>,
    #[serde(default)]
    targets: Option<Vec<RawEventTarget>>,
    #[serde(default)]
    outcome: Option<RawEventOutcome>,
}

#[derive(Deserialize)]
struct RawEventActor {
    #[serde(default, rename = "type")]
    _kind: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct RawEventTarget {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    sign_in: Option<RawSignInTarget>,
    #[serde(default)]
    user: Option<RawUserTarget>,
}

#[derive(Deserialize)]
struct RawSignInTarget {
    #[serde(default)]
    stage: Option<String>,
}

#[derive(Deserialize)]
struct RawUserTarget {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct RawEventOutcome {
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    _reason: Option<String>,
}

/// Parses an optional RFC 3339 timestamp; null, empty or unparseable strings yield `None`.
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

fn classify_token_bad_request(bytes: &[u8]) -> TokenFailure {
    let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) else {
        return TokenFailure::Unavailable;
    };
    if let Some(error) = body.error.as_deref()
        && matches!(
            error.trim().to_ascii_lowercase().as_str(),
            "unauthorized_client" | "invalid_client"
        )
    {
        return TokenFailure::Refused;
    }
    TokenFailure::Unavailable
}

fn error_text_lower(bytes: &[u8]) -> (Option<String>, String) {
    if let Ok(body) = serde_json::from_slice::<ApiErrorBody>(bytes) {
        let code = body.code.map(|c| c.trim().to_ascii_lowercase());
        let mut parts = Vec::new();
        if let Some(code) = &code {
            parts.push(code.as_str());
        }
        if let Some(message) = body.message.as_deref() {
            parts.push(message);
        }
        if let Some(error) = body.error.as_deref() {
            parts.push(error);
        }
        if let Some(desc) = body.error_description.as_deref() {
            parts.push(desc);
        }
        let joined = parts.join(" ").to_ascii_lowercase();
        return (code, joined);
    }
    (
        None,
        String::from_utf8_lossy(bytes).to_ascii_lowercase(),
    )
}

fn mentions_scim(text: &str) -> bool {
    text.contains("scim")
        || text.contains("automated provisioning")
        || text.contains("provisioning")
}

fn classify_users_forbidden(bytes: &[u8]) -> SourceError {
    let (_, text) = error_text_lower(bytes);
    if mentions_scim(&text) {
        SourceError::ScimUnsupported
    } else if text.contains("account_uuid_mismatch") {
        SourceError::AccountMismatch
    } else {
        SourceError::ScopeDenied
    }
}

fn classify_users_bad_request_or_unimplemented(bytes: &[u8]) -> SourceError {
    let (code, text) = error_text_lower(bytes);
    if matches!(
        code.as_deref(),
        Some("failed_precondition" | "unimplemented")
    ) || mentions_scim(&text)
        || text.contains("not supported")
    {
        SourceError::ScimUnsupported
    } else {
        SourceError::InvalidResponse
    }
}

fn classify_events_forbidden(bytes: &[u8]) -> SourceError {
    // Documented Events API v3 quirk: an expired access token can return 403 with an empty body.
    if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
        return SourceError::Authentication;
    }
    let (_, text) = error_text_lower(bytes);
    if text.contains("account_uuid_mismatch") {
        SourceError::AccountMismatch
    } else {
        SourceError::ScopeDenied
    }
}

/// Errors whose class must never be masked as `PaginationGap` when encountered on page > 1.
fn preserve_on_later_page(error: SourceError) -> bool {
    matches!(
        error,
        SourceError::Authentication
            | SourceError::ScopeDenied
            | SourceError::ScimUnsupported
            | SourceError::AccountMismatch
            | SourceError::RateLimited
    )
}

fn parse_vault_state(raw: Option<&str>) -> (VaultState, Option<String>) {
    match raw.map(str::trim) {
        Some("ACTIVE") => (VaultState::Active, None),
        Some("SUSPENDED") => (VaultState::Suspended, None),
        Some("") | None => (VaultState::Unknown, None),
        Some(other) => (VaultState::Unknown, Some(other.to_owned())),
    }
}

fn record_sign_in_event(
    bucket: &mut UserEventMetadata,
    create_time: Option<DateTime<Utc>>,
    mfa_success: bool,
    mfa_failure: bool,
) {
    bucket.sign_in_count = bucket.sign_in_count.checked_add(1).unwrap_or(u64::MAX);
    if let Some(ts) = create_time {
        bucket.last_sign_in_at = Some(bucket.last_sign_in_at.map_or(ts, |prev| prev.max(ts)));
    }
    if mfa_success {
        bucket.mfa_sign_in_count = bucket.mfa_sign_in_count.checked_add(1).unwrap_or(u64::MAX);
        if let Some(ts) = create_time {
            bucket.last_mfa_sign_in_at =
                Some(bucket.last_mfa_sign_in_at.map_or(ts, |prev| prev.max(ts)));
        }
    }
    if mfa_failure {
        bucket.failed_mfa_sign_in_count = bucket
            .failed_mfa_sign_in_count
            .checked_add(1)
            .unwrap_or(u64::MAX);
    }
}

fn record_mfa_event(
    bucket: &mut UserEventMetadata,
    action: &str,
    create_time: Option<DateTime<Utc>>,
) {
    bucket.mfa_event_count = bucket.mfa_event_count.checked_add(1).unwrap_or(u64::MAX);
    match create_time {
        Some(ts) => {
            if bucket.last_mfa_event_at.is_none_or(|prev| ts >= prev) {
                bucket.last_mfa_event_at = Some(ts);
                if !action.is_empty() {
                    bucket.last_mfa_event_action = Some(action.to_owned());
                }
            }
        }
        None => {
            if bucket.last_mfa_event_action.is_none() && !action.is_empty() {
                bucket.last_mfa_event_action = Some(action.to_owned());
            }
        }
    }
}

/// The 1Password REST API at one regional origin.
pub struct OnePassword {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for OnePassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OnePassword")
            .field("origin", &canonical_base_url(&self.origin))
            .finish_non_exhaustive()
    }
}

impl OnePassword {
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

    fn users_url(&self, account_id: &str, page_token: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(&format!("/v1/accounts/{account_id}/users"));
        url.set_query(None);
        {
            let mut pairs = url.query_pairs_mut();
            match page_token {
                Some(cursor) => {
                    pairs.append_pair("page_token", cursor);
                }
                None => {
                    let max_size = MAX_PAGE_SIZE.to_string();
                    pairs.append_pair("max_page_size", &max_size);
                }
            }
        }
        url
    }

    fn audit_events_url(
        &self,
        account_id: &str,
        window_from: DateTime<Utc>,
        end_time: DateTime<Utc>,
        page_token: Option<&str>,
    ) -> Url {
        let mut url = self.origin.clone();
        url.set_path(&format!("/v3/accounts/{account_id}/audit-events"));
        url.set_query(None);
        {
            let mut pairs = url.query_pairs_mut();
            match page_token {
                // Critical 1Password Events API v3 requirement: omit start_time/end_time when
                // page_token is supplied, otherwise 1Password returns 400 Bad Request.
                Some(cursor) => {
                    pairs.append_pair("page_token", cursor);
                }
                None => {
                    let start = window_from.to_rfc3339_opts(SecondsFormat::Secs, true);
                    let end = end_time.to_rfc3339_opts(SecondsFormat::Secs, true);
                    let max_size = MAX_PAGE_SIZE.to_string();
                    pairs.append_pair("start_time", &start);
                    pairs.append_pair("end_time", &end);
                    pairs.append_pair("max_page_size", &max_size);
                }
            }
        }
        url
    }

    /// Obtains a short-lived OAuth 2.0 bearer token via `POST /v1/oauth/token` using HTTP Basic
    /// authentication only (never duplicating client credentials in the request body).
    pub async fn token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, TokenFailure> {
        let encoded = STANDARD.encode(format!("{client_id}:{}", secret.0));
        let mut basic_header = header::HeaderValue::from_str(&format!("Basic {encoded}"))
            .map_err(|_| TokenFailure::Unavailable)?;
        basic_header.set_sensitive(true);
        let url = self.token_url();
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .post(url.clone())
                .header(header::AUTHORIZATION, basic_header.clone())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body("grant_type=client_credentials");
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
                    Err(_) if rate_limited => return Err(TokenFailure::RateLimited),
                    Ok(Err(_)) | Err(_) => return Err(TokenFailure::Unavailable),
                };
                let parsed: TokenResponse =
                    serde_json::from_slice(&bytes).map_err(|_| TokenFailure::Unavailable)?;
                return AccessToken::from_response(&parsed.access_token, parsed.scope.as_deref())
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

    async fn fetch_users_page(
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
                .header(header::AUTHORIZATION, token.header.clone());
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
                StatusCode::FORBIDDEN => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_users_forbidden(&bytes));
                }
                StatusCode::BAD_REQUEST | StatusCode::NOT_IMPLEMENTED => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_users_bad_request_or_unimplemented(&bytes));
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

    /// Lists every active and suspended user in `account_id` via Users API v1, deduplicating by
    /// immutable `id` (last occurrence wins).
    pub async fn users(
        &self,
        account_id: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<User> {
        if token.grants_scope(USERS_SCOPE) == Some(false) {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::ScopeDenied),
            };
        }
        let mut page_token: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut by_id: BTreeMap<String, User> = BTreeMap::new();
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let url = self.users_url(account_id, page_token.as_deref());
            let bytes = match self.fetch_users_page(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    let classified = if first || preserve_on_later_page(error) {
                        error
                    } else {
                        SourceError::PaginationGap
                    };
                    return Listing {
                        items: by_id.into_values().collect(),
                        error: Some(classified),
                    };
                }
            };

            let page: ListUsersResponse = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items: by_id.into_values().collect(),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            for raw in page.results.unwrap_or_default() {
                let Some(id) = raw
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                else {
                    return Listing {
                        items: by_id.into_values().collect(),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let Some(email) = raw
                    .email
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                else {
                    return Listing {
                        items: by_id.into_values().collect(),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let display_name = raw
                    .display_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned);
                let (state, raw_state) = parse_vault_state(raw.state.as_deref());
                by_id.insert(
                    id.clone(),
                    User {
                        id,
                        email,
                        display_name,
                        state,
                        raw_state,
                        create_time: raw.create_time,
                    },
                );
            }

            let next = page
                .next_page_token
                .as_deref()
                .map(str::trim)
                .filter(|cursor| !cursor.is_empty())
                .map(str::to_owned);
            match next {
                Some(cursor) => {
                    if !seen_cursors.insert(cursor.clone()) {
                        return Listing {
                            items: by_id.into_values().collect(),
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    page_token = Some(cursor);
                }
                None => {
                    return Listing {
                        items: by_id.into_values().collect(),
                        error: None,
                    };
                }
            }
        }
    }

    async fn fetch_events_page(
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
                .header(header::AUTHORIZATION, token.header.clone());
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
                StatusCode::FORBIDDEN => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_events_forbidden(&bytes));
                }
                StatusCode::BAD_REQUEST => return Err(SourceError::InvalidResponse),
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

    /// Reads 120-day audit events via Events API v3, stream-filtering ONLY sign-in and MFA
    /// metadata and discarding every vault item or secret-bearing event field immediately.
    pub async fn audit_events(
        &self,
        account_id: &str,
        token: &AccessToken,
        window_from: DateTime<Utc>,
        end_time: DateTime<Utc>,
        deadline: Instant,
    ) -> AuditEventsListing {
        if token.grants_scope(AUDIT_EVENTS_SCOPE) == Some(false) {
            return AuditEventsListing {
                summary: AuditEventsSummary::default(),
                error: Some(SourceError::ScopeDenied),
            };
        }
        let mut page_token: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut seen_event_ids = HashSet::new();
        let mut summary = AuditEventsSummary::default();
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let url = self.audit_events_url(
                account_id,
                window_from,
                end_time,
                page_token.as_deref(),
            );
            let bytes = match self.fetch_events_page(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    let classified = if first || preserve_on_later_page(error) {
                        error
                    } else {
                        SourceError::PaginationGap
                    };
                    return AuditEventsListing {
                        summary,
                        error: Some(classified),
                    };
                }
            };

            let page: ListAuditEventsResponse = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return AuditEventsListing {
                        summary,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            for event in page.results.unwrap_or_default() {
                let Some(event_id) = event
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                else {
                    return AuditEventsListing {
                        summary,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                if !seen_event_ids.insert(event_id.to_owned()) {
                    continue;
                }
                summary.events_scanned = summary.events_scanned.checked_add(1).unwrap_or(u64::MAX);

                let category = event.category.as_deref().map(str::trim).unwrap_or("");
                let action = event.action.as_deref().map(str::trim).unwrap_or("");
                let is_sign_in = category == "sign-in" || action == "sign-in.evaluate";
                let is_mfa = category == "mfa"
                    || action.starts_with("user.mfa.")
                    || action.starts_with("account.mfa.");

                if !is_sign_in && !is_mfa {
                    continue;
                }

                let actor_id = event
                    .actor
                    .as_ref()
                    .and_then(|actor| actor.id.as_deref())
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                let actor_email = event
                    .actor
                    .as_ref()
                    .and_then(|actor| actor.email.as_deref())
                    .map(leavers::normalize_email)
                    .filter(|value| !value.is_empty());

                if is_sign_in {
                    summary.sign_in_events_total = summary
                        .sign_in_events_total
                        .checked_add(1)
                        .unwrap_or(u64::MAX);
                    let is_mfa_stage = event.targets.as_deref().unwrap_or(&[]).iter().any(|t| {
                        t.sign_in
                            .as_ref()
                            .and_then(|s| s.stage.as_deref())
                            .map(str::trim)
                            == Some("mfa")
                    });
                    let outcome_result = event
                        .outcome
                        .as_ref()
                        .and_then(|o| o.result.as_deref())
                        .map(str::trim);
                    let mfa_success = is_mfa_stage && outcome_result == Some("success");
                    let mfa_failure =
                        is_mfa_stage && matches!(outcome_result, Some("failure" | "timeout"));

                    // Disjoint indexing: index by user_id when present, and by email ONLY when
                    // user_id is absent/empty so merging never double-counts.
                    if let Some(uid) = actor_id {
                        let bucket = summary.by_user_id.entry(uid.to_owned()).or_default();
                        record_sign_in_event(bucket, event.create_time, mfa_success, mfa_failure);
                    } else if let Some(email) = actor_email {
                        let bucket = summary.by_email.entry(email).or_default();
                        record_sign_in_event(bucket, event.create_time, mfa_success, mfa_failure);
                    }
                } else if is_mfa {
                    summary.mfa_events_total =
                        summary.mfa_events_total.checked_add(1).unwrap_or(u64::MAX);
                    if action == "account.mfa.disable" {
                        summary.account_mfa_disabled_events = summary
                            .account_mfa_disabled_events
                            .checked_add(1)
                            .unwrap_or(u64::MAX);
                    }
                    if action.starts_with("account.mfa.") {
                        continue;
                    }
                    // For user.mfa.* (and non-account MFA events), prefer target with type == "user"
                    // (covers admin modifying a user's MFA), falling back to actor.
                    let user_target = event.targets.as_deref().unwrap_or(&[]).iter().find(|t| {
                        t.kind.as_deref().map(str::trim) == Some("user")
                    });
                    let target_id = user_target
                        .and_then(|t| t.id.as_deref())
                        .map(str::trim)
                        .filter(|value| !value.is_empty());
                    let target_email = user_target
                        .and_then(|t| t.user.as_ref()?.email.as_deref())
                        .map(leavers::normalize_email)
                        .filter(|value| !value.is_empty());
                    let (resolved_id, resolved_email) =
                        if target_id.is_some() || target_email.is_some() {
                            (target_id, target_email)
                        } else {
                            (actor_id, actor_email)
                        };
                    if let Some(uid) = resolved_id {
                        let bucket = summary.by_user_id.entry(uid.to_owned()).or_default();
                        record_mfa_event(bucket, action, event.create_time);
                    } else if let Some(email) = resolved_email {
                        let bucket = summary.by_email.entry(email).or_default();
                        record_mfa_event(bucket, action, event.create_time);
                    }
                }
            }

            let next = page
                .next_page_token
                .as_deref()
                .map(str::trim)
                .filter(|cursor| !cursor.is_empty())
                .map(str::to_owned);
            match next {
                Some(cursor) => {
                    if !seen_cursors.insert(cursor.clone()) {
                        return AuditEventsListing {
                            summary,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    page_token = Some(cursor);
                }
                None => {
                    return AuditEventsListing {
                        summary,
                        error: None,
                    };
                }
            }
        }
    }
}
