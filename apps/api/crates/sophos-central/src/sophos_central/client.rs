//! Read-only calls to the Sophos Central API:
//! - `POST https://id.sophos.com/api/v2/oauth2/token` (OAuth2 `client_credentials`, `scope=token`)
//! - `GET https://api.central.sophos.com/whoami/v1` (discovers tenant ID and regional `dataRegion`)
//! - `GET <dataRegion>/endpoint/v1/endpoints?pageSize=500&pageTotal=true` (with `X-Tenant-ID`, paginated via `pageFromKey`)
//!
//! Client secrets and bearer access tokens stay in memory only: redacted in `Debug`, marked
//! sensitive on HTTP headers, and wiped on drop. No PII (`associatedPerson`, IP/MAC lists) is
//! retained at the wire boundary.

use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Datelike, Utc};
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Deserializer};
use tokio::time::Instant;
use url::{Host, Url};

use super::rules::{Endpoint, SourceError};
use crate::{
    http_support::{
        BACKOFF_DOUBLINGS, BACKOFF_UNIT, BodyReadError, MAX_PAGES, MAX_RESPONSE_BODY_BYTES,
        REQUEST_TIMEOUT, RedactedHeaderToken, backoff_delay, build_hardened_client,
        rate_limit_wait, read_bounded_body, read_error_body,
    },
    secret_file,
};

/// Official Sophos Central OAuth2 token origin.
/// Source: <https://developer.sophos.com/getting-started-tenant/>
pub(crate) const AUTH_ORIGIN: &str = "https://id.sophos.com";
/// Official Sophos Central global API origin (`/whoami/v1`).
/// Source: <https://developer.sophos.com/getting-started-tenant/>
pub(crate) const GLOBAL_ORIGIN: &str = "https://api.central.sophos.com";

const TOKEN_PATH: &str = "/api/v2/oauth2/token";
const WHOAMI_PATH: &str = "/whoami/v1";
const ENDPOINTS_PATH: &str = "/endpoint/v1/endpoints";

/// Maximum page size (`pages.maxSize`) documented by Sophos Central's Endpoint API v1.
/// Source: <https://developer.sophos.com/docs/endpoint-v1/1/routes/endpoints/get>
pub(crate) const MAX_PAGE_SIZE: usize = 500;

const MAX_DNS_LABEL_LEN: usize = 63;

fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=MAX_DNS_LABEL_LEN).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// Canonical origin without trailing slash (for example `https://api-us03.central.sophos.com`).
pub fn canonical_origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Validates an official Sophos Central regional data host (`https://api-<region>.central.sophos.com`)
/// and returns its canonical URL and region label (`us03`, `eu01`, etc.).
pub(crate) fn parse_official_data_region(value: &str) -> Option<(Url, String)> {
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
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let lower = domain.to_ascii_lowercase();
    let prefix = lower.strip_suffix(".central.sophos.com")?;
    let region = prefix.strip_prefix("api-")?;
    if !valid_dns_label(region) {
        return None;
    }
    let canonical = Url::parse(&format!("https://{lower}")).ok()?;
    Some((canonical, region.to_owned()))
}

fn origin_matches(candidate: &Url, allowed: &Url) -> bool {
    candidate.scheme() == allowed.scheme()
        && candidate.username().is_empty()
        && candidate.password().is_none()
        && candidate.host() == allowed.host()
        && candidate.port_or_known_default() == allowed.port_or_known_default()
        && matches!(candidate.path(), "" | "/")
        && candidate.query().is_none()
        && candidate.fragment().is_none()
}

/// The OAuth2 client secret held in memory only; wiped on drop and never printed.
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl Drop for ClientSecret {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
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

/// Short-lived OAuth2 bearer access token (`Bearer <token>`), redacted in `Debug`, marked
/// sensitive on HTTP headers, and wiped on drop.
pub struct AccessToken(RedactedHeaderToken);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    fn from_bearer(raw: &str) -> Option<Self> {
        RedactedHeaderToken::with_scheme("Bearer", raw).map(Self)
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        self.0.header_value().ok_or(SourceError::Authentication)
    }
}

/// Why obtaining an OAuth2 access token failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// Sophos Identity refused the client ID or secret (invalid, expired, or removed).
    Refused,
    /// Sophos Identity refused the requested scope or role.
    ScopeDenied,
    /// Sophos Identity throttled token issuance beyond the retry budget or run deadline.
    RateLimited,
    /// Transient OAuth error, 5xx, network failure, timeout, or unreadable token response.
    Unavailable,
    /// Token response body exceeded the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Tenant identity and regional data host returned by `GET /whoami/v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Whoami {
    pub tenant_id: String,
    pub data_region_url: Url,
    pub data_region_label: String,
}

/// One Sophos Central endpoints listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub items: Vec<Endpoint>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawApiHosts {
    #[serde(default)]
    data_region: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawWhoami {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    id_type: Option<String>,
    #[serde(default)]
    api_hosts: Option<RawApiHosts>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPages {
    #[serde(default)]
    current: Option<usize>,
    #[serde(default)]
    total: Option<usize>,
    #[serde(default)]
    items: Option<usize>,
    #[serde(default)]
    max_size: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_cursor")]
    next_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOs {
    #[serde(default)]
    is_server: Option<bool>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawHealthPart {
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct RawHealth {
    #[serde(default)]
    overall: Option<String>,
    #[serde(default)]
    threats: Option<RawHealthPart>,
    #[serde(default)]
    services: Option<RawHealthPart>,
}

/// Strictly allowlisted endpoint wire struct. Personal/network fields such as `associatedPerson`,
/// `ipv4Addresses`, `ipv6Addresses`, and `macAddresses` are never deserialized.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEndpoint {
    id: String,
    #[serde(default, rename = "type")]
    endpoint_type: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    os: Option<RawOs>,
    #[serde(default)]
    health: Option<RawHealth>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    last_seen_at: Option<DateTime<Utc>>,
    #[serde(default)]
    tamper_protection_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct EndpointsEnvelope {
    #[serde(default)]
    items: Option<Vec<RawEndpoint>>,
    #[serde(default)]
    pages: Option<RawPages>,
}

fn deserialize_cursor<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }))
}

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
            .filter(|dt| dt.year() > 1)
    }))
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn page_error(error: SourceError, first: bool) -> SourceError {
    if first
        || matches!(
            error,
            SourceError::Authentication
                | SourceError::RoleDenied
                | SourceError::RateLimited
                | SourceError::ResponseTooLarge
        )
    {
        error
    } else {
        SourceError::PaginationGap
    }
}

fn classify_token_bad_request(bytes: &[u8]) -> TokenFailure {
    let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) else {
        return TokenFailure::Unavailable;
    };
    let error_code = body
        .error
        .as_deref()
        .or(body.error_code.as_deref())
        .map(str::to_ascii_lowercase);
    if let Some(code) = error_code.as_deref() {
        if matches!(code, "temporarily_unavailable" | "server_error") {
            return TokenFailure::Unavailable;
        }
        if matches!(
            code,
            "invalid_client" | "unauthorized_client" | "access_denied"
        ) {
            return TokenFailure::Refused;
        }
        if code == "invalid_scope" {
            return TokenFailure::ScopeDenied;
        }
    }
    if body
        .message
        .as_deref()
        .is_some_and(|msg| msg.to_ascii_lowercase().contains("scope"))
    {
        return TokenFailure::ScopeDenied;
    }
    TokenFailure::Unavailable
}

fn classify_token_forbidden(bytes: &[u8]) -> TokenFailure {
    if let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) {
        let mentions_scope = body
            .error
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("invalid_scope"))
            || body.message.as_deref().is_some_and(|s| {
                s.to_ascii_lowercase().contains("scope") || s.to_ascii_lowercase().contains("role")
            });
        if mentions_scope {
            return TokenFailure::ScopeDenied;
        }
    }
    TokenFailure::Refused
}

/// Read-only Sophos Central REST API client.
pub struct SophosCentral {
    client: Client,
    auth_origin: Url,
    global_origin: Url,
    fixture_data_origin: Option<Url>,
    backoff_unit: Duration,
}

impl fmt::Debug for SophosCentral {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SophosCentral")
            .field("auth_origin", &canonical_origin(&self.auth_origin))
            .field("global_origin", &canonical_origin(&self.global_origin))
            .finish_non_exhaustive()
    }
}

impl SophosCentral {
    /// Production client targeting Sophos Identity (`https://id.sophos.com`) and Sophos Central
    /// global (`https://api.central.sophos.com`), accepting official `https://api-*.central.sophos.com`
    /// regional endpoints returned by `/whoami/v1`.
    pub fn production() -> Result<Self, SourceError> {
        let auth_origin = Url::parse(AUTH_ORIGIN).map_err(|_| SourceError::Unavailable)?;
        let global_origin = Url::parse(GLOBAL_ORIGIN).map_err(|_| SourceError::Unavailable)?;
        let client =
            build_hardened_client(true, REQUEST_TIMEOUT).map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            auth_origin,
            global_origin,
            fixture_data_origin: None,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(origin: Url) -> Result<Self, SourceError> {
        let https_only = origin.scheme() == "https";
        let client = build_hardened_client(https_only, REQUEST_TIMEOUT)
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            auth_origin: origin.clone(),
            global_origin: origin.clone(),
            fixture_data_origin: Some(origin),
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn wait_for_retry(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        rate_limit_wait(headers, Utc::now())
            .unwrap_or_else(|| backoff_delay(self.backoff_unit, retries))
    }

    fn url_for(origin: &Url, path: &str) -> Url {
        let mut url = origin.clone();
        url.set_path(path);
        url.set_query(None);
        url
    }

    fn validate_data_region(&self, raw: &str) -> Option<(Url, String)> {
        if let Some(fixture_origin) = &self.fixture_data_origin {
            let parsed = Url::parse(raw.trim()).ok()?;
            if origin_matches(&parsed, fixture_origin) {
                return Some((
                    Url::parse(&canonical_origin(&parsed)).ok()?,
                    canonical_origin(&parsed),
                ));
            }
        }
        parse_official_data_region(raw)
    }

    /// Obtains an OAuth2 bearer access token via `POST /api/v2/oauth2/token`.
    pub async fn token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, TokenFailure> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", secret.0.as_str()),
                ("scope", "token"),
            ])
            .finish();
        let url = Self::url_for(&self.auth_origin, TOKEN_PATH);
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
                let bytes =
                    match read_bounded_body(response, deadline, MAX_RESPONSE_BODY_BYTES).await {
                        Ok(bytes) => bytes,
                        Err(BodyReadError::TooLarge) => return Err(TokenFailure::ResponseTooLarge),
                        Err(BodyReadError::TimedOut) if rate_limited => {
                            return Err(TokenFailure::RateLimited);
                        }
                        Err(BodyReadError::TimedOut | BodyReadError::Transport) => {
                            return Err(TokenFailure::Unavailable);
                        }
                    };
                let parsed: TokenResponse =
                    serde_json::from_slice(&bytes).map_err(|_| TokenFailure::Unavailable)?;
                return AccessToken::from_bearer(&parsed.access_token)
                    .ok_or(TokenFailure::Unavailable);
            }
            match status {
                StatusCode::UNAUTHORIZED => return Err(TokenFailure::Refused),
                StatusCode::BAD_REQUEST => {
                    let bytes = read_error_body(response, Some(deadline), None)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    return Err(classify_token_bad_request(&bytes));
                }
                StatusCode::FORBIDDEN => {
                    let bytes = read_error_body(response, Some(deadline), None)
                        .await
                        .ok()
                        .flatten()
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

    async fn fetch_get(
        &self,
        url: Url,
        token: &AccessToken,
        tenant_id: Option<&str>,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let auth_header = token.header_value()?;
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let mut request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, auth_header.clone());
            if let Some(tenant_id) = tenant_id {
                request = request.header("X-Tenant-ID", tenant_id);
            }
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return match read_bounded_body(response, deadline, MAX_RESPONSE_BODY_BYTES)
                        .await
                    {
                        Ok(bytes) => Ok(bytes),
                        Err(BodyReadError::TooLarge) => Err(SourceError::ResponseTooLarge),
                        Err(BodyReadError::TimedOut) if rate_limited => {
                            Err(SourceError::RateLimited)
                        }
                        Err(BodyReadError::TimedOut | BodyReadError::Transport) => {
                            Err(SourceError::Unavailable)
                        }
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::RoleDenied),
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

    /// Reads tenant identity and regional `dataRegion` host from `GET /whoami/v1`.
    pub async fn whoami(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Whoami, SourceError> {
        let url = Self::url_for(&self.global_origin, WHOAMI_PATH);
        let bytes = self.fetch_get(url, token, None, deadline).await?;
        let parsed: RawWhoami =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let Some(tenant_id) = clean_opt(parsed.id) else {
            return Err(SourceError::InvalidResponse);
        };
        let Some(id_type) = clean_opt(parsed.id_type) else {
            return Err(SourceError::InvalidResponse);
        };
        if !id_type.eq_ignore_ascii_case("tenant") {
            return Err(SourceError::RoleDenied);
        }
        let Some(raw_region) = parsed
            .api_hosts
            .and_then(|hosts| clean_opt(hosts.data_region))
        else {
            return Err(SourceError::InvalidResponse);
        };
        let Some((data_region_url, data_region_label)) = self.validate_data_region(&raw_region)
        else {
            return Err(SourceError::InvalidResponse);
        };
        Ok(Whoami {
            tenant_id,
            data_region_url,
            data_region_label,
        })
    }

    fn endpoints_url(data_region: &Url, page_from_key: Option<&str>) -> Url {
        let mut url = Self::url_for(data_region, ENDPOINTS_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            let page_size = MAX_PAGE_SIZE.to_string();
            pairs.append_pair("pageSize", &page_size);
            match page_from_key {
                Some(cursor) => {
                    pairs.append_pair("pageFromKey", cursor);
                }
                None => {
                    pairs.append_pair("pageTotal", "true");
                }
            }
        }
        url
    }

    /// Lists every endpoint in the tenant via `GET /endpoint/v1/endpoints?pageSize=500&pageTotal=true`
    /// on the first page, following `pages.nextKey` with `pageFromKey` until absent.
    pub async fn endpoints(
        &self,
        whoami: &Whoami,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing {
        let mut page_from_key: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut seen_ids = HashSet::new();
        let mut items = Vec::new();
        let mut expected_total_items: Option<usize> = None;
        let mut expected_total_pages: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let url = Self::endpoints_url(&whoami.data_region_url, page_from_key.as_deref());
            let bytes = match self
                .fetch_get(url, token, Some(&whoami.tenant_id), deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(page_error(error, first)),
                    };
                }
            };

            let page: EndpointsEnvelope = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
            };
            let Some(raw_items) = page.items else {
                return Listing {
                    items,
                    error: Some(page_error(SourceError::InvalidResponse, first)),
                };
            };
            let Some(pages) = page.pages else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };

            let page_len = raw_items.len();
            for raw in raw_items {
                let id = raw.id.trim().to_owned();
                if id.is_empty() {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
                seen_ids.insert(id.clone());
                let (os_is_server, os_platform, os_name) = match raw.os {
                    Some(os) => (os.is_server, clean_opt(os.platform), clean_opt(os.name)),
                    None => (None, None, None),
                };
                let (health_overall, threats_status, services_status) = match raw.health {
                    Some(health) => (
                        clean_opt(health.overall),
                        health.threats.and_then(|part| clean_opt(part.status)),
                        health.services.and_then(|part| clean_opt(part.status)),
                    ),
                    None => (None, None, None),
                };
                items.push(Endpoint {
                    id,
                    endpoint_type: clean_opt(raw.endpoint_type),
                    hostname: clean_opt(raw.hostname),
                    serial_number: clean_opt(raw.serial_number),
                    os_is_server,
                    os_platform,
                    os_name,
                    health_overall,
                    threats_status,
                    services_status,
                    last_seen_at: raw.last_seen_at,
                    tamper_protection_enabled: raw.tamper_protection_enabled,
                });
            }

            if let Some(total_items) = pages.items {
                expected_total_items = Some(total_items);
            }
            if let Some(total_pages) = pages.total {
                expected_total_pages = Some(total_pages);
            }

            if let Some(next_key) = pages.next_key {
                if page_number >= MAX_PAGES || !seen_cursors.insert(next_key.clone()) {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                page_from_key = Some(next_key);
                continue;
            }

            let effective_limit = pages
                .max_size
                .filter(|&limit| limit > 0)
                .map_or(MAX_PAGE_SIZE, |limit| limit.min(MAX_PAGE_SIZE));
            let truncated_by_items =
                expected_total_items.is_some_and(|total| seen_ids.len() < total);
            let truncated_by_pages = expected_total_pages
                .is_some_and(|total_pages| pages.current.is_some_and(|curr| curr < total_pages));
            let truncated_by_full_page = expected_total_items.is_none()
                && expected_total_pages.is_none()
                && page_len >= effective_limit;
            if truncated_by_items || truncated_by_pages || truncated_by_full_page {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            return Listing { items, error: None };
        }
    }
}
