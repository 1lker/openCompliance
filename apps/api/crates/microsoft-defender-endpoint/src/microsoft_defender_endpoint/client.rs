//! Read-only Microsoft Defender for Endpoint REST API client (`GET /api/machines`).
//! Pages using `$top` (up to Microsoft's documented 10,000 maximum) and `$skip`, also follows
//! same-origin `@odata.nextLink` if returned, rejects cross-origin or repeated next links,
//! honours `Retry-After` and bounded exponential backoff on HTTP 429, and never stores, returns,
//! or logs bearer tokens.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::{
    auth::{self, AccessToken, AuthError, Credentials},
    rules::{Machine, SourceError},
};

/// The production Microsoft Defender for Endpoint API origin.
pub const API_ORIGIN: &str = "https://api.security.microsoft.com";
/// Maximum `$top` page size documented by Microsoft's Defender "List machines" reference
/// (<https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines>;
/// rate limit: 100 calls/min and 1,500 calls/hr).
pub const PAGE_SIZE: usize = 10_000;

/// One listing as far as it was read: collected machines plus any error that stopped it early.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Parses an HTTP `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date
/// (IMF-fixdate, asctime, or obsolete RFC 850). A date already in the past returns zero.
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

#[derive(Deserialize)]
struct MachinesPage {
    value: Vec<RawMachine>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMachine {
    id: String,
    #[serde(default)]
    computer_dns_name: Option<String>,
    #[serde(default)]
    aad_device_id: Option<String>,
    #[serde(default)]
    os_platform: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    onboarding_status: Option<String>,
    #[serde(default)]
    health_status: Option<String>,
    #[serde(default)]
    last_seen: Option<String>,
}

fn parse_timestamp(value: Option<String>) -> Option<DateTime<Utc>> {
    let raw = value?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|parsed| parsed.with_timezone(&Utc))
}

fn error_text(bytes: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return String::from_utf8_lossy(bytes).to_ascii_lowercase();
    };
    let mut parts = Vec::new();
    for path in [
        value.pointer("/error/code"),
        value.pointer("/error/message"),
        value.get("code"),
        value.get("message"),
        value.get("error"),
        value.get("error_description"),
    ] {
        if let Some(text) = path.and_then(serde_json::Value::as_str) {
            parts.push(text.to_ascii_lowercase());
        }
    }
    parts.join(" ")
}

fn is_wrong_audience(text: &str) -> bool {
    text.contains("invalidaudience")
        || text.contains("wrong audience")
        || text.contains("invalid audience")
        || text.contains("token audience")
        || text.contains("audience")
        || text.contains("resource mismatch")
}

fn is_missing_role(text: &str) -> bool {
    text.contains("missingrole")
        || text.contains("missing role")
        || text.contains("machine.read.all")
        || text.contains("insufficient role")
        || text.contains("lacks role")
        || text.contains("missing application role")
}

fn classify_unauthorized(bytes: &[u8]) -> SourceError {
    let text = error_text(bytes);
    if is_wrong_audience(&text) {
        SourceError::WrongAudience
    } else if is_missing_role(&text) {
        SourceError::PermissionDenied
    } else {
        SourceError::Unauthorized
    }
}

fn classify_forbidden(bytes: &[u8]) -> SourceError {
    let text = error_text(bytes);
    if is_wrong_audience(&text) {
        SourceError::WrongAudience
    } else {
        SourceError::PermissionDenied
    }
}

/// Validates and normalizes an OData `@odata.nextLink` against `api_origin` and the set of
/// already-visited page URLs. Strips any `#fragment` before cycle detection so `#1`/`#2`
/// fragments cannot bypass loop rejection, and rejects cross-origin, different-port, HTTP
/// downgrade, relative, or userinfo-bearing URLs.
pub(crate) fn resolve_next_link(
    api_origin: &Url,
    seen: &mut BTreeSet<String>,
    raw: &str,
) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut next_url = Url::parse(trimmed).ok()?;
    if next_url.origin() != api_origin.origin()
        || !next_url.username().is_empty()
        || next_url.password().is_some()
    {
        return None;
    }
    next_url.set_fragment(None);
    seen.insert(next_url.to_string()).then_some(next_url)
}

/// Client for Microsoft Entra token acquisition and Microsoft Defender for Endpoint reads.
pub struct DefenderClient {
    client: Client,
    login_origin: Url,
    api_origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for DefenderClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DefenderClient")
            .field("login_origin", &self.login_origin.as_str())
            .field("api_origin", &self.api_origin.as_str())
            .finish_non_exhaustive()
    }
}

impl DefenderClient {
    pub fn new(login_origin: Url, api_origin: Url) -> Result<Self, SourceError> {
        let https_only = login_origin.scheme() == "https" && api_origin.scheme() == "https";
        let client = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            login_origin,
            api_origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// Overrides the exponential backoff base unit for synthetic HTTP tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Acquires a fresh bearer token scoped to `https://api.securitycenter.microsoft.com/.default`.
    pub async fn token(
        &self,
        tenant_id: &str,
        credentials: &Credentials,
        deadline: Instant,
    ) -> Result<AccessToken, AuthError> {
        auth::acquire_token(
            &self.client,
            &self.login_origin,
            tenant_id,
            credentials,
            self.backoff_unit,
            deadline,
        )
        .await
    }

    async fn fetch(
        &self,
        url: &Url,
        token: &AccessToken,
        first: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.header_value());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                rate_limited = true;
                if retries > BACKOFF_DOUBLINGS {
                    return Err(SourceError::RateLimited);
                }
                let named = response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| retry_after(value, Utc::now()))
                    .filter(|wait| !wait.is_zero());
                let wait = named.unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries));
                if wait >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(SourceError::RateLimited);
                }
                tokio::time::sleep(wait).await;
                retries += 1;
                continue;
            }
            let bytes = match tokio::time::timeout_at(deadline, response.bytes()).await {
                Ok(Ok(bytes)) => bytes.to_vec(),
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match status {
                StatusCode::OK => return Ok(bytes),
                StatusCode::NOT_FOUND if first => return Err(SourceError::NoMachinesInRetention),
                StatusCode::NOT_FOUND => return Err(SourceError::PaginationGap),
                StatusCode::UNAUTHORIZED => return Err(classify_unauthorized(&bytes)),
                StatusCode::FORBIDDEN => return Err(classify_forbidden(&bytes)),
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    fn machines_page_url(&self, skip: usize) -> Url {
        let mut url = self.api_origin.clone();
        url.set_path("/api/machines");
        if skip == 0 {
            url.set_query(Some(&format!("$top={PAGE_SIZE}")));
        } else {
            url.set_query(Some(&format!("$top={PAGE_SIZE}&$skip={skip}")));
        }
        url.set_fragment(None);
        url
    }

    /// Lists every machine in the tenant from `GET /api/machines?$top=10000` using `$skip` in
    /// steps of [`PAGE_SIZE`] (and following same-origin `@odata.nextLink` if a response carries
    /// one).
    ///
    /// - A listing is complete only when the last page read has fewer than [`PAGE_SIZE`] items
    ///   and carries no `@odata.nextLink`.
    /// - Page-1 HTTP 404 returns `SourceError::NoMachinesInRetention` with an empty list.
    /// - A full page whose next page cannot be read, page-2+ HTTP 404, or any cross-origin,
    ///   malformed, or repeated `@odata.nextLink` returns `SourceError::PaginationGap`.
    pub async fn machines(&self, token: &AccessToken, deadline: Instant) -> Listing<Machine> {
        let mut url = self.machines_page_url(0);
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut page_index = 0usize;
        let mut skip = 0usize;
        let mut followed_next_link = false;

        loop {
            let first = page_index == 0;
            let error = match self.fetch(&url, token, first, deadline).await {
                Ok(bytes) => match serde_json::from_slice::<MachinesPage>(&bytes) {
                    Ok(page) => {
                        if page.value.iter().any(|raw| raw.id.trim().is_empty()) {
                            return Listing {
                                items,
                                error: Some(if first {
                                    SourceError::InvalidResponse
                                } else {
                                    SourceError::PaginationGap
                                }),
                            };
                        }
                        let page_len = page.value.len();
                        items.extend(page.value.into_iter().map(|raw| Machine {
                            id: raw.id,
                            computer_dns_name: raw.computer_dns_name,
                            aad_device_id: raw.aad_device_id,
                            os_platform: raw.os_platform,
                            version: raw.version,
                            onboarding_status: raw.onboarding_status,
                            health_status: raw.health_status,
                            last_seen: parse_timestamp(raw.last_seen),
                        }));
                        match page.next_link {
                            Some(serde_json::Value::String(next)) => {
                                if let Some(next_url) =
                                    resolve_next_link(&self.api_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    followed_next_link = true;
                                    page_index += 1;
                                    continue;
                                }
                                SourceError::PaginationGap
                            }
                            None | Some(serde_json::Value::Null) => {
                                if page_len < PAGE_SIZE {
                                    return Listing { items, error: None };
                                }
                                if followed_next_link || page_len > PAGE_SIZE {
                                    SourceError::PaginationGap
                                } else if let Some(next_skip) = skip.checked_add(page_len) {
                                    let next_url = self.machines_page_url(next_skip);
                                    if seen.insert(next_url.to_string()) {
                                        skip = next_skip;
                                        url = next_url;
                                        page_index += 1;
                                        continue;
                                    }
                                    SourceError::PaginationGap
                                } else {
                                    SourceError::PaginationGap
                                }
                            }
                            Some(_) => SourceError::PaginationGap,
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
}
