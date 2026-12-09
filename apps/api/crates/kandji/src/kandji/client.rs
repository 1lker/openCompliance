//! Read-only calls to one Kandji (Iru Endpoint Management) tenant API:
//! `GET /api/v1/prism/device_information` and `GET /api/v1/prism/filevault`.
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`) so `Authorization: Bearer`
//! credentials never leak cross-origin. Never requests `/api/v1/devices/{id}/secrets/filevaultkey`
//! or any other recovery-key / bypass-code / recovery-password endpoint.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_connectors::secret_file;
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;
use url::Url;

use super::rules::{DeviceInfo, FileVaultRecord, SourceError};

/// Prism device information endpoint (`GET`).
/// Source: <https://docs.iru.com/openapi/iru-endpoint-openapi.json>
pub const DEVICE_INFORMATION_PATH: &str = "/api/v1/prism/device_information";

/// Prism FileVault status endpoint (`GET`).
/// Source: <https://docs.iru.com/openapi/iru-endpoint-openapi.json>
pub const FILEVAULT_PATH: &str = "/api/v1/prism/filevault";

/// Documented hard upper page limit for Kandji (Iru) Prism endpoints.
/// Source: <https://docs.iru.com/openapi/iru-endpoint-openapi.json>
pub const MAX_PAGE_LIMIT: usize = 300;

/// Stable sort field for paginated Prism reads.
pub const SORT_BY: &str = "device_id";

/// Kandji (Iru) API Bearer token held in memory only for one run; never prints and is wiped on
/// drop.
pub struct ApiToken(String);

impl fmt::Debug for ApiToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiToken(..)")
    }
}

impl Drop for ApiToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl ApiToken {
    /// Trims surrounding whitespace; returns `None` when empty or containing whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut formatted = format!("Bearer {trimmed}");
        if header::HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// One Prism paginated listing as far as it was read.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub expected_total: Option<usize>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct PrismPage<T> {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    total: Option<usize>,
    data: Vec<T>,
}

/// Deserializes an optional RFC 3339 timestamp, treating absent, `null`, and blank strings as
/// `None` and rejecting invalid strings or unexpected JSON types cleanly without panicking.
fn deserialize_optional_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(de::Error::custom)
}

#[derive(Deserialize)]
struct RawDeviceInfo {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default, rename = "device__name")]
    device_name: Option<String>,
    #[serde(default, rename = "device__family")]
    device_family: Option<String>,
    #[serde(default, rename = "device__user_email")]
    device_user_email: Option<String>,
    #[serde(default)]
    blueprint_id: Option<String>,
    #[serde(default)]
    blueprint_name: Option<String>,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default)]
    display_os_version: Option<String>,
    #[serde(default)]
    host_name: Option<String>,
    #[serde(default)]
    local_hostname: Option<String>,
    #[serde(default)]
    mdm_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_checkin: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_checkin_mdm: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_checkin_agent: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_collected_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawFileVault {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default, rename = "device__name")]
    device_name: Option<String>,
    #[serde(default, rename = "device__family")]
    device_family: Option<String>,
    #[serde(default, rename = "device__user_email")]
    device_user_email: Option<String>,
    #[serde(default)]
    blueprint_id: Option<String>,
    #[serde(default)]
    blueprint_name: Option<String>,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    status: Option<bool>,
    #[serde(default)]
    key_type: Option<String>,
    #[serde(default)]
    key_escrowed: Option<bool>,
    #[serde(default)]
    regeneration_needed: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_checkin: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_collected_at: Option<DateTime<Utc>>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawDeviceInfo {
    fn into_device_info(self) -> Result<DeviceInfo, SourceError> {
        let device_id = trimmed(self.device_id).ok_or(SourceError::InvalidResponse)?;
        let host_name = trimmed(self.host_name).or_else(|| trimmed(self.local_hostname));
        let os_version = trimmed(self.display_os_version).or_else(|| trimmed(self.os_version));
        Ok(DeviceInfo {
            device_id,
            name: trimmed(self.device_name),
            host_name,
            device_family: trimmed(self.device_family),
            user_email: trimmed(self.device_user_email),
            blueprint_id: trimmed(self.blueprint_id),
            blueprint_name: trimmed(self.blueprint_name),
            serial_number: trimmed(self.serial_number),
            os_version,
            mdm_enabled: self.mdm_enabled,
            last_checkin: self.last_checkin,
            last_checkin_mdm: self.last_checkin_mdm,
            last_checkin_agent: self.last_checkin_agent,
            last_collected_at: self.last_collected_at,
        })
    }
}

impl RawFileVault {
    fn into_filevault_record(self) -> Result<FileVaultRecord, SourceError> {
        let device_id = trimmed(self.device_id).ok_or(SourceError::InvalidResponse)?;
        Ok(FileVaultRecord {
            device_id,
            name: trimmed(self.device_name),
            device_family: trimmed(self.device_family),
            user_email: trimmed(self.device_user_email),
            blueprint_id: trimmed(self.blueprint_id),
            blueprint_name: trimmed(self.blueprint_name),
            serial_number: trimmed(self.serial_number),
            status: self.status,
            key_type: trimmed(self.key_type),
            key_escrowed: self.key_escrowed,
            regeneration_needed: self.regeneration_needed,
            last_checkin: self.last_checkin,
            last_collected_at: self.last_collected_at,
        })
    }
}

/// How long a `Retry-After` header asks to wait: delay-seconds or an HTTP-date (RFC 9110).
pub(crate) fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
}

/// Minimum integer treated as a Unix epoch timestamp rather than relative delta seconds
/// (September 2001). Prevents past/current-second epoch timestamps under clock skew from being
/// misread as multi-decade delays.
const UNIX_EPOCH_THRESHOLD: u64 = 1_000_000_000;

/// Parses a `Ratelimit-Reset` integer header, distinguishing Unix epoch seconds
/// (`value >= 1_000_000_000`) from relative delta seconds (`value < 1_000_000_000`).
pub(crate) fn ratelimit_reset(value: &str, now_unix: i64) -> Option<Duration> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed = trimmed.parse::<u64>().ok()?;
    let now_unix_u64 = u64::try_from(now_unix).unwrap_or(0);
    let seconds = if parsed >= UNIX_EPOCH_THRESHOLD {
        parsed.saturating_sub(now_unix_u64)
    } else {
        parsed
    };
    Some(Duration::from_secs(seconds))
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

/// Read-only HTTP client for one Kandji (Iru) tenant API origin.
pub struct Kandji {
    client: Client,
    origin: Url,
    page_limit: usize,
    backoff_unit: Duration,
}

impl fmt::Debug for Kandji {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Kandji")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Kandji {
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
            page_limit: MAX_PAGE_LIMIT,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_page_limit(mut self, page_limit: usize) -> Self {
        assert!(page_limit > 0 && page_limit <= MAX_PAGE_LIMIT);
        self.page_limit = page_limit;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn page_url(&self, path: &str, offset: usize) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        let limit_text = self.page_limit.to_string();
        let offset_text = offset.to_string();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("limit", &limit_text);
            query.append_pair("offset", &offset_text);
            query.append_pair("sort_by", SORT_BY);
        }
        url
    }

    /// One GET request against a Kandji Prism endpoint with bounded HTTP 429 retry honoring
    /// `Retry-After` and `Ratelimit-Reset` clamped to `deadline`. Redirects are never followed.
    async fn fetch_page(
        &self,
        url: Url,
        token: &ApiToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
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
            let auth_header = token.header_value()?;
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, auth_header);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .map_err(|_| {
                            if rate_limited {
                                SourceError::RateLimited
                            } else {
                                SourceError::Unavailable
                            }
                        })?
                        .map_err(|_| SourceError::Unavailable)?;
                    return Ok(bytes.to_vec());
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let now = Utc::now();
                    let wait = response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| retry_after(value, now))
                        .or_else(|| {
                            response
                                .headers()
                                .get("ratelimit-reset")
                                .and_then(|value| value.to_str().ok())
                                .and_then(|value| ratelimit_reset(value, now.timestamp()))
                        })
                        .filter(|wait| !wait.is_zero())
                        .unwrap_or_else(|| self.backoff_unit.saturating_mul(2u32.pow(retries)));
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

    async fn list_prism<Raw, Item>(
        &self,
        path: &str,
        token: &ApiToken,
        deadline: Instant,
        convert: impl Fn(Raw) -> Result<Item, SourceError>,
        device_id: impl Fn(&Item) -> &str,
    ) -> Listing<Item>
    where
        Raw: for<'de> Deserialize<'de>,
    {
        let mut offset: usize = 0;
        let mut items = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut expected_total: Option<usize> = None;

        loop {
            let url = self.page_url(path, offset);
            let bytes = match self.fetch_page(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    let classified = match error {
                        SourceError::Authentication
                        | SourceError::PermissionDenied
                        | SourceError::RateLimited => error,
                        other if offset == 0 => other,
                        _ => SourceError::PaginationGap,
                    };
                    return Listing {
                        items,
                        expected_total,
                        error: Some(classified),
                    };
                }
            };

            let page: PrismPage<Raw> = match serde_json::from_slice(&bytes) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Listing {
                        items,
                        expected_total,
                        error: Some(if offset == 0 {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            if let Some(total) = page.total {
                expected_total = Some(expected_total.map_or(total, |prev| prev.max(total)));
            }

            let page_len = page.data.len();
            let mut added = 0usize;
            for raw in page.data {
                match convert(raw) {
                    Ok(item) => {
                        if seen_ids.insert(device_id(&item).to_owned()) {
                            added += 1;
                            items.push(item);
                        }
                    }
                    Err(error) => {
                        return Listing {
                            items,
                            expected_total,
                            error: Some(if offset == 0 {
                                error
                            } else {
                                SourceError::PaginationGap
                            }),
                        };
                    }
                }
            }

            // Short-page termination MUST run before the `added == 0` loop guard so a tenant whose
            // device count is an exact multiple of the effective page limit stops cleanly on the
            // empty trailing page rather than triggering a false PaginationGap.
            let effective_limit = page
                .limit
                .filter(|&limit| limit > 0)
                .map_or(self.page_limit, |limit| limit.min(self.page_limit));
            if page_len < effective_limit {
                let error = expected_total
                    .is_some_and(|total| seen_ids.len() < total)
                    .then_some(SourceError::PaginationGap);
                return Listing {
                    items,
                    expected_total,
                    error,
                };
            }

            if added == 0 {
                return Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::PaginationGap),
                };
            }

            let Some(next_offset) = offset.checked_add(page_len) else {
                return Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::PaginationGap),
                };
            };
            offset = next_offset;
        }
    }

    /// Reads every page of `GET /api/v1/prism/device_information`.
    pub async fn list_device_information(
        &self,
        token: &ApiToken,
        deadline: Instant,
    ) -> Listing<DeviceInfo> {
        self.list_prism(
            DEVICE_INFORMATION_PATH,
            token,
            deadline,
            RawDeviceInfo::into_device_info,
            |item| item.device_id.as_str(),
        )
        .await
    }

    /// Reads every page of `GET /api/v1/prism/filevault`.
    pub async fn list_filevault(
        &self,
        token: &ApiToken,
        deadline: Instant,
    ) -> Listing<FileVaultRecord> {
        self.list_prism(
            FILEVAULT_PATH,
            token,
            deadline,
            RawFileVault::into_filevault_record,
            |item| item.device_id.as_str(),
        )
        .await
    }
}
