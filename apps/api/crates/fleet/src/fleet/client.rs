//! Read-only calls to one Fleet server: `GET /api/v1/fleet/hosts`, page by page.
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`) so `Authorization: Bearer`
//! credentials never leak cross-origin. Never requests disk encryption keys, recovery lock
//! passwords, or any other secret endpoint.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, Utc};
use open_compliance_connectors::http_support::build_server_client;
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;
use url::Url;

use super::rules::{Host, SourceError};

/// List hosts endpoint (`GET`).
/// Source: <https://fleetdm.com/docs/rest-api/rest-api#list-hosts>
pub(crate) const HOSTS_PATH: &str = "/api/v1/fleet/hosts";

/// Hosts read per page.
pub const PAGE_SIZE: usize = 250;

/// Fleet API Bearer token held in memory only for one run; never prints and is wiped on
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

/// The host listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub hosts: Vec<Host>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct Meta {
    #[serde(default)]
    has_next_results: Option<bool>,
}

#[derive(Deserialize)]
struct HostsPage {
    hosts: Vec<RawHost>,
    #[serde(default)]
    meta: Option<Meta>,
}

/// Deserializes an optional RFC 3339 timestamp. Absent, `null`, blank, and Go's zero time
/// (`0001-01-01T00:00:00Z`, which Fleet sends for a host it never saw) are `None`.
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
    let parsed = DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(de::Error::custom)?;
    Ok((parsed.year() > 1970).then_some(parsed))
}

#[derive(Deserialize)]
struct RawHost {
    id: u64,
    #[serde(default)]
    hardware_serial: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    computer_name: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    /// Fleet 4 names the team `team_id` / `team_name`; Fleet 5 renamed teams to fleets.
    #[serde(default)]
    team_id: Option<u64>,
    #[serde(default)]
    team_name: Option<String>,
    #[serde(default)]
    fleet_id: Option<u64>,
    #[serde(default)]
    fleet_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    seen_time: Option<DateTime<Utc>>,
    #[serde(default)]
    disk_encryption_enabled: Option<bool>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawHost {
    fn into_host(self) -> Host {
        let hostname = trimmed(self.hostname);
        Host {
            id: self.id,
            hardware_serial: trimmed(self.hardware_serial),
            name: trimmed(self.display_name)
                .or_else(|| trimmed(self.computer_name))
                .or_else(|| hostname.clone()),
            hostname,
            platform: trimmed(self.platform),
            os_version: trimmed(self.os_version),
            team_id: self.team_id.or(self.fleet_id),
            team_name: trimmed(self.team_name).or_else(|| trimmed(self.fleet_name)),
            seen_time: self.seen_time,
            disk_encryption_enabled: self.disk_encryption_enabled,
        }
    }
}

/// Read-only HTTP client for one Fleet server origin.
pub struct Fleet {
    client: Client,
    origin: Url,
    page_size: usize,
    backoff_unit: Duration,
}

impl fmt::Debug for Fleet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Fleet")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Fleet {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client =
            build_server_client(&origin, REQUEST_TIMEOUT).map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            page_size: PAGE_SIZE,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_page_size(mut self, page_size: usize) -> Self {
        assert!(page_size > 0 && page_size <= PAGE_SIZE);
        self.page_size = page_size;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn page_url(&self, page: usize, team_id: Option<u64>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(HOSTS_PATH);
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("page", &page.to_string());
            query.append_pair("per_page", &self.page_size.to_string());
            query.append_pair("order_key", "id");
            query.append_pair("order_direction", "asc");
            if let Some(team) = team_id {
                query.append_pair("team_id", &team.to_string());
            }
        }
        url
    }

    /// One GET request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed.
    async fn fetch_page(
        &self,
        url: Url,
        token: &ApiToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};
        let mut rate_limited = false;
        let mut retries = 0u32;
        let ran_out = |rate_limited: bool| {
            if rate_limited {
                SourceError::RateLimited
            } else {
                SourceError::Unavailable
            }
        };
        loop {
            if Instant::now() >= deadline {
                return Err(ran_out(rate_limited));
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.header_value()?);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            match response.status() {
                StatusCode::OK => {
                    return match read_response_body(response, Some(deadline), None).await {
                        Ok(bytes) => Ok(bytes),
                        Err(BodyReadError::TooLarge) => Err(SourceError::ResponseTooLarge),
                        Err(BodyReadError::TimedOut) => Err(ran_out(rate_limited)),
                        Err(BodyReadError::Transport) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = retry_after_header(response.headers(), Utc::now())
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

    /// Reads every page of `GET /api/v1/fleet/hosts`, ordered by host ID. Stops on
    /// `meta.has_next_results = false`, or on a short page when Fleet sends no `meta` (before
    /// Fleet 4.94). A full page that adds no new host is a pagination gap.
    ///
    /// Fleet states no total. A host deleted while the pages were read moved one not read yet onto
    /// an earlier page, so a list of several pages is looked through once more: a host that is new
    /// there was missed. It is judged too, and the list ends as a pagination gap.
    pub async fn list_hosts(
        &self,
        token: &ApiToken,
        team_id: Option<u64>,
        deadline: Instant,
    ) -> Listing {
        let mut page = 0usize;
        let mut hosts = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let failed = |error: SourceError, hosts: Vec<Host>| Listing {
                hosts,
                error: Some(error),
            };
            let bytes = match self
                .fetch_page(self.page_url(page, team_id), token, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(
                    error @ (SourceError::Authentication
                    | SourceError::PermissionDenied
                    | SourceError::RateLimited
                    | SourceError::ResponseTooLarge),
                ) => return failed(error, hosts),
                Err(error) if page == 0 => return failed(error, hosts),
                Err(_) => return failed(SourceError::PaginationGap, hosts),
            };
            let Ok(parsed) = serde_json::from_slice::<HostsPage>(&bytes) else {
                let error = if page == 0 {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return failed(error, hosts);
            };
            let page_len = parsed.hosts.len();
            let mut added = 0usize;
            for raw in parsed.hosts {
                if seen.insert(raw.id) {
                    added += 1;
                    hosts.push(raw.into_host());
                }
            }
            let more = match parsed.meta.and_then(|meta| meta.has_next_results) {
                Some(more) => more,
                None => page_len >= self.page_size,
            };
            if !more {
                let read = hosts.len();
                for earlier in 0..page {
                    let again = self
                        .fetch_page(self.page_url(earlier, team_id), token, deadline)
                        .await;
                    let Some(again) = again
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<HostsPage>(&bytes).ok())
                    else {
                        return failed(SourceError::PaginationGap, hosts);
                    };
                    for raw in again.hosts {
                        if seen.insert(raw.id) {
                            hosts.push(raw.into_host());
                        }
                    }
                }
                let error = (hosts.len() > read).then_some(SourceError::PaginationGap);
                return Listing { hosts, error };
            }
            if added == 0 {
                return failed(SourceError::PaginationGap, hosts);
            }
            page += 1;
        }
    }
}
