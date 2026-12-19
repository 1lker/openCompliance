//! Read-only calls to one SentinelOne Management Console: `GET /web/api/v2.1/agents`, page by
//! page.
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`) so the `Authorization: ApiToken`
//! credential never leaks cross-origin. Never requests passphrases, threat files, or any other
//! secret endpoint.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;
use url::Url;

use super::rules::{Agent, SourceError};

/// List agents endpoint (`GET`), SentinelOne Management API v2.1.
pub(crate) const AGENTS_PATH: &str = "/web/api/v2.1/agents";

/// Agents read per page; the API allows 1 to 1000.
pub const PAGE_SIZE: usize = 1000;

/// SentinelOne API token held in memory only for one run; never prints and is wiped on drop.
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
        let mut formatted = format!("ApiToken {trimmed}");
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

/// The agent listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub agents: Vec<Agent>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pagination {
    #[serde(default)]
    next_cursor: Option<String>,
    /// How many agents the whole listing holds, as SentinelOne counts them.
    #[serde(default)]
    total_items: Option<u64>,
}

#[derive(Deserialize)]
struct AgentsPage {
    data: Vec<RawAgent>,
    /// Required: a page without it cannot say whether the listing ended.
    pagination: Pagination,
}

/// Deserializes an optional RFC 3339 timestamp. Absent, `null`, and blank are `None`.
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
#[serde(rename_all = "camelCase")]
struct RawAgent {
    id: String,
    #[serde(default)]
    computer_name: Option<String>,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    os_type: Option<String>,
    #[serde(default)]
    os_name: Option<String>,
    #[serde(default)]
    machine_type: Option<String>,
    #[serde(default)]
    site_name: Option<String>,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default)]
    is_decommissioned: Option<bool>,
    #[serde(default)]
    is_uninstalled: Option<bool>,
    #[serde(default)]
    operational_state: Option<String>,
    #[serde(default)]
    mitigation_mode: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_active_date: Option<DateTime<Utc>>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawAgent {
    fn into_agent(self) -> Agent {
        Agent {
            id: self.id.trim().to_owned(),
            computer_name: trimmed(self.computer_name),
            serial_number: trimmed(self.serial_number),
            os_type: trimmed(self.os_type),
            os_name: trimmed(self.os_name),
            machine_type: trimmed(self.machine_type),
            site_name: trimmed(self.site_name),
            agent_version: trimmed(self.agent_version),
            decommissioned: self.is_decommissioned,
            uninstalled: self.is_uninstalled,
            operational_state: trimmed(self.operational_state),
            mitigation_mode: trimmed(self.mitigation_mode),
            last_active: self.last_active_date,
        }
    }
}

/// Read-only HTTP client for one SentinelOne Management Console origin.
pub struct Sentinelone {
    client: Client,
    origin: Url,
    page_size: usize,
    backoff_unit: Duration,
}

impl fmt::Debug for Sentinelone {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SentinelOne")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Sentinelone {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            page_size: PAGE_SIZE,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    fn page_url(&self, cursor: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(AGENTS_PATH);
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("limit", &self.page_size.to_string());
            query.append_pair("sortBy", "id");
            query.append_pair("sortOrder", "asc");
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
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

    /// Reads every page of `GET /web/api/v2.1/agents`, ordered by agent ID. Stops when the
    /// response carries no `pagination.nextCursor`; a listing that ends with fewer agents than
    /// `pagination.totalItems` is a pagination gap. A page with a cursor that adds no new agent,
    /// or a cursor seen before, is a pagination gap.
    pub async fn list_agents(&self, token: &ApiToken, deadline: Instant) -> Listing {
        let mut cursor: Option<String> = None;
        let mut cursors = BTreeSet::new();
        let mut agents = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let first = cursor.is_none();
            let failed = |error: SourceError, agents: Vec<Agent>| Listing {
                agents,
                error: Some(error),
            };
            let bytes = match self
                .fetch_page(self.page_url(cursor.as_deref()), token, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(
                    error @ (SourceError::Authentication
                    | SourceError::PermissionDenied
                    | SourceError::RateLimited
                    | SourceError::ResponseTooLarge),
                ) => return failed(error, agents),
                Err(error) if first => return failed(error, agents),
                Err(_) => return failed(SourceError::PaginationGap, agents),
            };
            let Ok(parsed) = serde_json::from_slice::<AgentsPage>(&bytes) else {
                let error = if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return failed(error, agents);
            };
            let mut added = 0usize;
            for raw in parsed.data {
                if raw.id.trim().is_empty() {
                    return failed(SourceError::InvalidResponse, agents);
                }
                if seen.insert(raw.id.trim().to_owned()) {
                    added += 1;
                    agents.push(raw.into_agent());
                }
            }
            let total = parsed.pagination.total_items;
            let next = parsed
                .pagination
                .next_cursor
                .filter(|next| !next.trim().is_empty());
            let Some(next) = next else {
                // Fewer agents than SentinelOne counted means the listing ended early.
                let short = total
                    .is_some_and(|total| u64::try_from(seen.len()).is_ok_and(|read| read < total));
                if short {
                    return failed(SourceError::PaginationGap, agents);
                }
                return Listing {
                    agents,
                    error: None,
                };
            };
            if added == 0 || !cursors.insert(next.clone()) {
                return failed(SourceError::PaginationGap, agents);
            }
            cursor = Some(next);
        }
    }
}
