//! Read-only calls to the Rippling REST API: GET listings that follow every `next_link`. The API
//! token stays in memory: it is never stored, returned or logged.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{Department, Device, SourceError, Worker};

/// The production API.
pub const API_ORIGIN: &str = "https://rest.ripplingapis.com";
/// The largest page the API serves.
const PAGE_SIZE: &str = "100";
/// The fields each listing reads. A page that names one of them in `__meta.redacted_fields`
/// came back without it, so the listing stops there.
const WORKER_FIELDS: [&str; 8] = [
    "id",
    "status",
    "start_date",
    "end_date",
    "work_email",
    "manager_id",
    "department_id",
    "title",
];
const DEPARTMENT_FIELDS: [&str; 2] = ["id", "name"];
const DEVICE_FIELDS: [&str; 12] = [
    "id",
    "serial_number",
    "platform",
    "os_name",
    "os_version",
    "worker_id",
    "mdm_provider",
    "lifecycle_state",
    "is_managed",
    "is_encrypted",
    "last_mdm_sync_at",
    "last_checkin_at",
];

/// The API token. Its value never prints.
pub struct Token(header::HeaderValue);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

impl Token {
    /// The token as the file holds it, without surrounding white space. `None` when it is empty
    /// or cannot be sent in a header.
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

/// One listing as far as it was read: the items, and the error that stopped it early.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// What a page says about itself before its records are read. The records of a page that hides
/// a field the connector reads are not decoded: the hidden field may be the one a record needs.
#[derive(Deserialize)]
struct Envelope {
    #[serde(default, rename = "__meta")]
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct Meta {
    #[serde(default)]
    redacted_fields: Option<Vec<serde_json::Value>>,
}

impl Envelope {
    /// Whether the token owner's permission profile hid one of `fields` on this page. A field is
    /// named by itself or by a path ending in it; an entry of another shape counts as hidden,
    /// since what it hides is unknown.
    fn redacts(&self, fields: &[&str]) -> bool {
        let named = |entry: &serde_json::Value| match entry.as_str() {
            Some(name) => {
                let field = name.rsplit('.').next().unwrap_or(name).trim();
                fields.contains(&field)
            }
            None => true,
        };
        self.meta
            .as_ref()
            .and_then(|meta| meta.redacted_fields.as_ref())
            .is_some_and(|redacted| redacted.iter().any(named))
    }
}

#[derive(Deserialize)]
struct Page<T> {
    results: Vec<T>,
    #[serde(default)]
    next_link: Option<String>,
}

/// The page `bytes` hold. A page that hides one of `fields` is refused as redacted before any
/// record is decoded, since a record without the field it hides cannot be decoded; a body that
/// is not a page is refused as invalid.
fn page<T: DeserializeOwned>(bytes: &[u8], fields: &[&str]) -> Result<Page<T>, SourceError> {
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| SourceError::InvalidResponse)?;
    if envelope.redacts(fields) {
        return Err(SourceError::FieldsRedacted);
    }
    serde_json::from_slice(bytes).map_err(|_| SourceError::InvalidResponse)
}

#[derive(Deserialize)]
struct RawWorker {
    id: String,
    status: String,
    #[serde(default)]
    start_date: Option<NaiveDate>,
    #[serde(default)]
    end_date: Option<NaiveDate>,
    #[serde(default)]
    work_email: Option<String>,
    #[serde(default)]
    manager_id: Option<String>,
    #[serde(default)]
    department_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

#[derive(Deserialize)]
struct RawDepartment {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct RawDevice {
    id: String,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    os_name: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default)]
    worker_id: Option<String>,
    #[serde(default)]
    mdm_provider: Option<String>,
    #[serde(default)]
    lifecycle_state: Option<String>,
    #[serde(default)]
    is_managed: Option<bool>,
    #[serde(default)]
    is_encrypted: Option<bool>,
    #[serde(default)]
    last_mdm_sync_at: Option<DateTime<Utc>>,
    #[serde(default)]
    last_checkin_at: Option<DateTime<Utc>>,
}

/// The Rippling REST API at one origin.
pub struct Rippling {
    client: Client,
    origin: Url,
    /// The wait of the first retry of a rate-limited read that names no wait; it doubles.
    backoff_unit: Duration,
}

impl fmt::Debug for Rippling {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Rippling")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl super::Config {
    /// Best-effort account metadata only. Provider responses and credentials stay local.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    pub(super) async fn active_credential(&self) -> Option<Token> {
        open_compliance_connectors::saved_settings::credential(
            open_compliance_connectors::connector_contract::Provider::Rippling,
            super::TOKEN_FILE,
            &self.token_file,
            Token::new,
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(value) = candidate.get(super::TOKEN_FILE).and_then(Token::new) else {
            return false;
        };
        self.account_for(value).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, token: Token) -> Option<String> {
        let until = super::deadline();
        let url = self.rippling.origin.join("/companies").ok()?;
        let bytes = self.rippling.fetch(url, &token, until).await.ok()?;
        let data: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if !data["next_link"].is_null() {
            return None;
        }
        let company = match data["results"].as_array().map(Vec::as_slice) {
            Some([company]) => company,
            None => &data,
            _ => return None,
        };
        Some(company["id"].as_str()?.to_owned())
    }
}

impl Rippling {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_core::http_defaults::REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// The same backoff schedule counted in `unit` instead of seconds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// One GET. A rate limit is waited out for as long as Retry-After asks, in seconds or until
    /// an HTTP-date, while the wait ends before `deadline`. A Retry-After of zero, or a date
    /// already past, asks for no wait: the read waits the backoff Google Workspace's reads
    /// follow instead, one unit that doubles. A rate-limited read is asked again at most
    /// `BACKOFF_DOUBLINGS + 1` times, then stops as rate limited. Without a Retry-After, or with
    /// one that cannot be read, the read stops as rate limited at once.
    async fn fetch(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0;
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
                    return open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .map_err(|err| match err {
                        open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                            SourceError::ResponseTooLarge
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                            if rate_limited =>
                        {
                            SourceError::RateLimited
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                            SourceError::Unavailable
                        }
                    });
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    let named = retry_after_header(response.headers(), Utc::now())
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

    /// Every item of a listing, following `next_link` exactly as returned until it is null. A
    /// link to another origin or to a page already read is refused. A later page that fails
    /// ends the listing with a pagination gap, and a page that hides one of `fields` ends it as
    /// redacted: the items of earlier pages are kept but are not a complete listing.
    async fn list<T: DeserializeOwned>(
        &self,
        path: &str,
        fields: &[&str],
        token: &Token,
        deadline: Instant,
    ) -> Listing<T> {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.query_pairs_mut().append_pair("limit", PAGE_SIZE);
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        loop {
            let first = items.is_empty() && seen.len() == 1;
            let error = match self.fetch(url.clone(), token, deadline).await {
                Ok(bytes) => match page::<T>(&bytes, fields) {
                    Ok(page) => {
                        items.extend(page.results);
                        let Some(next) = page.next_link.filter(|link| !link.is_empty()) else {
                            return Listing { items, error: None };
                        };
                        match url.join(&next) {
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
                    Err(error) => error,
                },
                Err(error) if first => error,
                Err(SourceError::RateLimited) => SourceError::RateLimited,
                Err(SourceError::ResponseTooLarge) => SourceError::ResponseTooLarge,
                Err(_) => SourceError::PaginationGap,
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    pub async fn workers(&self, token: &Token, deadline: Instant) -> Listing<Worker> {
        let listing = self
            .list::<RawWorker>("/workers/", &WORKER_FIELDS, token, deadline)
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|worker| Worker {
                    id: worker.id,
                    status: worker.status,
                    start_date: worker.start_date,
                    end_date: worker.end_date,
                    work_email: worker.work_email,
                    manager_id: worker.manager_id,
                    department_id: worker.department_id,
                    title: worker.title,
                })
                .collect(),
            error: listing.error,
        }
    }

    pub async fn departments(&self, token: &Token, deadline: Instant) -> Listing<Department> {
        let listing = self
            .list::<RawDepartment>("/departments/", &DEPARTMENT_FIELDS, token, deadline)
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|department| Department {
                    id: department.id,
                    name: department.name,
                })
                .collect(),
            error: listing.error,
        }
    }

    pub async fn devices(&self, token: &Token, deadline: Instant) -> Listing<Device> {
        let listing = self
            .list::<RawDevice>("/devices/", &DEVICE_FIELDS, token, deadline)
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|device| Device {
                    id: device.id,
                    serial_number: device.serial_number,
                    platform: device.platform,
                    os_name: device.os_name,
                    os_version: device.os_version,
                    worker_id: device.worker_id,
                    mdm_provider: device.mdm_provider,
                    lifecycle_state: device.lifecycle_state,
                    is_managed: device.is_managed,
                    is_encrypted: device.is_encrypted,
                    last_mdm_sync_at: device.last_mdm_sync_at,
                    last_checkin_at: device.last_checkin_at,
                })
                .collect(),
            error: listing.error,
        }
    }
}
