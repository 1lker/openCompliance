//! Read-only calls to the Rippling REST API: GET listings that follow every `next_link`. The API
//! token stays in memory: it is never stored, returned or logged.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, NaiveDate, Utc};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{Department, Device, SourceError, Worker};

/// The production API.
pub const API_ORIGIN: &str = "https://rest.ripplingapis.com";
/// The largest page the API serves.
const PAGE_SIZE: &str = "100";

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

#[derive(Deserialize)]
struct Page<T> {
    results: Vec<T>,
    #[serde(default)]
    next_link: Option<String>,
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
}

impl fmt::Debug for Rippling {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Rippling")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Rippling {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_google_workspace::REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self { client, origin })
    }

    /// One GET. A rate limit is waited out for the seconds Retry-After names, while the wait
    /// ends before `deadline`; without a usable Retry-After the read stops as rate limited.
    async fn fetch(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.0.clone());
            let response = tokio::time::timeout_at(deadline, request.send())
                .await
                .map_err(|_| SourceError::Unavailable)?
                .map_err(|_| SourceError::Unavailable)?;
            match response.status() {
                StatusCode::OK => {
                    return response
                        .bytes()
                        .await
                        .map(|bytes| bytes.to_vec())
                        .map_err(|_| SourceError::Unavailable);
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    let wait = response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.trim().parse::<u64>().ok())
                        .map(Duration::from_secs)
                        .ok_or(SourceError::RateLimited)?;
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    /// Every item of a listing, following `next_link` exactly as returned until it is null. A
    /// link to another origin or to a page already read is refused. A later page that fails
    /// ends the listing with a pagination gap: the items read so far are kept but are not a
    /// complete listing.
    async fn list<T: DeserializeOwned>(
        &self,
        path: &str,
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
                Ok(bytes) => match serde_json::from_slice::<Page<T>>(&bytes) {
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
                    Err(_) => SourceError::InvalidResponse,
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

    pub async fn workers(&self, token: &Token, deadline: Instant) -> Listing<Worker> {
        let listing = self.list::<RawWorker>("/workers/", token, deadline).await;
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
            .list::<RawDepartment>("/departments/", token, deadline)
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
        let listing = self.list::<RawDevice>("/devices/", token, deadline).await;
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
