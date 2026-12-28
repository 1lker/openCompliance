//! Fixed-origin, GET-only Admin API reads. Never follow a vendor-supplied URL.
use std::{collections::BTreeSet, fmt, time::Duration};

use super::rules::SourceError;
use chrono::Utc;
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;
use url::Url;

/// OpenAI admin key held in memory only for one run; never prints and is wiped on drop.
pub struct AuthToken(String);

impl fmt::Debug for AuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthToken(..)")
    }
}

impl Drop for AuthToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AuthToken {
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

/// Read-only HTTP client for one OpenAI origin.
#[derive(Clone)]
pub struct Openai {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Openai {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenAI")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Openai {
    pub(super) fn new(origin: Url) -> Result<Self, SourceError> {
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
            backoff_unit: BACKOFF_UNIT,
        })
    }

    async fn fetch_page(
        &self,
        url: Url,
        token: &AuthToken,
        organization: &str,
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
                .header("OpenAI-Organization", organization)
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
                StatusCode::NOT_FOUND => return Err(SourceError::NotFound),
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

    async fn list<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: &AuthToken,
        organization: &str,
        deadline: Instant,
    ) -> Result<Vec<T>, SourceError> {
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let mut url = self
                .origin
                .join(path)
                .map_err(|_| SourceError::InvalidResponse)?;
            url.query_pairs_mut().append_pair("limit", "100");
            if path.ends_with("/api_keys") {
                url.query_pairs_mut()
                    .append_pair("status", "active")
                    .append_pair("owner_project_access", "any");
            }
            if let Some(ref cursor) = after {
                url.query_pairs_mut().append_pair("after", cursor);
            }
            let bytes = self.fetch_page(url, token, organization, deadline).await?;
            let page: Page =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            if page.object != "list" || page.data.len() > 100 {
                return Err(SourceError::InvalidResponse);
            }
            let mut last = None;
            for value in page.data {
                let id = value["id"]
                    .as_str()
                    .filter(|id| valid_identifier(id))
                    .ok_or(SourceError::InvalidResponse)?;
                if !seen.insert(id.to_owned()) || seen.len() > 100_000 {
                    return Err(SourceError::PaginationGap);
                }
                last = Some(id.to_owned());
                rows.push(serde_json::from_value(value).map_err(|_| SourceError::InvalidResponse)?);
            }
            if !page.has_more {
                return Ok(rows);
            }
            if last.is_none() || last != page.last_id {
                return Err(SourceError::PaginationGap);
            }
            after = last;
        }
    }

    async fn keys(
        &self,
        token: &AuthToken,
        organization: &str,
        deadline: Instant,
    ) -> Result<Vec<Key>, SourceError> {
        let projects: Vec<Project> = self.list("projects", token, organization, deadline).await?;
        let mut keys = Vec::new();
        for project in projects {
            if project.status != "active" {
                return Err(SourceError::InvalidResponse);
            }
            let path = format!("projects/{}/api_keys", project.id);
            let page: Vec<RawKey> = self.list(&path, token, organization, deadline).await?;
            for key in page {
                if key.status != "active" || keys.len() >= 100_000 {
                    return Err(SourceError::InvalidResponse);
                }
                let owner = match key.owner {
                    serde_json::Value::Null => None,
                    value => {
                        let kind = value["type"]
                            .as_str()
                            .filter(|t| matches!(*t, "user" | "service_account"))
                            .ok_or(SourceError::InvalidResponse)?;
                        let id = value[kind]["id"]
                            .as_str()
                            .filter(|s| valid_identifier(s))
                            .ok_or(SourceError::InvalidResponse)?;
                        Some(id.to_owned())
                    }
                };
                keys.push(Key {
                    project: project.id.clone(),
                    id: key.id,
                    created: key.created_at,
                    last_used: key.last_used_at,
                    owner,
                });
            }
        }
        Ok(keys)
    }

    /// The organization's display name (its title, else its name), to name the account on
    /// screens. Optional: a key without `organization.read` still reads the population.
    async fn organization_name(
        &self,
        token: &AuthToken,
        organization: &str,
        deadline: Instant,
    ) -> Option<String> {
        let url = self.origin.join("../organization").ok()?;
        let bytes = self
            .fetch_page(url, token, organization, deadline)
            .await
            .ok()?;
        let body: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if body["id"] != organization {
            return None;
        }
        ["title", "name"]
            .into_iter()
            .find_map(|field| body[field].as_str().filter(|name| !name.trim().is_empty()))
            .map(str::to_owned)
    }

    pub(super) async fn collect(
        &self,
        token: &AuthToken,
        organization: &str,
        deadline: Instant,
    ) -> Data {
        let users = self.list("users", token, organization, deadline).await;
        if matches!(users, Err(SourceError::Authentication)) {
            return Data::failed(SourceError::Authentication);
        }
        let invites = self.list("invites", token, organization, deadline).await;
        if matches!(invites, Err(SourceError::Authentication)) {
            return Data::failed(SourceError::Authentication);
        }
        let keys = self.keys(token, organization, deadline).await;
        let organization_name = self.organization_name(token, organization, deadline).await;
        Data {
            organization_name,
            users,
            invites,
            keys,
        }
    }
}

pub(super) fn valid_identifier(id: &str) -> bool {
    (1..=120).contains(&id.len())
        && !id.starts_with("sk-")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Deserialize)]
struct Page {
    object: String,
    data: Vec<Value>,
    has_more: bool,
    last_id: Option<String>,
}
#[derive(Deserialize)]
struct Project {
    id: String,
    status: String,
}
#[derive(Deserialize)]
struct RawKey {
    id: String,
    status: String,
    created_at: i64,
    last_used_at: Option<i64>,
    // A missing field is a malformed response. Only explicit null denotes no owner.
    #[serde(deserialize_with = "Value::deserialize")]
    owner: Value,
}
pub(super) struct Key {
    pub project: String,
    pub id: String,
    pub created: i64,
    pub last_used: Option<i64>,
    pub owner: Option<String>,
}
#[derive(Deserialize)]
pub(super) struct User {
    pub id: String,
    pub email: Option<String>,
    pub role: Option<String>,
    #[serde(default)]
    pub is_service_account: bool,
}
#[derive(Deserialize)]
pub(super) struct Invite {
    pub id: String,
    pub email: String,
    pub status: String,
    pub expires_at: Option<i64>,
}

pub(super) struct Data {
    /// The organization's name as OpenAI reported it, when it did.
    pub organization_name: Option<String>,
    pub users: Result<Vec<User>, SourceError>,
    pub invites: Result<Vec<Invite>, SourceError>,
    pub keys: Result<Vec<Key>, SourceError>,
}
impl Data {
    fn failed(e: SourceError) -> Self {
        Self {
            organization_name: None,
            users: Err(e),
            invites: Err(e),
            keys: Err(e),
        }
    }
    pub fn unreadable() -> Self {
        Self::failed(SourceError::SecretUnreadable)
    }
    pub fn error(&self) -> Option<SourceError> {
        [
            self.users.as_ref().err(),
            self.invites.as_ref().err(),
            self.keys.as_ref().err(),
        ]
        .into_iter()
        .flatten()
        .copied()
        .min_by_key(|e| *e != SourceError::Authentication)
    }
}
