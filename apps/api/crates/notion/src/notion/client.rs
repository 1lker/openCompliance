//! Read-only calls to Notion: `GET /v1/users`, page by page.
//!
//! Strictly HTTP `GET` to `api.notion.com` with redirects disabled (`Policy::none()`) so the
//! `Authorization: Bearer` token never leaks cross-origin. Never reads a page, database or block.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::Utc;
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{Member, SourceError};

/// Where Notion's API answers.
const ORIGIN: &str = "https://api.notion.com";

/// The API version the connector asks for; the user listing has kept this shape since it.
const NOTION_VERSION: &str = "2022-06-28";

/// Users read per page; Notion's largest page.
pub const PAGE_SIZE: usize = 100;

/// Notion integration token held in memory only for one run; never prints and is wiped on drop.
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

/// The member listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub members: Vec<Member>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct Person {
    /// Absent when the integration may not read email addresses.
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct RawUser {
    id: String,
    /// `person` or `bot`.
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    person: Option<Person>,
}

#[derive(Deserialize)]
struct UsersPage {
    results: Vec<RawUser>,
    has_more: bool,
    #[serde(default)]
    next_cursor: Option<String>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawUser {
    /// `None` when Notion sent a user without a usable ID.
    fn into_member(self) -> Option<Member> {
        let id = self.id.trim().to_owned();
        if id.is_empty() || id.len() > 64 {
            return None;
        }
        Some(Member {
            id,
            name: trimmed(self.name),
            email: trimmed(self.person.and_then(|person| person.email)),
            bot: self.kind.as_deref() == Some("bot"),
        })
    }
}

/// A cursor as Notion hands it out: an opaque, URL-safe token (a UUID today).
fn valid_cursor(cursor: &str) -> bool {
    (1..=256).contains(&cursor.len())
        && cursor
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Read-only HTTP client for the Notion API.
pub struct Notion {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Notion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Notion")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl super::Config {
    /// Best-effort account metadata only. Provider responses and credentials stay local.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    pub(super) async fn active_credential(&self) -> Option<AuthToken> {
        open_compliance_connectors::saved_settings::credential(
            open_compliance_connectors::connector_contract::Provider::Notion,
            super::TOKEN_FILE,
            &self.token_file,
            AuthToken::new,
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(value) = candidate.get(super::TOKEN_FILE).and_then(AuthToken::new) else {
            return false;
        };
        self.account_for(value).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, token: AuthToken) -> Option<String> {
        let until = super::deadline();
        let mut url = self.notion.page_url(None);
        url.set_path("/v1/users/me");
        url.set_query(None);
        let bytes = self.notion.fetch_page(url, &token, until).await.ok()?;
        let data: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        Some(data.pointer("/bot/workspace_id")?.as_str()?.to_owned())
    }
}

impl Notion {
    pub fn new() -> Result<Self, SourceError> {
        let origin = Url::parse(ORIGIN).map_err(|_| SourceError::Unavailable)?;
        let client = Client::builder()
            .https_only(true)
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

    fn page_url(&self, cursor: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path("/v1/users");
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("page_size", &PAGE_SIZE.to_string());
            if let Some(cursor) = cursor {
                query.append_pair("start_cursor", cursor);
            }
        }
        url
    }

    /// One GET request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed.
    async fn fetch_page(
        &self,
        url: Url,
        token: &AuthToken,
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
                .header("Notion-Version", NOTION_VERSION)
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

    /// Reads every page of the workspace's users. A page that says more follow and adds no new
    /// user, or a later page that fails, is a pagination gap.
    pub async fn list_members(&self, token: &AuthToken, deadline: Instant) -> Listing {
        let mut cursor: Option<String> = None;
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let first = cursor.is_none();
            let failed = |error: SourceError, members: Vec<Member>| Listing {
                members,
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
                ) => return failed(error, members),
                Err(error) if first => return failed(error, members),
                Err(_) => return failed(SourceError::PaginationGap, members),
            };
            let parsed = serde_json::from_slice::<UsersPage>(&bytes)
                .ok()
                .and_then(|page| {
                    let users = page
                        .results
                        .into_iter()
                        .map(RawUser::into_member)
                        .collect::<Option<Vec<_>>>()?;
                    Some((users, page.has_more, page.next_cursor))
                });
            let Some((users, more, next)) = parsed else {
                let error = if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return failed(error, members);
            };
            let mut added = 0usize;
            for member in users {
                if seen.insert(member.id.clone()) {
                    added += 1;
                    members.push(member);
                }
            }
            if !more {
                return Listing {
                    members,
                    error: None,
                };
            }
            match next {
                Some(next) if added > 0 && valid_cursor(&next) => cursor = Some(next),
                _ => return failed(SourceError::PaginationGap, members),
            }
        }
    }
}
