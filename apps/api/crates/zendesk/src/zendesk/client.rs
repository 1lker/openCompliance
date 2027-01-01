//! Read-only calls to one Zendesk account: `GET /api/v2/users` for admins and agents, page by
//! page.
//!
//! Only the OAuth exchange uses POST. Redirects are disabled (`Policy::none()`) so the `Authorization` header
//! never leaks cross-origin. The next page is asked for by the cursor Zendesk returns in `meta`;
//! the address in `links.next` is never followed.

use std::{collections::BTreeSet, fmt, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use open_compliance_connectors::{
    http::retry_after_header, http_support::build_accounts_client, secret_file,
};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{Member, SourceError};

/// Users read per page; Zendesk's largest cursor page.
pub const PAGE_SIZE: usize = 100;

/// List users endpoint (`GET`).
pub(crate) const USERS_PATH: &str = "/api/v2/users";

/// The `Authorization` value of one run: Basic or OAuth Bearer.
/// Held in memory only; never prints and is wiped on drop.
pub struct Credential(String);

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Credential(..)")
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl Credential {
    /// Trims surrounding whitespace of the token; returns `None` when it is empty or contains
    /// whitespace, control characters, or non-ASCII bytes.
    pub fn new(email: &str, token: &str) -> Option<Self> {
        let trimmed = token.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut plain = format!("{email}/token:{trimmed}");
        let formatted = format!("Basic {}", STANDARD.encode(plain.as_bytes()));
        secret_file::wipe_string(&mut plain);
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
struct Meta {
    #[serde(default)]
    has_more: Option<bool>,
    #[serde(default)]
    after_cursor: Option<String>,
}

#[derive(Deserialize)]
struct UsersPage {
    users: Vec<RawUser>,
    #[serde(default)]
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct RawUser {
    id: u64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    role: Option<String>,
    /// False once the user is deleted.
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    suspended: Option<bool>,
    /// Zendesk shows it to admins only.
    #[serde(default)]
    two_factor_auth_enabled: Option<bool>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawUser {
    fn into_member(self) -> Member {
        Member {
            id: self.id.to_string(),
            name: trimmed(self.name),
            email: trimmed(self.email),
            role: trimmed(self.role),
            suspended: self.suspended.unwrap_or(false) || self.active == Some(false),
            two_factor: self.two_factor_auth_enabled,
        }
    }
}

/// A cursor as Zendesk hands it out: an opaque, URL-safe token.
fn valid_cursor(cursor: &str) -> bool {
    (1..=1024).contains(&cursor.len())
        && cursor.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=' | b'+' | b'/')
        })
}

/// Read-only HTTP client for one Zendesk account.
#[derive(Clone)]
pub struct Zendesk {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Zendesk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Zendesk")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Zendesk {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = build_accounts_client(&origin, REQUEST_TIMEOUT)
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// The same client for the account at `host`, which `account_host` made.
    pub(super) fn at(mut self, host: &str) -> Self {
        // It is a host name, so this never fails.
        let _ = self.origin.set_host(Some(host));
        self
    }

    /// Exchange a confidential client's secret once per run, under the listing deadline.
    pub async fn client_credentials(
        &self,
        id: &str,
        secret: &str,
        deadline: Instant,
    ) -> Result<Credential, SourceError> {
        use open_compliance_core::{
            connector_response_limit::read_response_body, secret_wipe::WipedBytes,
        };
        #[derive(Deserialize)]
        struct Grant<'a> {
            access_token: &'a str,
            token_type: &'a str,
            scope: &'a str,
        }
        let mut url = self.origin.clone();
        url.set_path("/oauth/tokens");
        let request = self.client.post(url).form(&[
            ("grant_type", "client_credentials"),
            ("client_id", id),
            ("client_secret", secret),
            ("scope", "users:read"),
        ]);
        let response = tokio::time::timeout_at(deadline, request.send())
            .await
            .map_err(|_| SourceError::Unavailable)?
            .map_err(|_| SourceError::Unavailable)?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(SourceError::Authentication);
            }
            StatusCode::TOO_MANY_REQUESTS => return Err(SourceError::RateLimited),
            _ => return Err(SourceError::Unavailable),
        }
        let body = WipedBytes::new(
            read_response_body(response, Some(deadline), Some(65536))
                .await
                .map_err(|_| SourceError::Unavailable)?,
        );
        let grant: Grant<'_> =
            serde_json::from_slice(body.as_slice()).map_err(|_| SourceError::Unavailable)?;
        if !grant.token_type.eq_ignore_ascii_case("bearer")
            || grant.scope != "users:read"
            || grant.access_token.is_empty()
            || !grant.access_token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(SourceError::Authentication);
        }
        Ok(Credential(format!("Bearer {}", grant.access_token)))
    }

    fn page_url(&self, cursor: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(USERS_PATH);
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("role[]", "admin");
            query.append_pair("role[]", "agent");
            query.append_pair("page[size]", &PAGE_SIZE.to_string());
            if let Some(cursor) = cursor {
                query.append_pair("page[after]", cursor);
            }
        }
        url
    }

    /// One GET request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed.
    async fn fetch_page(
        &self,
        url: Url,
        token: &Credential,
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

    /// Reads every page of the account's admins and agents. A page that says more follow and
    /// adds no new user, or a later page that fails, is a pagination gap.
    pub async fn list_members(&self, token: &Credential, deadline: Instant) -> Listing {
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
            let Ok(page) = serde_json::from_slice::<UsersPage>(&bytes) else {
                let error = if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return failed(error, members);
            };
            let mut added = 0usize;
            for user in page.users {
                if seen.insert(user.id) {
                    added += 1;
                    members.push(user.into_member());
                }
            }
            // A cursor page always says whether more follow; without that the listing cannot be
            // known to be whole.
            let Some((more, after)) = page
                .meta
                .and_then(|meta| Some((meta.has_more?, meta.after_cursor)))
            else {
                return failed(SourceError::PaginationGap, members);
            };
            if !more {
                return Listing {
                    members,
                    error: None,
                };
            }
            match after {
                Some(next) if added > 0 && valid_cursor(&next) => cursor = Some(next),
                _ => return failed(SourceError::PaginationGap, members),
            }
        }
    }
}
