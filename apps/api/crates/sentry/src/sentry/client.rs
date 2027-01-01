//! Read-only calls to Sentry: `GET /api/0/organizations/{organization}/members/`, page by page.
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`) so `Authorization: Bearer`
//! credentials never leak cross-origin. The next page is asked for by the cursor Sentry names in
//! its `Link` header; the address in that header is never followed.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::Utc;
use open_compliance_connectors::http_support::{build_accounts_client, build_server_client};
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{
    Client, StatusCode,
    header::{self, HeaderMap},
};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{Member, SourceError};

/// Members read per page; Sentry's largest page.
pub const PAGE_SIZE: usize = 100;

/// The flag Sentry sets on a member whose account is linked to the organization's SSO provider.
const SSO_LINKED: &str = "sso:linked";

/// Sentry auth token held in memory only for one run; never prints and is wiped on drop.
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
struct RawUser {
    #[serde(default)]
    has2fa: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMember {
    id: serde_json::Value,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    /// Null until an invited person accepts.
    #[serde(default)]
    user: Option<RawUser>,
    #[serde(default)]
    org_role: Option<String>,
    /// Sentry before 23.x named the organization role `role`.
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    pending: Option<bool>,
    #[serde(default)]
    flags: Option<std::collections::BTreeMap<String, serde_json::Value>>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawMember {
    /// `None` when Sentry sent a member without a usable ID.
    fn into_member(self) -> Option<Member> {
        let id = match self.id {
            serde_json::Value::String(text) => text.trim().to_owned(),
            serde_json::Value::Number(number) => number.to_string(),
            _ => return None,
        };
        if id.is_empty() || id.len() > 64 {
            return None;
        }
        let sso_linked = self
            .flags
            .as_ref()
            .and_then(|flags| flags.get(SSO_LINKED))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        Some(Member {
            id,
            name: trimmed(self.name),
            email: trimmed(self.email),
            role: trimmed(self.org_role).or_else(|| trimmed(self.role)),
            pending: self.pending.unwrap_or(false) || self.user.is_none(),
            two_factor: self.user.and_then(|user| user.has2fa),
            sso_linked,
        })
    }
}

/// The cursor of the next page, from Sentry's `Link` header: the entry with `rel="next"` and
/// `results="true"`. `Ok(None)` when Sentry names no further page; `Err` when the header names
/// one whose cursor is not of Sentry's `number:number:number` form.
fn next_cursor(headers: &HeaderMap) -> Result<Option<String>, ()> {
    let mut link = String::new();
    for value in headers.get_all(header::LINK) {
        link.push_str(value.to_str().map_err(|_| ())?);
        link.push(',');
    }
    for entry in link.split(',') {
        let mut next = false;
        let mut results = false;
        let mut cursor = None;
        for part in entry.split(';').skip(1) {
            let Some((key, value)) = part.trim().split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "rel" => next = value == "next",
                "results" => results = value == "true",
                "cursor" => cursor = Some(value),
                _ => {}
            }
        }
        if !next {
            continue;
        }
        if !results {
            return Ok(None);
        }
        return match cursor {
            Some(cursor)
                if (1..=64).contains(&cursor.len())
                    && cursor
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b':') =>
            {
                Ok(Some(cursor.to_owned()))
            }
            _ => Err(()),
        };
    }
    Ok(None)
}

/// Read-only HTTP client for one Sentry origin.
#[derive(Clone)]
pub struct Sentry {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Sentry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sentry")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Sentry {
    /// The client for the Sentry at `origin`, which may be a self-hosted one.
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        Self::with(build_server_client(&origin, REQUEST_TIMEOUT), origin)
    }

    /// A client for Sentry's own service at `origin`. [`Self::at`] picks one of its regions.
    pub(super) fn for_own_service(origin: Url) -> Result<Self, SourceError> {
        Self::with(build_accounts_client(&origin, REQUEST_TIMEOUT), origin)
    }

    fn with(client: reqwest::Result<Client>, origin: Url) -> Result<Self, SourceError> {
        Ok(Self {
            client: client.map_err(|_| SourceError::Unavailable)?,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// The same client for the Sentry at `host`, which `api_origin` made.
    pub(super) fn at(mut self, host: &str) -> Self {
        // It is a host name, so this never fails.
        let _ = self.origin.set_host(Some(host));
        self
    }

    fn page_url(&self, organization: &str, cursor: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(&format!("/api/0/organizations/{organization}/members/"));
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("per_page", &PAGE_SIZE.to_string());
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
        }
        url
    }

    /// One GET request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed. Returns the body and the response headers.
    async fn fetch_page(
        &self,
        url: Url,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<(Vec<u8>, HeaderMap), SourceError> {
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
                    let headers = response.headers().clone();
                    return match read_response_body(response, Some(deadline), None).await {
                        Ok(bytes) => Ok((bytes, headers)),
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

    /// Reads every page of the organization's members. A page that names a next page and adds no
    /// new member, or a later page that fails, is a pagination gap.
    pub async fn list_members(
        &self,
        token: &AuthToken,
        organization: &str,
        deadline: Instant,
    ) -> Listing {
        let mut cursor: Option<String> = None;
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let first = cursor.is_none();
            let failed = |error: SourceError, members: Vec<Member>| Listing {
                members,
                error: Some(error),
            };
            let (bytes, headers) = match self
                .fetch_page(
                    self.page_url(organization, cursor.as_deref()),
                    token,
                    deadline,
                )
                .await
            {
                Ok(page) => page,
                Err(
                    error @ (SourceError::Authentication
                    | SourceError::PermissionDenied
                    | SourceError::RateLimited
                    | SourceError::ResponseTooLarge),
                ) => return failed(error, members),
                Err(error) if first => return failed(error, members),
                Err(_) => return failed(SourceError::PaginationGap, members),
            };
            let parsed = serde_json::from_slice::<Vec<RawMember>>(&bytes)
                .ok()
                .and_then(|page| {
                    page.into_iter()
                        .map(RawMember::into_member)
                        .collect::<Option<Vec<_>>>()
                });
            let Some(page) = parsed else {
                let error = if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return failed(error, members);
            };
            // Sentry names the next page on every full page. A full page without a `Link` header
            // is a listing cut short on the way, never its end.
            let unnamed_full_page = page.len() >= PAGE_SIZE && !headers.contains_key(header::LINK);
            let mut added = 0usize;
            for member in page {
                if seen.insert(member.id.clone()) {
                    added += 1;
                    members.push(member);
                }
            }
            match next_cursor(&headers) {
                Ok(None) if unnamed_full_page => {
                    return failed(SourceError::PaginationGap, members);
                }
                Ok(None) => {
                    return Listing {
                        members,
                        error: None,
                    };
                }
                Ok(Some(next)) if added > 0 => cursor = Some(next),
                Ok(Some(_)) | Err(()) => return failed(SourceError::PaginationGap, members),
            }
        }
    }
}
