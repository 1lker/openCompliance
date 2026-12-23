//! Read-only calls to one Confluence Cloud site: `GET /wiki/api/v2/spaces`, page by page, and
//! `GET /wiki/api/v2/spaces/{id}/permissions` for each space. A site that gives access with space
//! roles names anonymous visitors in `GET /wiki/api/v2/spaces/{id}/role-assignments`, so that is
//! read too unless the site has no roles (`GET /wiki/api/v2/space-role-mode`).
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`) so the `Authorization` header
//! never leaks cross-origin. The next page is asked for by the cursor Confluence names in
//! `_links.next`; that address itself is never followed. Never reads a page or its content.

use std::{collections::BTreeSet, fmt, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{SourceError, Space};

/// Spaces and permission assignments read per page; Confluence's largest page.
pub const PAGE_SIZE: usize = 250;

/// List spaces endpoint (`GET`).
pub(crate) const SPACES_PATH: &str = "/wiki/api/v2/spaces";

/// How the site gives access to its spaces (`GET`).
const ROLE_MODE_PATH: &str = "/wiki/api/v2/space-role-mode";

/// The `mode` of a site that does not have space roles.
const PRE_ROLES: &str = "PRE_ROLES";

/// The principal type Confluence gives a class of visitors rather than a user or group.
const ACCESS_CLASS: &str = "accessclass";

/// The `Authorization` value of one run: Basic authentication of `{email}:{api token}`. Held in
/// memory only; never prints and is wiped on drop.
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
        let mut plain = format!("{email}:{trimmed}");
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

/// The space listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub spaces: Vec<Space>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct Links {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
struct Page<T> {
    results: Vec<T>,
    #[serde(default, rename = "_links")]
    links: Option<Links>,
}

/// What a site says about space roles, which Confluence documents only for sites that have them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SpaceRoles {
    /// The site says it has none.
    None,
    /// The site has roles, or did not say.
    Used,
    /// The site answered HTTP 404. Reading the mode takes no more than access to Confluence, which
    /// listing the spaces proved, so the site has no such address unless its spaces say otherwise.
    NotFound,
}

#[derive(Deserialize)]
struct RoleMode {
    mode: String,
}

#[derive(Deserialize)]
struct RawSpace {
    id: serde_json::Value,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Principal {
    /// `type` in permission assignments, `principalType` in role assignments.
    #[serde(default, rename = "type", alias = "principalType")]
    kind: Option<String>,
    /// `id` in permission assignments, `principalId` in role assignments.
    #[serde(default, alias = "principalId")]
    id: Option<String>,
}

#[derive(Deserialize)]
struct RawPermission {
    #[serde(default)]
    principal: Option<Principal>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// A space ID as Confluence hands it out: a whole number, sent as text.
fn space_id(value: &serde_json::Value) -> Option<String> {
    let id = match value {
        serde_json::Value::String(text) => text.trim().to_owned(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    ((1..=20).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_digit())).then_some(id)
}

/// Whether a permission assignment belongs to anonymous visitors: an access-class principal
/// (`access-class` in permission assignments, `ACCESS_CLASS` in role assignments) whose ID names
/// anonymous users (`anonymous-users`). `None` for an assignment whose principal is missing or of
/// a type Confluence's API does not document: such a space stays undecided rather than passing.
fn anonymous(permission: &RawPermission) -> Option<bool> {
    let principal = permission.principal.as_ref()?;
    let kind: String = principal
        .kind
        .as_deref()?
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    match kind.as_str() {
        "user" | "group" => Some(false),
        // A role is a named role, never a visitor class; an ID that names anonymous users is
        // still read as anonymous, so a differently shaped answer cannot pass the space.
        "role" | ACCESS_CLASS => Some(
            principal
                .id
                .as_deref()?
                .to_ascii_lowercase()
                .contains("anonymous"),
        ),
        _ => None,
    }
}

/// A cursor as Confluence hands it out: an opaque, URL-safe token.
fn valid_cursor(cursor: &str) -> bool {
    (1..=4096).contains(&cursor.len())
        && cursor.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=' | b'+' | b'/' | b'.')
        })
}

/// What one page says about the next: none, a cursor, or a next page it names in a form the
/// connector does not follow.
enum Next {
    Done,
    Cursor(String),
    Unusable,
}

/// Read-only HTTP client for one Confluence Cloud site.
pub struct Confluence {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Confluence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Confluence")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Confluence {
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
            backoff_unit: BACKOFF_UNIT,
        })
    }

    fn page_url(&self, path: &str, current_only: bool, cursor: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("limit", &PAGE_SIZE.to_string());
            if current_only {
                query.append_pair("status", "current");
            }
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
        }
        url
    }

    /// The cursor of the next page, read out of the relative address in `_links.next`.
    fn next(&self, links: Option<Links>) -> Next {
        let Some(next) = links.and_then(|links| trimmed(links.next)) else {
            return Next::Done;
        };
        let cursor = self.origin.join(&next).ok().and_then(|url| {
            url.query_pairs()
                .find(|(key, _)| key == "cursor")
                .map(|(_, value)| value.into_owned())
        });
        match cursor {
            Some(cursor) if valid_cursor(&cursor) => Next::Cursor(cursor),
            _ => Next::Unusable,
        }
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
                StatusCode::SERVICE_UNAVAILABLE => {
                    return Err(
                        match read_response_body(response, Some(deadline), None).await {
                            Ok(body) if suspended(&body) => SourceError::Suspended,
                            _ => SourceError::Unavailable,
                        },
                    );
                }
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

    /// What the site says about space roles. A failed read other than "not found" counts as in
    /// use, so that the role assignments are asked for and a refusal leaves the space undecided.
    async fn space_roles(
        &self,
        token: &Credential,
        deadline: Instant,
    ) -> Result<SpaceRoles, SourceError> {
        let mut url = self.origin.clone();
        url.set_path(ROLE_MODE_PATH);
        match self.fetch_page(url, token, deadline).await {
            Ok(bytes) => Ok(match serde_json::from_slice::<RoleMode>(&bytes) {
                Ok(found) if found.mode == PRE_ROLES => SpaceRoles::None,
                _ => SpaceRoles::Used,
            }),
            Err(SourceError::NotFound) => Ok(SpaceRoles::NotFound),
            Err(error @ (SourceError::Authentication | SourceError::RateLimited)) => Err(error),
            Err(_) => Ok(SpaceRoles::Used),
        }
    }

    /// Whether anonymous visitors reach the space, by its permission assignments and, where the
    /// site may use them, its role assignments. `Err` when they could not all be read or name
    /// nobody at all: every space has at least one administrator.
    async fn anonymous_access(
        &self,
        token: &Credential,
        id: &str,
        roles: SpaceRoles,
        deadline: Instant,
    ) -> Result<bool, SourceError> {
        let path = |assignments: &str| format!("{SPACES_PATH}/{id}/{assignments}");
        let by_permission = self
            .assigned_to_anonymous(token, &path("permissions"), deadline)
            .await?;
        if by_permission == Some(true) {
            return Ok(true);
        }
        let by_role = if roles == SpaceRoles::None {
            None
        } else {
            match self
                .assigned_to_anonymous(token, &path("role-assignments"), deadline)
                .await
            {
                // The account has the permission each read needs, because it listed the space and
                // read its permission assignments: neither address exists on this site.
                Err(SourceError::NotFound) if roles == SpaceRoles::NotFound => None,
                read => read?,
            }
        };
        by_role
            .or(by_permission)
            .ok_or(SourceError::InvalidResponse)
    }

    /// Whether any assignment of one listing belongs to anonymous visitors, reading every page.
    /// `None` for a listing without assignments.
    async fn assigned_to_anonymous(
        &self,
        token: &Credential,
        path: &str,
        deadline: Instant,
    ) -> Result<Option<bool>, SourceError> {
        let mut listed = false;
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            let bytes = self
                .fetch_page(
                    self.page_url(path, false, cursor.as_deref()),
                    token,
                    deadline,
                )
                .await?;
            let page = serde_json::from_slice::<Page<RawPermission>>(&bytes)
                .map_err(|_| SourceError::InvalidResponse)?;
            let read: Vec<Option<bool>> = page.results.iter().map(anonymous).collect();
            if read.contains(&Some(true)) {
                return Ok(Some(true));
            }
            listed |= !read.is_empty();
            if read.contains(&None) {
                return Err(SourceError::InvalidResponse);
            }
            pages += 1;
            match self.next(page.links) {
                Next::Done => return Ok(listed.then_some(false)),
                // A space with more than a million assignments is a listing that does not end.
                Next::Cursor(next) if !page.results.is_empty() && pages < 4096 => {
                    cursor = Some(next);
                }
                Next::Cursor(_) | Next::Unusable => return Err(SourceError::PaginationGap),
            }
        }
    }

    /// Reads every page of the site's current spaces, then each space's permission assignments.
    /// A space whose assignments could not be read keeps `anonymous_access` unset; a refused
    /// credential, a rate limit or the deadline ends the run with what it read.
    pub async fn list_spaces(&self, token: &Credential, deadline: Instant) -> Listing {
        let mut cursor: Option<String> = None;
        let mut spaces: Vec<Space> = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let first = cursor.is_none();
            let failed = |error: SourceError, spaces: Vec<Space>| Listing {
                spaces,
                error: Some(error),
            };
            let bytes = match self
                .fetch_page(
                    self.page_url(SPACES_PATH, true, cursor.as_deref()),
                    token,
                    deadline,
                )
                .await
            {
                Ok(bytes) => bytes,
                Err(
                    error @ (SourceError::Authentication
                    | SourceError::PermissionDenied
                    | SourceError::RateLimited
                    | SourceError::ResponseTooLarge),
                ) => return failed(error, spaces),
                Err(error) if first => return failed(error, spaces),
                Err(_) => return failed(SourceError::PaginationGap, spaces),
            };
            let parsed = serde_json::from_slice::<Page<RawSpace>>(&bytes)
                .ok()
                .and_then(|page| {
                    let found = page
                        .results
                        .into_iter()
                        .map(|raw| {
                            Some(Space {
                                id: space_id(&raw.id)?,
                                key: trimmed(raw.key),
                                name: trimmed(raw.name),
                                kind: trimmed(raw.kind),
                                anonymous_access: None,
                            })
                        })
                        .collect::<Option<Vec<_>>>()?;
                    Some((found, page.links))
                });
            let Some((found, links)) = parsed else {
                let error = if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return failed(error, spaces);
            };
            let mut added = 0usize;
            for space in found {
                if seen.insert(space.id.clone()) {
                    added += 1;
                    spaces.push(space);
                }
            }
            match self.next(links) {
                Next::Done => break,
                Next::Cursor(next) if added > 0 => cursor = Some(next),
                Next::Cursor(_) | Next::Unusable => {
                    return failed(SourceError::PaginationGap, spaces);
                }
            }
        }
        let roles = match self.space_roles(token, deadline).await {
            Ok(roles) => roles,
            Err(error) => {
                return Listing {
                    spaces,
                    error: Some(error),
                };
            }
        };
        for index in 0..spaces.len() {
            let id = spaces[index].id.clone();
            match self.anonymous_access(token, &id, roles, deadline).await {
                Ok(anonymous) => spaces[index].anonymous_access = Some(anonymous),
                Err(
                    error @ (SourceError::Authentication
                    | SourceError::RateLimited
                    | SourceError::ResponseTooLarge),
                ) => {
                    return Listing {
                        spaces,
                        error: Some(error),
                    };
                }
                Err(_) if Instant::now() >= deadline => {
                    return Listing {
                        spaces,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                // This space's assignments stay unread; the others are still read.
                Err(_) => {}
            }
        }
        Listing {
            spaces,
            error: None,
        }
    }
}

/// The prefix of the `errorCode` Atlassian answers with (HTTP 503) when it has suspended the
/// product on a site, such as `SUSPENDED_INACTIVITY`.
const SUSPENDED_CODE_PREFIX: &str = "SUSPENDED";

/// Whether a 503 body says Atlassian suspended Confluence on the site rather than an outage.
fn suspended(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|body| {
        body["errorCode"]
            .as_str()
            .is_some_and(|code| code.starts_with(SUSPENDED_CODE_PREFIX))
    })
}

#[cfg(test)]
mod tests;
