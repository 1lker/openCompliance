//! Clerk Backend API reads. No redirects or provider-supplied URLs.
use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::Utc;
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{Member, SourceError};

/// Clerk secret key held in memory only for one run; never prints and is wiped on drop.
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
    /// The instance's environment (`production` or `development`) as Clerk reported it.
    pub environment: Option<String>,
    pub members: Vec<Member>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct Instance {
    id: String,
    /// `production` or `development`.
    #[serde(default)]
    environment_type: Option<String>,
}

#[derive(Deserialize)]
struct Memberships {
    data: Vec<Membership>,
    total_count: usize,
}

#[derive(Deserialize)]
struct Membership {
    id: String,
    #[serde(rename = "role")]
    organization_role: String,
    public_user_data: Option<UserRef>,
}

#[derive(Deserialize)]
struct UserRef {
    user_id: String,
}

#[derive(Deserialize)]
struct User {
    first_name: Option<String>,
    last_name: Option<String>,
    id: String,
    two_factor_enabled: Option<bool>,
}

pub(crate) fn valid_clerk_id(value: &str, prefix: &str) -> bool {
    value.len() <= 64
        && value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// Read-only HTTP client for one Clerk origin.
#[derive(Clone)]
pub struct Clerk {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Clerk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Clerk")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Clerk {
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

    /// One GET request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed. Returns the body.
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
                .header("Clerk-API-Version", "2026-08-20")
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

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| SourceError::InvalidResponse)?;
        let bytes = self.fetch_page(url, token, deadline).await?;
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Verifies the instance, then lists the administrators of the staff organizations. `None`
    /// or an empty list reads the instance only: no organization holds staff to judge.
    pub async fn list_members(
        &self,
        token: &AuthToken,
        instance_id: &str,
        organizations: &[String],
        deadline: Instant,
    ) -> Listing {
        let mut members = Vec::new();
        let mut environment = None;
        let error = self
            .collect(
                token,
                instance_id,
                organizations,
                deadline,
                &mut environment,
                &mut members,
            )
            .await
            .err();
        Listing {
            environment,
            members,
            error,
        }
    }

    async fn collect(
        &self,
        token: &AuthToken,
        instance_id: &str,
        organizations: &[String],
        deadline: Instant,
        environment: &mut Option<String>,
        members: &mut Vec<Member>,
    ) -> Result<(), SourceError> {
        let instance: Instance = self.get("instance", token, deadline).await?;
        if instance.id != instance_id {
            return Err(SourceError::InvalidResponse);
        }
        *environment = instance
            .environment_type
            .filter(|kind| matches!(kind.as_str(), "production" | "development"));
        let mut admins = BTreeSet::new();
        let mut complete = Ok(());
        for organization in organizations {
            if !valid_clerk_id(organization, "org_") {
                return Err(SourceError::InvalidResponse);
            }
            if let Err(error) = self
                .organization_admins(token, organization, deadline, &mut admins)
                .await
            {
                complete = Err(error);
                // A gap leaves the other organizations readable; after another failure the
                // administrators found so far are still looked up.
                if error != SourceError::PaginationGap {
                    break;
                }
            }
        }
        let admins: Vec<String> = admins.into_iter().collect();
        for batch in admins.chunks(USERS_PER_REQUEST) {
            let query: String = batch.iter().map(|id| format!("user_id={id}&")).collect();
            let users: Vec<User> = match self
                .get(
                    &format!("users?{query}limit={USERS_PER_REQUEST}"),
                    token,
                    deadline,
                )
                .await
            {
                Ok(users) => users,
                Err(error) => {
                    complete = complete.and(Err(error));
                    break;
                }
            };
            if users.len() != batch.len() {
                complete = complete.and(Err(SourceError::NotFound));
            }
            for user in users {
                if !batch.contains(&user.id) {
                    return Err(SourceError::InvalidResponse);
                }
                members.push(member(user, token));
            }
        }
        members.sort_by(|a, b| a.id.cmp(&b.id));
        complete
    }

    /// Adds the distinct `org:admin` users of one organization, paging its memberships. When the
    /// total changes between two pages, one may have been missed: the pages are read to their end
    /// all the same, and the gap is reported then.
    async fn organization_admins(
        &self,
        token: &AuthToken,
        organization: &str,
        deadline: Instant,
        admins: &mut BTreeSet<String>,
    ) -> Result<(), SourceError> {
        let mut seen = BTreeSet::new();
        let mut total: Option<usize> = None;
        let mut gap = false;
        loop {
            let path = format!(
                "organizations/{organization}/memberships?limit={MEMBERSHIPS_PER_PAGE}&offset={}&order_by=created_at",
                seen.len()
            );
            let page: Memberships = self.get(&path, token, deadline).await?;
            if page.data.len() > MEMBERSHIPS_PER_PAGE {
                return Err(SourceError::PaginationGap);
            }
            gap |= total.is_some_and(|total| total != page.total_count);
            let largest = total.map_or(page.total_count, |total| total.max(page.total_count));
            total = Some(largest);
            let seen_before = seen.len();
            for membership in page.data {
                if membership.id.trim().is_empty() {
                    return Err(SourceError::PaginationGap);
                }
                if !seen.insert(membership.id) {
                    gap = true;
                    continue;
                }
                if !membership
                    .organization_role
                    .strip_prefix("org:")
                    .is_some_and(|role| {
                        !role.is_empty()
                            && role
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    })
                {
                    return Err(SourceError::InvalidResponse);
                }
                if membership.organization_role != ADMIN_ROLE {
                    continue;
                }
                let id = membership
                    .public_user_data
                    .ok_or(SourceError::InvalidResponse)?
                    .user_id;
                if !valid_clerk_id(&id, "user_") {
                    return Err(SourceError::InvalidResponse);
                }
                admins.insert(id);
            }
            if seen.len() >= largest || seen.len() == seen_before {
                return if gap || seen.len() != largest {
                    Err(SourceError::PaginationGap)
                } else {
                    Ok(())
                };
            }
        }
    }
}

/// The built-in Clerk role the check judges.
pub(crate) const ADMIN_ROLE: &str = "org:admin";

/// Clerk's largest page of organization memberships.
const MEMBERSHIPS_PER_PAGE: usize = 100;

/// Users read in one `GET /users?user_id=...` request; Clerk's list limit is 500, and a hundred
/// IDs keep the address short.
const USERS_PER_REQUEST: usize = 100;

/// One administrator as the receipt keeps them: a display name only when it is safe to show.
fn member(user: User, token: &AuthToken) -> Member {
    let name = [user.first_name, user.last_name]
        .into_iter()
        .flatten()
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let secret = token.0.trim_start_matches("Bearer ");
    let displayable = !name.is_empty()
        && name.len() <= 200
        && !name.contains(char::is_control)
        && !name.contains(secret)
        && !name.contains("sk_live_")
        && !name.contains("sk_test_");
    Member {
        id: user.id,
        name: displayable.then_some(name),
        two_factor: user.two_factor_enabled,
    }
}
