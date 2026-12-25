//! Bounded GET requests to the fixed Doppler origin. Never follow redirects or response links.
use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;

use super::{
    constants::{
        AUDIT_TOKEN_PREFIX, ID_MAX, MAX_PAGES, ME_PATH, NAME_MAX, PER_PAGE,
        SERVICE_ACCOUNT_TOKEN_PREFIX, SERVICE_ACCOUNTS_PATH, TOKEN_PREFIXES, USERS_PATH,
        WORKPLACE_PATH,
    },
    rules::SourceError,
};

/// A Doppler token held in memory only for one run; never prints and is wiped on drop.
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
    fn with_prefix(value: &str, prefix: &str) -> Option<Self> {
        let trimmed = value.trim();
        if !trimmed.starts_with(prefix)
            || trimmed.len() <= prefix.len()
            || !trimmed.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return None;
        }
        let mut formatted = format!("Bearer {trimmed}");
        if header::HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    /// A Doppler Audit token (`dp.audit.…`); any other token type is refused.
    pub fn audit(value: &str) -> Option<Self> {
        Self::with_prefix(value, AUDIT_TOKEN_PREFIX)
    }

    /// A Doppler service account token (`dp.sa.…`); any other token type is refused.
    pub fn service_account(value: &str) -> Option<Self> {
        Self::with_prefix(value, SERVICE_ACCOUNT_TOKEN_PREFIX)
    }

    fn secret(&self) -> &str {
        self.0.trim_start_matches("Bearer ")
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

#[derive(Clone)]
pub struct Doppler {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Doppler {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Doppler")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

/// Whether a Doppler workplace ID, slug or role identifier is plain enough to store and show.
pub(super) fn valid_doppler_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && !id.starts_with("dp.")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn plain_text(value: &str, max: usize) -> bool {
    value.len() <= max
        && !value.contains(char::is_control)
        && !TOKEN_PREFIXES.iter().any(|prefix| value.contains(prefix))
}

impl Doppler {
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

    async fn read<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let mut url = self.origin.clone();
        url.set_path(path);
        for (key, value) in query {
            url.query_pairs_mut().append_pair(key, value);
        }
        let bytes = self.fetch_page(url, token, deadline).await?;
        let body = std::str::from_utf8(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if body.contains(token.secret()) {
            return Err(SourceError::InvalidResponse);
        }
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Reads the workplace the Audit token belongs to and refuses any other workplace.
    pub(super) async fn workplace(
        &self,
        token: &AuthToken,
        target: &str,
        deadline: Instant,
    ) -> Result<Workplace, SourceError> {
        let page: WorkplacePage = self
            .read(
                WORKPLACE_PATH,
                &[("settings", "true".to_owned())],
                token,
                deadline,
            )
            .await?;
        let workplace = page.workplace;
        if workplace.id != target {
            return Err(SourceError::NotFound);
        }
        if !workplace
            .name
            .as_deref()
            .is_none_or(|name| plain_text(name, NAME_MAX))
        {
            return Err(SourceError::InvalidResponse);
        }
        Ok(workplace)
    }

    /// Reads the workplace and every member with their MFA and SSO state.
    pub(super) async fn collect_members(
        &self,
        token: &AuthToken,
        target: &str,
        deadline: Instant,
        data: &mut Data,
    ) -> Result<(), SourceError> {
        data.workplace = Some(self.workplace(token, target, deadline).await?);
        let mut seen = BTreeSet::new();
        let mut last_page = None;
        for page_number in 1..=MAX_PAGES {
            let users = self.users_page(page_number, token, deadline).await?;
            if users.is_empty() {
                last_page = Some(page_number - 1);
                break;
            }
            let seen_before = seen.len();
            for user in users {
                let member = user.member().ok_or(SourceError::InvalidResponse)?;
                if seen.insert(member.id.clone()) {
                    data.members.push(member);
                }
            }
            if seen.len() == seen_before {
                return Err(SourceError::PaginationGap);
            }
        }
        let last_page = last_page.ok_or(SourceError::PaginationGap)?;
        if data.members.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        // Read once more, for the reason given in `list_pages`.
        let mut missed = false;
        for page_number in 1..=last_page {
            for user in self.users_page(page_number, token, deadline).await? {
                let member = user.member().ok_or(SourceError::InvalidResponse)?;
                if seen.insert(member.id.clone()) {
                    data.members.push(member);
                    missed = true;
                }
            }
        }
        if missed {
            return Err(SourceError::PaginationGap);
        }
        Ok(())
    }

    async fn users_page(
        &self,
        page_number: usize,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<Vec<WorkplaceUser>, SourceError> {
        let page: UsersPage = self
            .read(
                USERS_PATH,
                &[
                    ("settings", "true".to_owned()),
                    ("page", page_number.to_string()),
                ],
                token,
                deadline,
            )
            .await?;
        Ok(page.workplace_users)
    }

    /// Reads a listing page by page into `all` until Doppler returns an empty page.
    ///
    /// Doppler states no total. An entry deleted while the pages were read moved one not read yet
    /// onto an earlier page, so every page that held entries is read once more: an entry that is
    /// new there was missed. The last one too, because the empty page after it may have held that
    /// entry. What was read stays in `all` when this fails.
    async fn list_pages<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: &AuthToken,
        deadline: Instant,
        items: impl Fn(T) -> Vec<serde_json::Value>,
        all: &mut Vec<serde_json::Value>,
    ) -> Result<(), SourceError> {
        let mut seen = BTreeSet::new();
        let mut last_page = None;
        for page_number in 1..=MAX_PAGES {
            let page = items(self.page(path, page_number, token, deadline).await?);
            // Doppler documents a default page size but no maximum, so a short page does not
            // prove the end: only an empty page does. A page without anything new means the
            // endpoint ignored the page number.
            if page.is_empty() {
                last_page = Some(page_number - 1);
                break;
            }
            if add_new(page, &mut seen, all)? == 0 {
                return Err(SourceError::PaginationGap);
            }
        }
        let last_page = last_page.ok_or(SourceError::PaginationGap)?;
        let mut missed = 0;
        for page_number in 1..=last_page {
            let page = items(self.page(path, page_number, token, deadline).await?);
            missed += add_new(page, &mut seen, all)?;
        }
        if missed > 0 {
            return Err(SourceError::PaginationGap);
        }
        Ok(())
    }

    async fn page<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        page_number: usize,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        self.read(
            path,
            &[
                ("page", page_number.to_string()),
                ("per_page", PER_PAGE.to_string()),
            ],
            token,
            deadline,
        )
        .await
    }

    /// Reads every service account and the API tokens of each into `accounts`, after checking that
    /// the token belongs to the connected workplace. What was read stays there when this fails.
    pub(super) async fn collect_service_accounts(
        &self,
        token: &AuthToken,
        target: &str,
        deadline: Instant,
        accounts: &mut Vec<ServiceAccount>,
    ) -> Result<(), SourceError> {
        let me: Me = self.read(ME_PATH, &[], token, deadline).await?;
        if me.workplace.slug != target {
            return Err(SourceError::NotFound);
        }
        let mut listed = Vec::new();
        let mut complete = self
            .list_pages(
                SERVICE_ACCOUNTS_PATH,
                token,
                deadline,
                |p: ServiceAccountsPage| p.service_accounts,
                &mut listed,
            )
            .await;
        for value in listed {
            let listed: ListedServiceAccount =
                serde_json::from_value(value).map_err(|_| SourceError::InvalidResponse)?;
            if !valid_doppler_id(&listed.slug) || !plain_text(&listed.name, NAME_MAX) {
                return Err(SourceError::InvalidResponse);
            }
            let path = format!(
                "{SERVICE_ACCOUNTS_PATH}/service_account/{}/tokens",
                listed.slug
            );
            let mut values = Vec::new();
            let tokens_read = self
                .list_pages(
                    &path,
                    token,
                    deadline,
                    |p: TokensPage| p.api_tokens,
                    &mut values,
                )
                .await;
            let mut tokens = Vec::new();
            for value in values {
                let api_token: ApiToken =
                    serde_json::from_value(value).map_err(|_| SourceError::InvalidResponse)?;
                if !valid_doppler_id(&api_token.slug) || !plain_text(&api_token.name, NAME_MAX) {
                    return Err(SourceError::InvalidResponse);
                }
                tokens.push(api_token);
            }
            accounts.push(ServiceAccount {
                slug: listed.slug,
                name: listed.name,
                tokens,
            });
            // A gap leaves the other accounts readable; after any other failure they are not.
            match tokens_read {
                Ok(()) => {}
                Err(SourceError::PaginationGap) => complete = complete.and(tokens_read),
                Err(error) => return Err(error),
            }
        }
        complete
    }
}

/// Adds the entries of `page` whose slug was not seen yet to `all`, and says how many those were.
fn add_new(
    page: Vec<serde_json::Value>,
    seen: &mut BTreeSet<String>,
    all: &mut Vec<serde_json::Value>,
) -> Result<usize, SourceError> {
    let before = all.len();
    for item in page {
        let slug = item
            .get("slug")
            .and_then(serde_json::Value::as_str)
            .ok_or(SourceError::InvalidResponse)?;
        if seen.insert(slug.to_owned()) {
            all.push(item);
        }
    }
    Ok(all.len() - before)
}

#[derive(Deserialize)]
struct Me {
    workplace: MeWorkplace,
}

#[derive(Deserialize)]
struct MeWorkplace {
    slug: String,
}

#[derive(Deserialize)]
struct WorkplacePage {
    workplace: Workplace,
}

/// The workplace as the Audit API reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workplace {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub saml_enabled: Option<bool>,
    #[serde(default)]
    pub scim_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct UsersPage {
    workplace_users: Vec<WorkplaceUser>,
}

#[derive(Deserialize)]
struct WorkplaceUser {
    id: String,
    access: String,
    user: UserFields,
}

#[derive(Deserialize)]
struct UserFields {
    email: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    mfa_enabled: Option<bool>,
    #[serde(default)]
    saml_sso_enabled: Option<bool>,
    #[serde(default)]
    thirdparty_sso_enabled: Option<bool>,
}

impl WorkplaceUser {
    fn member(self) -> Option<Member> {
        let email_ok = self.user.email.len() <= open_compliance_core::limits::EMAIL_MAX
            && self
                .user
                .email
                .split_once('@')
                .is_some_and(|(l, r)| !l.is_empty() && !r.is_empty() && !r.contains('@'))
            && !self.user.email.contains(char::is_whitespace)
            && plain_text(&self.user.email, open_compliance_core::limits::EMAIL_MAX);
        if !valid_doppler_id(&self.id) || !valid_doppler_id(&self.access) || !email_ok {
            return None;
        }
        let name = self
            .user
            .name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty() && plain_text(name, NAME_MAX));
        Some(Member {
            id: self.id,
            email: self.user.email,
            name,
            access: self.access,
            mfa: self.user.mfa_enabled,
            saml_sso: self.user.saml_sso_enabled,
            thirdparty_sso: self.user.thirdparty_sso_enabled,
        })
    }
}

#[derive(Deserialize)]
struct ServiceAccountsPage {
    service_accounts: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct ListedServiceAccount {
    slug: String,
    name: String,
}

#[derive(Deserialize)]
struct TokensPage {
    api_tokens: Vec<serde_json::Value>,
}

/// Everything one run read.
#[derive(Default, Serialize, Deserialize)]
pub struct Data {
    pub workplace: Option<Workplace>,
    pub members: Vec<Member>,
    /// `None` when no service account token is configured.
    pub service_accounts: Option<Vec<ServiceAccount>>,
}

/// One workplace member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    /// The workplace role, such as `owner`, `admin` or `collaborator`.
    pub access: String,
    pub mfa: Option<bool>,
    pub saml_sso: Option<bool>,
    pub thirdparty_sso: Option<bool>,
}

/// One service account and its API tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub slug: String,
    pub name: String,
    pub tokens: Vec<ApiToken>,
}

/// One service account API token; the token value is never returned by this listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    pub slug: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}
