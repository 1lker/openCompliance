//! Bounded GET requests to the fixed Anthropic origin. Never follow response links.
use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::Utc;
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;

use super::rules::SourceError;

/// The longest part of Anthropic's own refusal message the server log keeps.
const REFUSAL_MESSAGE_MAX: usize = 300;

/// Organization endpoint for API key metadata.
const API_KEYS: &str = "api_keys";
/// Repeated query parameter required to include admin keys.
const KEY_TYPES: &str = "key_types[]";
/// Anthropic's specific refusal for credentials with restricted key visibility.
const KEY_TYPE_REFUSAL: &str = "This credential can list only some types of API key";
/// Types available without permission to list legacy admin keys.
const NON_ADMIN_TYPES: [&str; 3] = ["user", "service_account", "legacy_workspace"];
/// Admin keys are omitted unless explicitly requested.
const ADMIN_TYPE: &str = "legacy_admin";

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum KeyScope {
    #[default]
    All,
    NonAdmin,
}

impl KeyScope {
    fn types(self) -> impl Iterator<Item = &'static str> {
        NON_ADMIN_TYPES
            .into_iter()
            .chain(matches!(self, Self::All).then_some(ADMIN_TYPE))
    }

    pub(super) fn summary(self) -> String {
        let listed = self.types().collect::<Vec<_>>().join(", ");
        match self {
            Self::All => format!("Listed key types: {listed}."),
            Self::NonAdmin => format!(
                "Listed key types: {listed}. This credential cannot list {ADMIN_TYPE} keys, so they were not assessed."
            ),
        }
    }
}

/// Which read Anthropic refused and what it said, kept in the receipt so the page can show it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Refusal {
    /// The organization path that was refused, such as `api_keys`.
    pub read: String,
    /// Anthropic's own message, at most [`REFUSAL_MESSAGE_MAX`] characters; empty when it sent
    /// none or it could hold a key.
    pub message: String,
}

/// Logs why Anthropic refused a read, in Anthropic's own words, so an operator can tell which
/// read the key may not make. The message is dropped when it could hold a key.
async fn refusal(read: &str, response: reqwest::Response, deadline: Instant) -> Refusal {
    use open_compliance_core::connector_response_limit::read_response_body;
    let status = response.status().as_u16();
    let body = read_response_body(response, Some(deadline), None)
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let error = body.as_ref().map(|body| &body["error"]);
    let kind = error
        .and_then(|error| error["type"].as_str())
        .unwrap_or_default();
    let message: String = error
        .and_then(|error| error["message"].as_str())
        .filter(|message| !message.contains("sk-ant-"))
        .unwrap_or_default()
        .chars()
        .take(REFUSAL_MESSAGE_MAX)
        .collect();
    tracing::warn!(read, status, kind, message, "Anthropic refused a read");
    Refusal {
        read: read.to_owned(),
        message,
    }
}

/// Anthropic auth token held in memory only for one run; never prints and is wiped on drop.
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
    /// Reject ordinary API keys and values with internal whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if !trimmed.starts_with("sk-ant-admin")
            || trimmed.len() <= 12
            || !trimmed.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return None;
        }
        let mut formatted = trimmed.to_owned();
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

#[derive(Clone)]
pub struct Anthropic {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Anthropic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Anthropic")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Anthropic {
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
        read: &str,
        url: Url,
        token: &AuthToken,
        deadline: Instant,
        refused: &mut Option<Refusal>,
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
                .header("anthropic-version", "2023-06-01")
                .header("x-api-key", token.header_value()?);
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
                StatusCode::BAD_REQUEST if read == API_KEYS => {
                    let reason = refusal(read, response, deadline).await;
                    if reason.message.starts_with(KEY_TYPE_REFUSAL) {
                        *refused = Some(reason);
                        return Err(SourceError::PermissionDenied);
                    }
                    return Err(SourceError::Unavailable);
                }
                StatusCode::UNAUTHORIZED => {
                    *refused = Some(refusal(read, response, deadline).await);
                    return Err(SourceError::Authentication);
                }
                StatusCode::FORBIDDEN => {
                    *refused = Some(refusal(read, response, deadline).await);
                    return Err(SourceError::PermissionDenied);
                }
                StatusCode::NOT_FOUND => {
                    *refused = Some(refusal(read, response, deadline).await);
                    return Err(SourceError::NotFound);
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

    async fn read(
        &self,
        read: &str,
        url: Url,
        token: &AuthToken,
        deadline: Instant,
        refused: &mut Option<Refusal>,
    ) -> Result<serde_json::Value, SourceError> {
        let bytes = self.fetch_page(read, url, token, deadline, refused).await?;
        let body = std::str::from_utf8(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if body.contains(&token.0) {
            return Err(SourceError::InvalidResponse);
        }
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    async fn list<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        key_scope: Option<KeyScope>,
        token: &AuthToken,
        deadline: Instant,
        refused: &mut Option<Refusal>,
    ) -> Result<Vec<T>, SourceError> {
        let mut records = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor = None;
        for _ in 0..1000 {
            let mut url = self.origin.clone();
            url.set_path(&format!("/v1/organizations/{path}"));
            url.query_pairs_mut().append_pair("limit", "100");
            if let Some(scope) = key_scope {
                for kind in scope.types() {
                    url.query_pairs_mut().append_pair(KEY_TYPES, kind);
                }
            }
            if let Some(id) = cursor.as_deref() {
                url.query_pairs_mut().append_pair("after_id", id);
            }
            let page: Page =
                serde_json::from_value(self.read(path, url, token, deadline, refused).await?)
                    .map_err(|_| SourceError::InvalidResponse)?;
            let mut last = None;
            for item in page.data {
                let id = item["id"]
                    .as_str()
                    .filter(|id| valid_anthropic_id(id))
                    .ok_or(SourceError::InvalidResponse)?;
                if !seen.insert(id.to_owned()) {
                    return Err(SourceError::PaginationGap);
                }
                last = Some(id.to_owned());
                records
                    .push(serde_json::from_value(item).map_err(|_| SourceError::InvalidResponse)?);
            }
            if !page.has_more {
                return Ok(records);
            }
            if last.is_none() || last != page.last_id {
                return Err(SourceError::PaginationGap);
            }
            cursor = last;
        }
        Err(SourceError::PaginationGap)
    }

    /// Reads the organization, its members and invitations, then its API keys. A refused or
    /// failed member read fails the whole run; a failed API key read comes back as `Ok(Some(_))`
    /// so the leaver test still decides on the members it read: an Enterprise Admin API key made in
    /// claude.ai reads members and invitations but not API keys.
    pub(super) async fn collect(
        &self,
        token: &AuthToken,
        target: &str,
        deadline: Instant,
        data: &mut Data,
    ) -> Result<Option<SourceError>, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("/v1/organizations/me");
        let refused = &mut data.refusal;
        let org = self.read("me", url, token, deadline, refused).await?;
        if org["id"] != target || org["type"] != "organization" {
            return Err(SourceError::NotFound);
        }
        data.organization_name = org["name"].as_str().map(str::to_owned);
        let users: Vec<Account> = self.list("users", None, token, deadline, refused).await?;
        let invites: Vec<Account> = self.list("invites", None, token, deadline, refused).await?;
        if users.is_empty()
            || users.iter().chain(&invites).any(|a| !a.valid())
            || invites.iter().any(|a| {
                !matches!(
                    a.status.as_deref(),
                    Some("accepted" | "deleted" | "expired" | "pending")
                ) || a.expires_at.is_none()
            })
            || users.iter().any(|a| a.status.is_some())
        {
            return Err(SourceError::InvalidResponse);
        }
        let mut scope = KeyScope::All;
        let mut keys = self
            .list::<Key>(API_KEYS, Some(scope), token, deadline, refused)
            .await;
        if matches!(keys, Err(SourceError::PermissionDenied))
            && refused
                .as_ref()
                .is_some_and(|r| r.message.starts_with(KEY_TYPE_REFUSAL))
        {
            // Restart pagination under the original deadline. Never mix scopes or cursors.
            *refused = None;
            scope = KeyScope::NonAdmin;
            keys = self
                .list(API_KEYS, Some(scope), token, deadline, refused)
                .await;
        }
        let keys = match keys {
            Ok(keys) if keys.iter().any(|key| !key.valid()) => Err(SourceError::InvalidResponse),
            read => read,
        };
        let (keys, keys_error) = match keys {
            Ok(keys) => {
                data.key_scope = scope;
                (keys, None)
            }
            Err(error) => (Vec::new(), Some(error)),
        };
        data.users = users;
        data.invites = invites;
        data.keys = keys;
        Ok(keys_error)
    }
}

pub(super) fn valid_anthropic_id(id: &str) -> bool {
    if id.len() > 128 || id.contains("sk-ant-") {
        return false;
    }
    // Anthropic also accepts mixed case and IDs longer than the workspace limit.
    if id.len() <= open_compliance_core::limits::ID_MAX
        && !id.bytes().any(|b| b.is_ascii_uppercase())
    {
        return crate::valid_id(id);
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[derive(Deserialize)]
struct Page {
    data: Vec<serde_json::Value>,
    has_more: bool,
    last_id: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Data {
    /// The organization's name as Anthropic reported it, to name the account on screens.
    #[serde(default)]
    pub organization_name: Option<String>,
    pub users: Vec<Account>,
    pub invites: Vec<Account>,
    pub keys: Vec<Key>,
    /// Older receipts always requested all four types.
    #[serde(default)]
    pub(super) key_scope: KeyScope,
    /// The read Anthropic refused, if one was.
    #[serde(default)]
    pub refusal: Option<Refusal>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub email: String,
    role: String,
    pub status: Option<String>,
    pub expires_at: Option<chrono::DateTime<Utc>>,
}
impl Account {
    fn valid(&self) -> bool {
        self.email.len() <= open_compliance_core::limits::EMAIL_MAX
            && self
                .email
                .split_once('@')
                .is_some_and(|(l, r)| !l.is_empty() && !r.is_empty() && !r.contains('@'))
            && !self.email.contains(char::is_whitespace)
            && !self.email.contains("sk-ant-")
            && valid_anthropic_id(&self.role)
    }
}
impl crate::connector_contract::leavers::Account for Account {
    type Inactive = ();
    fn id(&self) -> &str {
        &self.id
    }
    fn emails(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.email.as_str())
    }
    fn inactive(&self) -> Option<()> {
        None
    }
}

#[derive(Serialize, Deserialize)]
pub struct Key {
    pub id: String,
    pub status: String,
    pub created_at: chrono::DateTime<Utc>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    created_by: Option<Creator>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub principal: Option<Principal>,
}
#[derive(Serialize, Deserialize)]
struct Creator {
    id: String,
    r#type: String,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Principal {
    UserActor { user_id: String },
    ServiceAccountActor { service_account_id: String },
}
impl Key {
    fn valid(&self) -> bool {
        matches!(
            self.status.as_str(),
            "active" | "inactive" | "archived" | "expired"
        ) && self.created_by.as_ref().is_none_or(|c| {
            valid_anthropic_id(&c.id) && matches!(c.r#type.as_str(), "user" | "service_account")
        }) && match &self.principal {
            None => true,
            Some(Principal::UserActor { user_id }) => valid_anthropic_id(user_id),
            Some(Principal::ServiceAccountActor { service_account_id }) => {
                valid_anthropic_id(service_account_id)
            }
        }
    }
}
