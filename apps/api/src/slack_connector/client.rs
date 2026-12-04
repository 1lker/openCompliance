//! The Slack Web API calls the connector makes. Every call is a read, apart from `auth.revoke`,
//! which only withdraws the connector's own token on disconnect.

use std::fmt;

use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use url::Url;

use crate::oidc_provider::REQUEST_TIMEOUT;

/// Where the Slack Web API answers.
pub(crate) const API_ORIGIN: &str = "https://slack.com/api/";
/// Where an operator approves the install.
pub(crate) const AUTHORIZE_URL: &str = "https://slack.com/oauth/v2/authorize";
/// Members per `users.list` page: Slack recommends no more than 200 per call.
const USERS_PAGE_LIMIT: &str = "200";
/// The response header in which Slack lists the scopes a token holds.
const GRANTED_SCOPES_HEADER: &str = "x-oauth-scopes";
/// Slackbot is listed in `users.list` as a member with `is_bot` false.
const SLACKBOT: &str = "USLACKBOT";

/// Why a Slack call gave no usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlackError {
    /// The token is missing, revoked or refused.
    Authentication,
    /// The token lacks a scope the call needs.
    MissingScope,
    /// The call is not available on this Slack plan.
    Plan,
    RateLimited,
    Unavailable,
    InvalidResponse,
}

impl SlackError {
    fn from_code(code: &str) -> Self {
        match code {
            "not_authed" | "invalid_auth" | "token_revoked" | "token_expired"
            | "account_inactive" => Self::Authentication,
            "missing_scope" | "no_permission" | "not_allowed_token_type" => Self::MissingScope,
            "paid_only" | "enterprise_is_restricted" | "team_not_on_enterprise" => Self::Plan,
            "ratelimited" => Self::RateLimited,
            _ => Self::Unavailable,
        }
    }
}

impl fmt::Display for SlackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Authentication => "Slack refused the connector's token",
            Self::MissingScope => "the Slack token lacks a scope this call needs",
            Self::Plan => "this Slack plan does not offer the call",
            Self::RateLimited => "Slack limited requests",
            Self::Unavailable => "Slack was unavailable",
            Self::InvalidResponse => "Slack returned an answer the connector could not read",
        })
    }
}

impl std::error::Error for SlackError {}

/// A Slack user token. Its value never prints.
#[derive(Clone)]
pub(crate) struct UserToken(String);

impl fmt::Debug for UserToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UserToken(..)")
    }
}

impl UserToken {
    /// A user token as Slack issues it: `xoxp-` followed by visible characters.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        (value.starts_with("xoxp-")
            && value.len() <= MAX_TOKEN_LENGTH
            && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(value.to_owned()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    fn bearer(&self) -> Result<header::HeaderValue, SlackError> {
        let mut value = header::HeaderValue::from_str(&format!("Bearer {}", self.0))
            .map_err(|_| SlackError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// The longest token the connector accepts.
const MAX_TOKEN_LENGTH: usize = 8192;

/// Who and where a token belongs to, as `auth.test` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) team_id: String,
    pub(crate) team_name: String,
    /// Present when the workspace belongs to a Slack Enterprise organization.
    pub(crate) enterprise_id: Option<String>,
    pub(crate) granted_scopes: Vec<String>,
}

/// What an approved install returned. An org-level install into an Enterprise organization
/// names the organization and may name no workspace.
#[derive(Debug)]
pub(crate) struct Install {
    pub(crate) token: UserToken,
    pub(crate) team_id: Option<String>,
    pub(crate) enterprise_id: Option<String>,
    pub(crate) granted_scopes: Vec<String>,
}

impl Install {
    /// Whether the install is for the expected workspace or its Enterprise organization.
    pub(crate) fn belongs_to(&self, expected: &str) -> bool {
        self.team_id.as_deref() == Some(expected) || self.enterprise_id.as_deref() == Some(expected)
    }
}

/// One member as `users.list` describes it. `has_2fa` is only present for admin callers.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct Member {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) real_name: Option<String>,
    #[serde(default)]
    pub(crate) deleted: bool,
    #[serde(default)]
    pub(crate) is_bot: bool,
    #[serde(default)]
    pub(crate) is_admin: bool,
    #[serde(default)]
    pub(crate) is_owner: bool,
    #[serde(default)]
    pub(crate) is_primary_owner: bool,
    #[serde(default)]
    pub(crate) has_2fa: Option<bool>,
}

/// One user as `admin.users.list` describes it on an Enterprise organization install.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct AdminUser {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) has_2fa: Option<bool>,
    #[serde(default)]
    pub(crate) has_sso: Option<bool>,
}

/// Every user `admin.users.list` returned, and the error that stopped it early, if any.
#[derive(Debug, Default)]
pub(crate) struct AdminListing {
    pub(crate) users: Vec<AdminUser>,
    pub(crate) error: Option<SlackError>,
}

impl Member {
    /// An active person: not deactivated, not a bot and not Slackbot.
    pub(crate) fn active_person(&self) -> bool {
        !self.deleted && !self.is_bot && self.id != SLACKBOT
    }

    pub(crate) fn privileged(&self) -> bool {
        self.is_admin || self.is_owner || self.is_primary_owner
    }

    pub(crate) fn display_name(&self) -> &str {
        self.real_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(&self.name)
    }
}

/// Every member read, and the error that stopped the listing early, if any.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub(crate) members: Vec<Member>,
    pub(crate) error: Option<SlackError>,
}

#[derive(Deserialize)]
struct Envelope {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct AuthTest {
    team_id: String,
    #[serde(default)]
    team: String,
    #[serde(default)]
    enterprise_id: Option<String>,
}

#[derive(Deserialize)]
struct AccessResponse {
    authed_user: AuthedUser,
    #[serde(default)]
    team: Option<NamedId>,
    #[serde(default)]
    enterprise: Option<NamedId>,
    #[serde(default)]
    is_enterprise_install: bool,
}

#[derive(Deserialize)]
struct AuthedUser {
    access_token: String,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize)]
struct NamedId {
    id: String,
}

/// One page of a cursor-paged Slack listing.
trait Page: DeserializeOwned {
    type Item;
    fn split(self) -> (Vec<Self::Item>, String);
}

#[derive(Deserialize)]
struct UsersPage {
    members: Vec<Member>,
    #[serde(default)]
    response_metadata: Option<Metadata>,
}

impl Page for UsersPage {
    type Item = Member;
    fn split(self) -> (Vec<Member>, String) {
        (
            self.members,
            self.response_metadata
                .map(|metadata| metadata.next_cursor)
                .unwrap_or_default(),
        )
    }
}

#[derive(Deserialize)]
struct AdminUsersPage {
    users: Vec<AdminUser>,
    #[serde(default)]
    response_metadata: Option<Metadata>,
}

impl Page for AdminUsersPage {
    type Item = AdminUser;
    fn split(self) -> (Vec<AdminUser>, String) {
        (
            self.users,
            self.response_metadata
                .map(|metadata| metadata.next_cursor)
                .unwrap_or_default(),
        )
    }
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default)]
    next_cursor: String,
}

fn scopes(list: &str) -> Vec<String> {
    let mut scopes: Vec<String> = list
        .split(',')
        .map(str::trim)
        .filter(|scope| !scope.is_empty())
        .map(str::to_owned)
        .collect();
    scopes.sort_unstable();
    scopes.dedup();
    scopes
}

/// A Slack Web API client bound to one origin.
#[derive(Clone)]
pub(crate) struct Slack {
    http: Client,
    origin: Url,
}

impl fmt::Debug for Slack {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Slack")
            .field("origin", &self.origin.as_str())
            .finish()
    }
}

impl Slack {
    pub(crate) fn new(origin: Url) -> Result<Self, SlackError> {
        let http = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SlackError::Unavailable)?;
        Ok(Self { http, origin })
    }

    pub(crate) fn production() -> Result<Self, SlackError> {
        Self::new(Url::parse(API_ORIGIN).expect("valid Slack API origin"))
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        token: Option<&UserToken>,
        form: &[(&str, &str)],
    ) -> Result<(T, Option<String>), SlackError> {
        let url = self
            .origin
            .join(method)
            .map_err(|_| SlackError::Unavailable)?;
        let mut request = self
            .http
            .post(url)
            .header(header::ACCEPT, "application/json")
            .form(form);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, token.bearer()?);
        }
        let response = request.send().await.map_err(|_| SlackError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::TOO_MANY_REQUESTS => return Err(SlackError::RateLimited),
            _ => return Err(SlackError::Unavailable),
        }
        let granted = response
            .headers()
            .get(GRANTED_SCOPES_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = response
            .bytes()
            .await
            .map_err(|_| SlackError::Unavailable)?;
        let envelope: Envelope =
            serde_json::from_slice(&body).map_err(|_| SlackError::InvalidResponse)?;
        if !envelope.ok {
            return Err(SlackError::from_code(
                envelope.error.as_deref().unwrap_or_default(),
            ));
        }
        let value = serde_json::from_slice(&body).map_err(|_| SlackError::InvalidResponse)?;
        Ok((value, granted))
    }

    /// Redeems the code of an approved install for the user token (`oauth.v2.access`).
    pub(crate) async fn exchange(
        &self,
        client_id: &str,
        client_secret: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<Install, SlackError> {
        let (access, _): (AccessResponse, _) = self
            .call(
                "oauth.v2.access",
                None,
                &[
                    ("client_id", client_id),
                    ("client_secret", client_secret),
                    ("code", code),
                    ("redirect_uri", redirect_uri),
                ],
            )
            .await?;
        let token = UserToken::parse(&access.authed_user.access_token)
            .ok_or(SlackError::InvalidResponse)?;
        let team_id = access.team.map(|team| team.id);
        let enterprise_id = access.enterprise.map(|enterprise| enterprise.id);
        if team_id.is_none() && (enterprise_id.is_none() || !access.is_enterprise_install) {
            return Err(SlackError::InvalidResponse);
        }
        Ok(Install {
            token,
            team_id,
            enterprise_id,
            granted_scopes: scopes(&access.authed_user.scope),
        })
    }

    /// The team, organization and scopes of a token (`auth.test`, which needs no scope).
    pub(crate) async fn identify(&self, token: &UserToken) -> Result<Identity, SlackError> {
        let (test, granted): (AuthTest, _) = self.call("auth.test", Some(token), &[]).await?;
        Ok(Identity {
            team_name: if test.team.trim().is_empty() {
                test.team_id.clone()
            } else {
                test.team
            },
            team_id: test.team_id,
            enterprise_id: test.enterprise_id.filter(|id| !id.is_empty()),
            granted_scopes: granted.as_deref().map(scopes).unwrap_or_default(),
        })
    }

    /// Every item of a cursor-paged listing, page by page until Slack returns an empty cursor.
    /// A failure keeps the items read so far and names the error. `team` names the workspace
    /// an org-level token lists; a workspace token ignores it.
    async fn paged<P: Page>(
        &self,
        method: &str,
        token: &UserToken,
        limit: Option<&str>,
        team: Option<&str>,
    ) -> (Vec<P::Item>, Option<SlackError>) {
        let mut items = Vec::new();
        let mut cursor = String::new();
        loop {
            let mut form = Vec::new();
            if let Some(limit) = limit {
                form.push(("limit", limit));
            }
            if let Some(team) = team {
                form.push(("team_id", team));
            }
            if !cursor.is_empty() {
                form.push(("cursor", cursor.as_str()));
            }
            match self.call::<P>(method, Some(token), &form).await {
                Ok((page, _)) => {
                    let (page, next) = page.split();
                    items.extend(page);
                    if next.is_empty() {
                        return (items, None);
                    }
                    if next == cursor {
                        return (items, Some(SlackError::InvalidResponse));
                    }
                    cursor = next;
                }
                Err(error) => return (items, Some(error)),
            }
        }
    }

    /// Every member of the workspace (`users.list`).
    pub(crate) async fn members(&self, token: &UserToken, team: Option<&str>) -> Listing {
        let (members, error) = self
            .paged::<UsersPage>("users.list", token, Some(USERS_PAGE_LIMIT), team)
            .await;
        Listing { members, error }
    }

    /// Every user of the workspace with their two-factor and SSO state (`admin.users.list`,
    /// Enterprise organization installs with `admin.users:read` only), at Slack's default
    /// page size.
    pub(crate) async fn admin_users(&self, token: &UserToken, team: Option<&str>) -> AdminListing {
        let (users, error) = self
            .paged::<AdminUsersPage>("admin.users.list", token, None, team)
            .await;
        AdminListing { users, error }
    }

    /// Withdraws the token (`auth.revoke`). An already revoked token counts as withdrawn.
    pub(crate) async fn revoke(&self, token: &UserToken) -> Result<(), SlackError> {
        match self
            .call::<serde_json::Value>("auth.revoke", Some(token), &[])
            .await
        {
            Ok(_) | Err(SlackError::Authentication) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// The URL an operator opens to approve the install with the given user scopes.
pub(crate) fn authorize_url(
    client_id: &str,
    redirect_uri: &str,
    team_id: &str,
    user_scopes: &[&str],
    state: &str,
) -> Url {
    let mut url = Url::parse(AUTHORIZE_URL).expect("valid Slack authorize URL");
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("user_scope", &user_scopes.join(","))
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("team", team_id)
        .append_pair("state", state);
    url
}
