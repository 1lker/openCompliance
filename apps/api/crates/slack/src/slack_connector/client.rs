//! The Slack Web API calls the connector makes. Every call is a read, apart from `auth.revoke`,
//! which only withdraws the connector's own token on disconnect.

use std::{fmt, time::Duration};

use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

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
/// `admin.users.list` arguments that return the organization's admins and owners: admins alone
/// leaves owners out, both together return both.
const ADMINS_AND_OWNERS: [(&str, &str); 2] =
    [("include_admins", "true"), ("include_owners", "true")];
/// `admin.users.list` defaults `is_active` to true, so reading deactivated users and their
/// `deactivated_ts` on Enterprise requires passing `is_active=false`.
const DEACTIVATED_USERS: [(&str, &str); 1] = [("is_active", "false")];

/// Why a Slack call gave no usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlackError {
    /// The token is missing, revoked or refused.
    Authentication,
    /// The token lacks a scope the call needs.
    MissingScope,
    /// The call is not available on this Slack plan.
    Plan,
    RateLimited,
    Unavailable,
    InvalidResponse,
    /// A Slack response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
    /// A member list with no active person: the person who installed the app is always one, so
    /// the read went wrong.
    NoActiveMembers,
}

impl SlackError {
    /// Classifies Slack Web API error codes, including the permission and plan errors documented
    /// for `admin.users.list`:
    /// <https://docs.slack.dev/reference/methods/admin.users.list>
    fn from_code(code: &str) -> Self {
        match code {
            "not_authed" | "invalid_auth" | "token_revoked" | "token_expired"
            | "account_inactive" => Self::Authentication,
            "missing_scope"
            | "no_permission"
            | "not_allowed_token_type"
            | "not_an_admin"
            | "access_denied"
            | "team_access_not_granted" => Self::MissingScope,
            "paid_only"
            | "enterprise_is_restricted"
            | "team_not_on_enterprise"
            | "feature_not_enabled"
            | "not_an_enterprise" => Self::Plan,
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
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
            Self::NoActiveMembers => "Slack listed no active member",
        })
    }
}

impl std::error::Error for SlackError {}

/// A Slack user token. Its value never prints.
#[derive(Clone, PartialEq, Eq)]
pub struct UserToken(String);

impl fmt::Debug for UserToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UserToken(..)")
    }
}

impl UserToken {
    /// A user token as Slack issues it: `xoxp-` followed by visible characters.
    pub fn parse(value: &str) -> Option<Self> {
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
pub struct Identity {
    pub team_id: String,
    pub(crate) team_name: String,
    /// Present when the workspace belongs to a Slack Enterprise organization.
    pub(crate) enterprise_id: Option<String>,
    pub granted_scopes: Vec<String>,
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

/// Profile fields `users.list` carries when `users:read.email` is granted.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub(crate) struct Profile {
    #[serde(default)]
    pub(crate) email: Option<String>,
}

/// One member as `users.list` describes it. `has_2fa` is only present for admin callers, and
/// `profile.email` requires `users:read.email`.
///
/// Non-human and Slack Connect stranger flags (`is_bot`, `is_app_user`, `is_workflow_bot`,
/// `is_stranger`) follow Slack's `users.list` and User object references:
/// - <https://docs.slack.dev/reference/methods/users.list>
/// - <https://docs.slack.dev/reference/objects/user-object>
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Member {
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
    pub(crate) is_app_user: bool,
    #[serde(default)]
    pub(crate) is_workflow_bot: bool,
    #[serde(default)]
    pub(crate) is_stranger: bool,
    #[serde(default)]
    pub(crate) is_admin: Option<bool>,
    #[serde(default)]
    pub(crate) is_owner: Option<bool>,
    #[serde(default)]
    pub(crate) is_primary_owner: Option<bool>,
    #[serde(default)]
    pub(crate) is_restricted: bool,
    #[serde(default)]
    pub(crate) is_ultra_restricted: bool,
    #[serde(default)]
    pub(crate) has_2fa: Option<bool>,
    #[serde(default)]
    pub(crate) profile: Option<Profile>,
}

/// One user as `admin.users.list` describes it on an Enterprise organization install:
/// <https://docs.slack.dev/reference/methods/admin.users.list>
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AdminUser {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) email: Option<String>,
    #[serde(default)]
    pub(crate) is_active: Option<bool>,
    #[serde(default)]
    pub(crate) is_bot: bool,
    #[serde(default)]
    pub(crate) is_app_user: bool,
    #[serde(default)]
    pub(crate) is_workflow_bot: bool,
    #[serde(default)]
    pub(crate) is_stranger: bool,
    #[serde(default)]
    pub(crate) deactivated_ts: Option<i64>,
    #[serde(default)]
    pub(crate) has_2fa: Option<bool>,
    #[serde(default)]
    pub(crate) has_sso: Option<bool>,
}

impl AdminUser {
    /// A human workspace member, active or deactivated: not a bot, app user, workflow bot,
    /// Slack Connect stranger, or Slackbot.
    pub(crate) fn person(&self) -> bool {
        !self.is_bot
            && !self.is_app_user
            && !self.is_workflow_bot
            && !self.is_stranger
            && self.id != SLACKBOT
    }

    pub(crate) fn email(&self) -> Option<&str> {
        self.email
            .as_deref()
            .map(str::trim)
            .filter(|email| !email.is_empty())
    }
}

/// Every user `admin.users.list` returned, and the error that stopped it early, if any.
#[derive(Debug, Default)]
pub struct AdminListing {
    pub users: Vec<AdminUser>,
    pub error: Option<SlackError>,
}

impl Member {
    /// A human workspace member, active or deactivated: not a bot, app user, workflow bot,
    /// Slack Connect stranger, or Slackbot.
    pub(crate) fn person(&self) -> bool {
        !self.is_bot
            && !self.is_app_user
            && !self.is_workflow_bot
            && !self.is_stranger
            && self.id != SLACKBOT
    }

    /// An active human workspace member: not deactivated and [`Self::person`].
    pub(crate) fn active_person(&self) -> bool {
        !self.deleted && self.person()
    }

    pub(crate) fn email(&self) -> Option<&str> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.email.as_deref())
            .map(str::trim)
            .filter(|email| !email.is_empty())
    }

    pub(crate) fn privileged(&self) -> bool {
        self.roles().contains(&Some(true))
    }

    /// Whether Slack left out a role flag and named no role, so the member may be an owner or
    /// admin. Slack leaves the flags out for deactivated members, whom no role test counts, and
    /// its User object reference says that data may not be present for others either. A guest is
    /// never an owner or admin, so a guest's role is known without them.
    pub(crate) fn role_unstated(&self) -> bool {
        let guest = self.is_restricted || self.is_ultra_restricted;
        !guest && !self.privileged() && self.roles().contains(&None)
    }

    fn roles(&self) -> [Option<bool>; 3] {
        [self.is_admin, self.is_owner, self.is_primary_owner]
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
pub struct Listing {
    pub members: Vec<Member>,
    pub error: Option<SlackError>,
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
pub struct Slack {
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
    pub fn new(origin: Url) -> Result<Self, SlackError> {
        let http = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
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
        self.send(method, token, form)
            .await
            .map_err(|refusal| refusal.error)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: &str,
        token: Option<&UserToken>,
        form: &[(&str, &str)],
    ) -> Result<(T, Option<String>), Refusal> {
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
        let response = request
            .send()
            .await
            .map_err(|_| Refusal::from(SlackError::Unavailable))?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::TOO_MANY_REQUESTS => {
                return Err(Refusal {
                    error: SlackError::RateLimited,
                    retry_after: retry_after(response.headers()),
                });
            }
            _ => return Err(SlackError::Unavailable.into()),
        }
        let granted = response
            .headers()
            .get(GRANTED_SCOPES_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = open_compliance_core::connector_response_limit::read_response_body(
            response, None, None,
        )
        .await
        .map_err(|err| match err {
            open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                SlackError::ResponseTooLarge
            }
            open_compliance_core::connector_response_limit::BodyReadError::TimedOut
            | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                SlackError::Unavailable
            }
        })?;
        let envelope: Envelope =
            serde_json::from_slice(&body).map_err(|_| SlackError::InvalidResponse)?;
        if !envelope.ok {
            return Err(
                SlackError::from_code(envelope.error.as_deref().unwrap_or_default()).into(),
            );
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
    pub async fn identify(&self, token: &UserToken) -> Result<Identity, SlackError> {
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
    /// an org-level token lists; a workspace token ignores it. A rate-limited page is asked again
    /// after the wait Slack names in `Retry-After`, while that wait ends before `deadline`.
    async fn paged<P: Page>(
        &self,
        method: &str,
        token: &UserToken,
        query: Query<'_>,
        deadline: Instant,
    ) -> (Vec<P::Item>, Option<SlackError>) {
        let mut items = Vec::new();
        let mut cursor = String::new();
        loop {
            let mut form: Vec<(&str, &str)> = query.arguments.to_vec();
            if let Some(limit) = query.limit {
                form.push(("limit", limit));
            }
            if let Some(team) = query.team {
                form.push(("team_id", team));
            }
            if !cursor.is_empty() {
                form.push(("cursor", cursor.as_str()));
            }
            match self.send::<P>(method, Some(token), &form).await {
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
                Err(Refusal {
                    error: SlackError::RateLimited,
                    retry_after: Some(wait),
                }) if Instant::now() + wait <= deadline => tokio::time::sleep(wait).await,
                Err(refusal) => return (items, Some(refusal.error)),
            }
        }
    }

    /// Every member of the workspace (`users.list`). A complete list with no active person is
    /// not a reading of the workspace.
    pub async fn members(
        &self,
        token: &UserToken,
        team: Option<&str>,
        deadline: Instant,
    ) -> Listing {
        let query = Query {
            limit: Some(USERS_PAGE_LIMIT),
            team,
            arguments: &[],
        };
        let (members, error) = self
            .paged::<UsersPage>("users.list", token, query, deadline)
            .await;
        let error = error.or_else(|| {
            (!members.iter().any(Member::active_person)).then_some(SlackError::NoActiveMembers)
        });
        Listing { members, error }
    }

    /// Every user of the workspace with their two-factor and SSO state (`admin.users.list`,
    /// Enterprise organization installs with `admin.users:read` only), at Slack's default
    /// page size.
    pub async fn admin_users(
        &self,
        token: &UserToken,
        team: Option<&str>,
        deadline: Instant,
    ) -> AdminListing {
        self.admin_listing(token, team, &[], deadline).await
    }

    /// The organization's admins and owners with their two-factor and SSO state
    /// (`admin.users.list` with `include_admins` and `include_owners`).
    pub async fn admins_and_owners(
        &self,
        token: &UserToken,
        team: Option<&str>,
        deadline: Instant,
    ) -> AdminListing {
        self.admin_listing(token, team, &ADMINS_AND_OWNERS, deadline)
            .await
    }

    /// Deactivated users of the workspace with `is_active` false and `deactivated_ts`
    /// (`admin.users.list` with `is_active=false`, Enterprise organization installs only).
    pub async fn deactivated_admin_users(
        &self,
        token: &UserToken,
        team: Option<&str>,
        deadline: Instant,
    ) -> AdminListing {
        self.admin_listing(token, team, &DEACTIVATED_USERS, deadline)
            .await
    }

    async fn admin_listing(
        &self,
        token: &UserToken,
        team: Option<&str>,
        arguments: &[(&str, &str)],
        deadline: Instant,
    ) -> AdminListing {
        let query = Query {
            limit: None,
            team,
            arguments,
        };
        let (users, error) = self
            .paged::<AdminUsersPage>("admin.users.list", token, query, deadline)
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

/// Why a call gave no usable answer, with the wait Slack asked for when it limited requests.
struct Refusal {
    error: SlackError,
    retry_after: Option<Duration>,
}

impl From<SlackError> for Refusal {
    fn from(error: SlackError) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

/// The wait a rate-limited answer names, in whole seconds as Slack sends it.
fn retry_after(headers: &header::HeaderMap) -> Option<Duration> {
    headers
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

/// What a listing asks on every page besides the cursor.
#[derive(Clone, Copy)]
struct Query<'a> {
    limit: Option<&'a str>,
    team: Option<&'a str>,
    arguments: &'a [(&'a str, &'a str)],
}

/// The URL an operator opens to approve the install with the given user scopes.
pub fn authorize_url(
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
