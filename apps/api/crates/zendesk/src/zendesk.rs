//! Zendesk connector: an admin-owned OAuth client or legacy API token lists the admins and agents of one account
//! (`GET /api/v2/users`), evaluates `zendesk.team-members-two-factor@1`, and stores a receipt
//! that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub(crate) use open_compliance_connectors::email::account_email;
use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use open_compliance_connectors::saved_settings::{self, Candidate, Change, Current, Source};
use open_compliance_core::secret_wipe::WipedString;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Credential, Zendesk},
    rules::{Inputs, Parameters, Receipt, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged},
    store::{RunError, rule_scope_decided, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason, Provider,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_ZENDESK_WORKSPACE";
const SUBDOMAIN: &str = "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN";
const EMAIL: &str = "OPEN_COMPLIANCE_ZENDESK_EMAIL";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE";

const CLIENT_ID: &str = "OPEN_COMPLIANCE_ZENDESK_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE";

/// Who the credential belongs to, and the setting that names the file with it.
struct Auth {
    /// The values of [`TokenAccount::REST`]: the one of the other kind of credential is empty.
    identity: Vec<String>,
    setting: &'static str,
    file: PathBuf,
}

fn valid_client_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_graphic())
}

impl Auth {
    fn parse(read: impl Fn(&str) -> Option<String>) -> io::Result<Self> {
        let legacy = read(EMAIL).is_some() || read(API_TOKEN_FILE).is_some();
        let oauth = read(CLIENT_ID).is_some() || read(CLIENT_SECRET_FILE).is_some();
        if legacy && oauth {
            return Err(invalid_setting(
                CLIENT_ID,
                "choose either OAuth or an existing API token",
            ));
        }
        let (identity, setting) = if oauth {
            let id = read(CLIENT_ID)
                .filter(|id| valid_client_id(id))
                .ok_or_else(|| {
                    invalid_setting(CLIENT_ID, "must name the confidential OAuth client")
                })?;
            (vec![id, String::new()], CLIENT_SECRET_FILE)
        } else {
            let email = read(EMAIL)
                .as_deref()
                .and_then(account_email)
                .ok_or_else(|| {
                    invalid_setting(
                        EMAIL,
                        "must be the email address of the admin the API token belongs to",
                    )
                })?;
            (vec![String::new(), email], API_TOKEN_FILE)
        };
        let file = read(setting)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    setting,
                    "must name the Zendesk credential file on the server",
                )
            })?;
        Ok(Self {
            identity,
            setting,
            file,
        })
    }
}

/// Whether a workspace can connect with its own settings once `changes` are saved over `fields`. An
/// OAuth client and an API token each have settings of their own, and a workspace saves one kind.
pub fn valid_own_setup(fields: &[Current], changes: &[(String, Change)]) -> bool {
    let set = |key| saved_settings::set_after(fields, changes, key);
    let (client, secret) = (set(CLIENT_ID), set(CLIENT_SECRET_FILE));
    let (email, token) = (set(EMAIL), set(API_TOKEN_FILE));
    token_account::valid_setup::<Config>(fields, changes)
        && !((client || secret) && (email || token))
        && (client || !secret)
        && (email || !token)
}

/// Check the installation's initial setup against the saved and environment fields under the
/// settings lock. A saved credential can only be changed through the verified replacement path.
pub fn valid_setup(fields: &[Current], changes: &[(String, Change)]) -> bool {
    if changes
        .iter()
        .all(|(_, change)| matches!(change, Change::Clear))
    {
        let mut saved = fields.iter().filter(|f| f.source == Source::App);
        return saved.clone().count() == changes.len()
            && saved.all(|f| changes.iter().any(|(key, _)| key == f.field.key));
    }
    let candidate = Candidate(changes);
    if !candidate.only(&SETTINGS[1..])
        || fields
            .iter()
            .any(|f| f.field.secret && f.source == Source::App)
    {
        return false;
    }
    for key in [API_TOKEN_FILE, CLIENT_SECRET_FILE] {
        if candidate
            .get(key)
            .is_some_and(|value| value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()))
        {
            return false;
        }
    }
    let read = |key: &str| {
        if let Some(value) = candidate.get(key) {
            // Auth::parse needs only the presence of a secret, never its contents.
            if matches!(key, API_TOKEN_FILE | CLIENT_SECRET_FILE) {
                return Some(key.to_owned());
            }
            return Some(value.to_owned());
        }
        let field = fields
            .iter()
            .find(|f| f.field.key == key && f.source != Source::Unset)?;
        if field.field.secret {
            Some(key.to_owned())
        } else {
            field.value.clone()
        }
    };
    read(SUBDOMAIN).as_deref().and_then(subdomain).is_some() && Auth::parse(read).is_ok()
}

/// Every Zendesk deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 6] = [
    WORKSPACE,
    SUBDOMAIN,
    EMAIL,
    API_TOKEN_FILE,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "zendesk_collected";

/// The Zendesk account that one workspace reads. The OAuth client secret or API token is read when
/// each run starts, so a rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    /// See [`Auth::identity`].
    identity: Vec<String>,
    token_setting: &'static str,
    token: TokenSource,
    zendesk: Zendesk,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// A Zendesk subdomain, the `northwind` of `northwind.zendesk.com`: lower-case letters, digits
/// and hyphens, never starting or ending with a hyphen. Fixing the host to `zendesk.com` keeps
/// the credential from being sent anywhere else.
pub(crate) fn subdomain(value: &str) -> Option<String> {
    let name = value.trim().to_ascii_lowercase();
    let name = name
        .strip_prefix("https://")
        .unwrap_or(&name)
        .trim_end_matches('/')
        .strip_suffix(".zendesk.com")
        .map(str::to_owned)
        .unwrap_or_else(|| name.clone());
    ((1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-'))
    .then_some(name)
}

/// The host of a Zendesk [`subdomain`].
fn account_host(value: &str) -> Option<String> {
    Some(format!("{}.zendesk.com", subdomain(value)?))
}

/// The Zendesk connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Zendesk;

    const PROVIDER: Provider = Provider::Zendesk;
    const ACCOUNT: &'static str = SUBDOMAIN;
    const TOKEN: &'static str = CLIENT_SECRET_FILE;
    const TOKENS: &'static [&'static str] = &[CLIENT_SECRET_FILE, API_TOKEN_FILE];
    const REST: &'static [&'static str] = &[CLIENT_ID, EMAIL];
    // One of them: see `valid_own_setup`.
    const OPTIONAL: &'static [&'static str] = Self::REST;
    const ORIGIN: &'static str = "https://zendesk.com/";

    fn client(origin: Url) -> Option<Zendesk> {
        Zendesk::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        subdomain(account).is_some()
    }

    fn valid_rest(key: &str, value: &str) -> bool {
        if key == EMAIL {
            account_email(value).is_some()
        } else {
            valid_client_id(value)
        }
    }

    fn named(account: String) -> Option<String> {
        account_host(&account)
    }

    fn new(workspace: String, target: String, token: TokenSource, zendesk: Zendesk) -> Self {
        let zendesk = zendesk.at(&target);
        Self {
            workspace,
            target,
            identity: vec![String::new(); Self::REST.len()],
            token_setting: Self::TOKEN,
            token,
            zendesk,
        }
    }

    fn with_rest(self, identity: Vec<String>) -> Self {
        Self { identity, ..self }
    }

    fn rest(&self) -> &[String] {
        &self.identity
    }

    fn with_token_in(self, token_setting: &'static str) -> Self {
        Self {
            token_setting,
            ..self
        }
    }

    fn token_setting(&self) -> &'static str {
        self.token_setting
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The account the connection reads, as its host, such as `northwind.zendesk.com`.
    fn target(&self) -> &str {
        &self.target
    }

    fn token(&self) -> &TokenSource {
        &self.token
    }

    async fn run_scheduled(
        &self,
        pool: &PgPool,
        claim: &Claim,
        deadline: tokio::time::Instant,
    ) -> bool {
        run_logged(pool, self, claim, deadline, Trigger::Scheduled, None).await
    }
}

impl Config {
    async fn authenticate(
        &self,
        value: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Credential, SourceError> {
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SourceError::SecretUnreadable);
        }
        let [client, email] = self.identity.as_slice() else {
            return Err(SourceError::SecretUnreadable);
        };
        if self.token_setting == API_TOKEN_FILE {
            return Credential::new(email, value).ok_or(SourceError::SecretUnreadable);
        }
        self.zendesk
            .client_credentials(client, value, deadline)
            .await
    }

    /// Probe only the configured target and method, without recording a run.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let deadline = deadline();
        let Ok(token) = self.authenticate(value, deadline).await else {
            return false;
        };
        self.zendesk
            .list_members(&token, deadline)
            .await
            .error
            .is_none()
    }

    /// Reads the settings at startup. `None` when no Zendesk setting is present. Refuses to start
    /// without shared OIDC sign-in or in public demo mode.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, setting)
    }

    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| read(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the Zendesk connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Zendesk connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let target = read(SUBDOMAIN)
            .as_deref()
            .and_then(account_host)
            .ok_or_else(|| {
                invalid_setting(
                    SUBDOMAIN,
                    "must be the account's subdomain, the first part of its zendesk.com address",
                )
            })?;
        let auth = Auth::parse(read)?;
        let token = TokenSource::File(auth.file);
        let account = Self::new(workspace, target, token, Self::production()?)
            .with_rest(auth.identity)
            .with_token_in(auth.setting);
        Ok(Some(Arc::new(account)))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Zendesk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskRunFailure)]
pub enum Failure {
    /// The credential file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Zendesk refused authentication.
    TokenRefused,
    /// Zendesk could not be reached or timed out before returning any data.
    Unavailable,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::TokenRefused => "token_refused",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What one run read, before it is stored.
pub struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after a run: a refused token revokes the connection; an unreadable token
/// file, a missing permission (403), a rate limit (429), a pagination gap, or unavailability degrades
/// it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.source_error == Some(SourceError::Authentication)
    {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if matches!(
        failure,
        Some(Failure::SecretUnreadable | Failure::Unavailable)
    ) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    match rules::primary_source_error(inputs) {
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads Zendesk for one run without holding a transaction: loads the secret from the configured source,
/// pages the listing of admins and agents, and evaluates the rule under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        target: config.target.clone(),
        observed_at: started_at,
        parameters: Parameters::from_settings(settings),
        members: Vec::new(),
        source_error: None,
    };

    let secret = config
        .read_token(|value| Some(WipedString::new(value.to_owned())))
        .await;
    let token = match secret {
        Some(value) => config.authenticate(value.as_str(), deadline).await,
        None => Err(SourceError::SecretUnreadable),
    };
    match token {
        Err(error) => inputs.source_error = Some(error),
        Ok(token) => {
            let listing = config.zendesk.list_members(&token, deadline).await;
            inputs.members = listing.members;
            inputs.source_error = listing.error;
        }
    }
    let failure = match inputs.source_error {
        Some(SourceError::SecretUnreadable) => Some(Failure::SecretUnreadable),
        Some(SourceError::Authentication) => Some(Failure::TokenRefused),
        Some(SourceError::Unavailable) if inputs.members.is_empty() => Some(Failure::Unavailable),
        _ => None,
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        settings: settings.clone(),
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}
