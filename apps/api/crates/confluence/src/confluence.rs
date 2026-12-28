//! Confluence connector: an API token of an Atlassian account lists the spaces of one Confluence
//! Cloud site (`GET /wiki/api/v2/spaces`) and each space's permission assignments
//! (`GET /wiki/api/v2/spaces/{id}/permissions`), evaluates
//! `confluence.no-anonymous-space-access@1`, and stores a receipt that replays offline.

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
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Confluence, Credential},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_CONFLUENCE_WORKSPACE";
const SITE: &str = "OPEN_COMPLIANCE_CONFLUENCE_SITE";
const EMAIL: &str = "OPEN_COMPLIANCE_CONFLUENCE_EMAIL";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE";

/// Every Confluence deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, SITE, EMAIL, API_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "confluence_collected";

/// The Confluence site that one workspace reads. The API token is read when each run starts, so a
/// rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    email: String,
    token: TokenSource,
    confluence: Confluence,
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

/// A Confluence Cloud site, the `northwind` of `northwind.atlassian.net`: lower-case letters,
/// digits and hyphens, never starting or ending with a hyphen. Fixing the host to
/// `atlassian.net` keeps the credential from being sent anywhere else.
pub(crate) fn site(value: &str) -> Option<String> {
    let name = value.trim().to_ascii_lowercase();
    let name = name.strip_prefix("https://").unwrap_or(&name);
    let name = name.split('/').next().unwrap_or_default();
    let name = name.strip_suffix(".atlassian.net").unwrap_or(name);
    ((1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-'))
    .then(|| name.to_owned())
}

/// Refuse an invalid site before saving a change that may reuse a stored credential.
pub fn valid_changes(
    changes: &[(String, open_compliance_connectors::saved_settings::Change)],
) -> bool {
    use open_compliance_connectors::saved_settings::Change;
    changes.iter().all(|(key, change)| match change {
        Change::Set(value) if key == SITE => site(value).is_some(),
        _ => true,
    })
}

/// The host of a Confluence Cloud [`site`].
fn site_host(value: &str) -> Option<String> {
    Some(format!("{}.atlassian.net", site(value)?))
}

/// The Confluence connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Confluence;

    const PROVIDER: Provider = Provider::Confluence;
    const ACCOUNT: &'static str = SITE;
    const TOKEN: &'static str = API_TOKEN_FILE;
    const REST: &'static [&'static str] = &[EMAIL];
    const ORIGIN: &'static str = "https://atlassian.net/";

    fn client(origin: Url) -> Option<Confluence> {
        Confluence::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        site(account).is_some()
    }

    fn valid_rest(_key: &str, email: &str) -> bool {
        account_email(email).is_some()
    }

    fn named(account: String) -> Option<String> {
        site_host(&account)
    }

    fn new(workspace: String, target: String, token: TokenSource, confluence: Confluence) -> Self {
        let confluence = confluence.at(&target);
        Self {
            workspace,
            target,
            email: String::new(),
            token,
            confluence,
        }
    }

    fn with_rest(self, rest: Vec<String>) -> Self {
        let email = rest.into_iter().next().unwrap_or_default();
        Self { email, ..self }
    }

    fn rest(&self) -> &[String] {
        std::slice::from_ref(&self.email)
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The site the connection reads, as its host, such as `northwind.atlassian.net`.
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
    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = Credential::new(&self.email, value) else {
            return false;
        };
        self.confluence
            .list_spaces(&token, deadline())
            .await
            .error
            .is_none()
    }

    /// Reads the settings at startup. `None` when no Confluence setting is present. Refuses to start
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
                "the Confluence connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Confluence connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let target = read(SITE).as_deref().and_then(site_host).ok_or_else(|| {
            invalid_setting(
                SITE,
                "must be the Confluence Cloud site, the first part of its atlassian.net address",
            )
        })?;
        let email = read(EMAIL)
            .as_deref()
            .and_then(account_email)
            .ok_or_else(|| {
                invalid_setting(
                    EMAIL,
                    "must be the email address of the Atlassian account the API token belongs to",
                )
            })?;
        let token_file = read(API_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_TOKEN_FILE,
                    "must name the Atlassian API token file on the server",
                )
            })?;
        let token = TokenSource::File(token_file);
        let account = Self::new(workspace, target, token, Self::production()?);
        Ok(Some(Arc::new(account.with_rest(vec![email]))))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConfluenceRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Confluence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConfluenceRunFailure)]
pub enum Failure {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Confluence refused the email address and API token (HTTP 401).
    TokenRefused,
    /// Confluence could not be reached or timed out before returning any data.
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

/// Reads Confluence for one run without holding a transaction: loads the API token from the configured source,
/// pages the spaces and their permission assignments, and evaluates the rule under the resolved settings.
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
        spaces: Vec::new(),
        source_error: None,
    };

    let token = config.read_token(|value| Credential::new(&config.email, value));
    let token = token.await;

    let failure = match token {
        None => {
            inputs.source_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config.confluence.list_spaces(&token, deadline).await;
            inputs.spaces = listing.spaces;
            inputs.source_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.spaces.is_empty() => {
                    Some(Failure::Unavailable)
                }
                _ => None,
            }
        }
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
