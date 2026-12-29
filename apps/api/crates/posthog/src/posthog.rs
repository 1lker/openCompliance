//! Read-only PostHog access, collection and health.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(feature = "test-support")]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http_support::https_host_origin;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{AuthToken, Posthog},
    rules::{RULES, Receipt, Source, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged},
    store::{RunError, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        Provider,
        health::{HealthChange, HealthState},
    },
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_POSTHOG_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_POSTHOG_URL";
const ORGANIZATION: &str = "OPEN_COMPLIANCE_POSTHOG_ORGANIZATION";
const PROJECT: &str = "OPEN_COMPLIANCE_POSTHOG_PROJECT";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE";

/// Where PostHog's own service answers; a self-hosted PostHog sets `OPEN_COMPLIANCE_POSTHOG_URL`.
const DEFAULT_API_URL: &str = "https://us.posthog.com";

/// Every PostHog deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 5] = [WORKSPACE, API_URL, ORGANIZATION, AUTH_TOKEN_FILE, PROJECT];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "posthog_collected";

/// The PostHog project that one workspace reads. The auth token is read when each run starts, so a
/// rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    organization: String,
    project: u64,
    /// The address and the project ID, as the settings hold them: no address for PostHog's own
    /// service in the United States.
    rest: Vec<String>,
    token: TokenSource,
    posthog: Posthog,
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

/// Validates a PostHog address: strict `https://` origin with a DNS hostname and an optional
/// port (no userinfo, path, query, fragment, localhost, or IP literals, to prevent SSRF).
pub(crate) fn api_origin(value: &str) -> Option<Url> {
    https_host_origin(value)
}

/// An administrator must supply a new key when redirecting a connection.
/// Reject malformed public settings before the form can persist or echo them.
pub fn valid_changes(
    changes: &[(String, open_compliance_connectors::saved_settings::Change)],
) -> bool {
    use open_compliance_connectors::saved_settings::Change;
    let mut origin_changed = false;
    let mut key_supplied = false;
    for (name, change) in changes {
        match (name.as_str(), change) {
            (API_URL, change) => {
                origin_changed = true;
                if let Change::Set(value) = change
                    && api_origin(value).is_none()
                {
                    return false;
                }
            }
            (ORGANIZATION, Change::Set(value)) if uuid(value.trim()).is_none() => return false,
            (PROJECT, Change::Set(value)) if project_id(value.trim()).is_none() => return false,
            (AUTH_TOKEN_FILE, Change::Set(_)) => key_supplied = true,
            _ => (),
        }
    }
    !origin_changed
        || key_supplied
        || (changes
            .iter()
            .all(|(_, value)| matches!(value, Change::Clear))
            && changes.iter().any(|(name, _)| name == AUTH_TOKEN_FILE))
}

fn project_id(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|id| *id > 0)
}

fn uuid(value: &str) -> Option<String> {
    (value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        }))
    .then(|| value.to_ascii_lowercase())
}

/// Whether a workspace of a shared installation may name this address: a public HTTPS server at the
/// usual port. A run connects to no address of the installation's network, whatever the name leads to.
fn own_address(value: &str) -> bool {
    api_origin(value).is_some_and(|origin| origin.port().is_none())
}

/// The PostHog connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Posthog;

    const PROVIDER: Provider = Provider::Posthog;
    const ACCOUNT: &'static str = ORGANIZATION;
    const TOKEN: &'static str = AUTH_TOKEN_FILE;
    const REST: &'static [&'static str] = &[API_URL, PROJECT];
    const OPTIONAL: &'static [&'static str] = &[API_URL];
    const ORIGIN: &'static str = DEFAULT_API_URL;

    fn client(origin: Url) -> Option<Posthog> {
        Some(Posthog { origin })
    }

    fn valid_account(organization: &str) -> bool {
        uuid(organization).is_some()
    }

    fn valid_rest(key: &str, value: &str) -> bool {
        match key {
            PROJECT => project_id(value).is_some(),
            _ => own_address(value),
        }
    }

    fn named(organization: String) -> Option<String> {
        uuid(&organization)
    }

    fn new(workspace: String, organization: String, token: TokenSource, posthog: Posthog) -> Self {
        Self {
            workspace,
            target: String::new(),
            organization,
            project: 0,
            rest: Vec::new(),
            token,
            posthog,
        }
    }

    fn with_rest(mut self, rest: Vec<String>) -> Self {
        // Neither a save nor a start of the server takes values that are no address or project ID.
        if let [address, project] = rest.as_slice() {
            let named = Some(address.as_str()).filter(|address| !address.is_empty());
            self.project = project_id(project).unwrap_or_default();
            if let Some(origin) = api_origin(named.unwrap_or(DEFAULT_API_URL)) {
                let host = origin.host_str().unwrap_or_default();
                let port = origin.port().map(|port| format!(":{port}"));
                self.target = format!(
                    "{host}{}/{}/{}",
                    port.unwrap_or_default(),
                    self.organization,
                    self.project
                );
                self.posthog = self.posthog.at(host);
            }
        }
        self.rest = rest;
        self
    }

    fn rest(&self) -> &[String] {
        &self.rest
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The project the connection reads, as host, organization ID and project ID.
    fn target(&self) -> &str {
        &self.target
    }

    fn account(&self) -> &str {
        &self.organization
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
    /// Probe the fixed origin and require both organization and project ownership.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        self.posthog
            .collect(&token, &self.organization, self.project, deadline())
            .await
            .iter()
            .all(|source| matches!(source.error, None | Some(SourceError::Unsupported)))
    }

    /// The organization UUID.
    pub fn organization(&self) -> &str {
        &self.organization
    }

    /// Reads the settings at startup. `None` when no PostHog setting is present. Refuses to start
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
                "the PostHog connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the PostHog connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let address = read(API_URL);
        let origin =
            api_origin(address.as_deref().unwrap_or(DEFAULT_API_URL)).ok_or_else(|| {
                invalid_setting(
                    API_URL,
                    "must be the https:// address of PostHog, with a DNS name and no path",
                )
            })?;
        let organization = read(ORGANIZATION)
            .as_deref()
            .and_then(uuid)
            .ok_or_else(|| {
                invalid_setting(
                    ORGANIZATION,
                    "must be the organization UUID in PostHog settings",
                )
            })?;
        let project = read(PROJECT)
            .filter(|project| project_id(project).is_some())
            .ok_or_else(|| invalid_setting(PROJECT, "must be a positive numeric project ID"))?;
        let token_file = read(AUTH_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    AUTH_TOKEN_FILE,
                    "must name the PostHog auth token file on the server",
                )
            })?;
        let config = Self::new(
            workspace,
            organization,
            TokenSource::File(token_file),
            Posthog { origin },
        );
        Ok(Some(Arc::new(
            config.with_rest(vec![address.unwrap_or_default(), project]),
        )))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PosthogRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach PostHog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PosthogRunFailure)]
pub enum Failure {
    /// The auth token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// PostHog refused the auth token (HTTP 401).
    TokenRefused,
    /// PostHog could not be reached or timed out before returning any data.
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
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

pub async fn observe(config: &Config, deadline: tokio::time::Instant) -> Collected {
    let started_at = Utc::now();
    let token = config.read_token(AuthToken::new).await;
    let sources = match token {
        Some(key) => {
            config
                .posthog
                .collect(&key, &config.organization, config.project, deadline)
                .await
        }
        None => std::array::from_fn(|_| Source::gap(SourceError::SecretUnreadable)),
    };
    let error = sources
        .iter()
        .filter_map(|s| s.error)
        .filter(|e| *e != SourceError::Unsupported)
        .min_by_key(|e| *e != SourceError::Authentication);
    let failure = match error {
        Some(SourceError::SecretUnreadable) => Some(Failure::SecretUnreadable),
        Some(SourceError::Authentication) => Some(Failure::TokenRefused),
        Some(SourceError::Unavailable | SourceError::AddressRefused)
            if sources.iter().all(|s| s.error.is_some()) =>
        {
            Some(Failure::Unavailable)
        }
        _ => None,
    };
    let health = match error {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(e) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(e)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    };
    Collected {
        started_at,
        health,
        failure,
        receipt: Receipt {
            target: config.target.clone(),
            observed_at: Utc::now().max(started_at),
            versions: RULES.map(|r| r.version.into()),
            sources,
        },
    }
}

#[cfg(test)]
mod tests;
