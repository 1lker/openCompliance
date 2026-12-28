//! Sentry connector: a Bearer auth token with the read-only `member:read` scope lists the members
//! of one organization (`GET /api/0/organizations/{organization}/members/`), evaluates
//! `sentry.members-two-factor@1`, and stores a receipt that replays offline.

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
    client::{AuthToken, Sentry},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_SENTRY_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_SENTRY_URL";
const ORGANIZATION: &str = "OPEN_COMPLIANCE_SENTRY_ORGANIZATION";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE";

/// Where Sentry's own service answers; a self-hosted Sentry sets `OPEN_COMPLIANCE_SENTRY_URL`.
const DEFAULT_API_URL: &str = "https://sentry.io";

/// Every Sentry deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, API_URL, ORGANIZATION, AUTH_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "sentry_collected";

/// The Sentry organization that one workspace reads. The auth token is read when each run starts, so a
/// rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    organization: String,
    /// Where Sentry answers, as the settings hold it: empty for Sentry's own service.
    address: String,
    token: TokenSource,
    sentry: Sentry,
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

/// Validates a Sentry address: strict `https://` origin with a DNS hostname and an optional
/// port (no userinfo, path, query, fragment, localhost, or IP literals, to prevent SSRF).
pub(crate) fn api_origin(value: &str) -> Option<Url> {
    https_host_origin(value)
}

/// A Sentry organization slug: lower-case letters, digits, hyphens and underscores.
pub(crate) fn organization_slug(value: &str) -> Option<String> {
    let slug = value.trim();
    ((1..=64).contains(&slug.len())
        && slug.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
        && slug.bytes().any(|byte| byte.is_ascii_alphanumeric()))
    .then(|| slug.to_owned())
}

/// Whether a workspace of a shared installation may name this address: Sentry's own service, also in
/// one of its regions. An administrator of the installation may also name a self-hosted Sentry, but
/// one of a workspace must not point the server at a host of the installation's network.
fn own_address(value: &str) -> bool {
    api_origin(value).is_some_and(|origin| {
        let host = origin.host_str().unwrap_or_default();
        origin.port().is_none() && (host == "sentry.io" || host.ends_with(".sentry.io"))
    })
}

/// The Sentry connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Sentry;

    const PROVIDER: Provider = Provider::Sentry;
    const ACCOUNT: &'static str = ORGANIZATION;
    const TOKEN: &'static str = AUTH_TOKEN_FILE;
    const REST: &'static [&'static str] = &[API_URL];
    const OPTIONAL: &'static [&'static str] = Self::REST;
    const ORIGIN: &'static str = DEFAULT_API_URL;

    fn client(origin: Url) -> Option<Sentry> {
        Sentry::for_own_service(origin).ok()
    }

    fn valid_account(organization: &str) -> bool {
        organization_slug(organization).is_some()
    }

    fn valid_rest(_key: &str, address: &str) -> bool {
        own_address(address)
    }

    fn named(organization: String) -> Option<String> {
        organization_slug(&organization)
    }

    fn new(workspace: String, organization: String, token: TokenSource, sentry: Sentry) -> Self {
        let config = Self {
            workspace,
            target: String::new(),
            organization,
            address: String::new(),
            token,
            sentry,
        };
        config.at(String::new())
    }

    fn with_rest(self, rest: Vec<String>) -> Self {
        self.at(rest.into_iter().next().unwrap_or_default())
    }

    fn rest(&self) -> &[String] {
        std::slice::from_ref(&self.address)
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The organization the connection reads, as host and slug, such as `sentry.io/northwind`.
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
    /// The same organization at `address`, as the settings hold it.
    fn at(mut self, address: String) -> Self {
        let named = Some(address.as_str()).filter(|address| !address.is_empty());
        // Neither a save nor a start of the server takes a value that is no address.
        if let Some(origin) = api_origin(named.unwrap_or(DEFAULT_API_URL)) {
            let host = origin.host_str().unwrap_or_default();
            let port = origin.port().map(|port| format!(":{port}"));
            self.target = format!("{host}{}/{}", port.unwrap_or_default(), self.organization);
            self.sentry = self.sentry.at(host);
        }
        self.address = address;
        self
    }

    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        self.sentry
            .list_members(&token, &self.organization, deadline())
            .await
            .error
            .is_none()
    }

    /// The organization slug.
    pub fn organization(&self) -> &str {
        &self.organization
    }

    /// Reads the settings at startup. `None` when no Sentry setting is present. Refuses to start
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
                "the Sentry connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Sentry connector",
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
                    "must be the https:// address of Sentry, with a DNS name and no path",
                )
            })?;
        let organization = read(ORGANIZATION)
            .as_deref()
            .and_then(organization_slug)
            .ok_or_else(|| {
                invalid_setting(
                    ORGANIZATION,
                    "must be the organization slug, as in the address of its Sentry pages",
                )
            })?;
        let token_file = read(AUTH_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    AUTH_TOKEN_FILE,
                    "must name the Sentry auth token file on the server",
                )
            })?;
        let sentry =
            Sentry::new(origin).map_err(|_| io::Error::other("no HTTPS client for Sentry"))?;
        let config = Self::new(
            workspace,
            organization,
            TokenSource::File(token_file),
            sentry,
        );
        Ok(Some(Arc::new(
            config.with_rest(vec![address.unwrap_or_default()]),
        )))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentryRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Sentry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentryRunFailure)]
pub enum Failure {
    /// The auth token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Sentry refused the auth token (HTTP 401).
    TokenRefused,
    /// Sentry could not be reached or timed out before returning any data.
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
/// file, a missing scope (403), a rate limit (429), a pagination gap, or unavailability degrades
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

/// Reads Sentry for one run without holding a transaction: loads the auth token from the configured source,
/// pages the member listing, and evaluates the rule under the resolved settings.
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

    let token = config.read_token(AuthToken::new).await;

    let failure = match token {
        None => {
            inputs.source_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config
                .sentry
                .list_members(&token, &config.organization, deadline)
                .await;
            inputs.members = listing.members;
            inputs.source_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.members.is_empty() => {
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
