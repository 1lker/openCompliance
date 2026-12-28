//! Auth0 connector: a machine-to-machine application with the `read:mfa_policies` and
//! `read:guardian_factors` scopes reads the tenant's MFA policy and factors, evaluates
//! `auth0.mfa-required@1`, and stores a receipt that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::{Host, Url};
use utoipa::ToSchema;

use self::{
    client::{Auth0, ClientSecret, valid_client_id},
    rules::{Inputs, MfaParameters, Receipt, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_AUTH0_WORKSPACE";
const DOMAIN: &str = "OPEN_COMPLIANCE_AUTH0_DOMAIN";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_AUTH0_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE";

/// Every Auth0 deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, DOMAIN, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "auth0_collected";

/// The Auth0 tenant that one workspace reads. The client secret is read when each run starts, so a
/// rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    scope_id: String,
    client_id: String,
    secret: TokenSource,
    auth0: Auth0,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("scope_id", &self.scope_id)
            .finish_non_exhaustive()
    }
}

/// Validates an Auth0 tenant domain such as `example.eu.auth0.com`: a DNS name alone (no scheme,
/// userinfo, port, path, localhost, or IP literal, to prevent SSRF), returned as its `https://`
/// origin.
pub(crate) fn tenant_origin(value: &str) -> Option<Url> {
    let domain = value.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    if domain.len() > 253
        || !domain.contains('.')
        || !domain.split('.').all(label)
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain
            .rsplit('.')
            .next()
            .is_some_and(|top| top.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let url = Url::parse(&format!("https://{domain}")).ok()?;
    matches!(url.host(), Some(Host::Domain(host)) if host == domain).then_some(url)
}

/// The host of a tenant that a workspace of a shared installation may name: one under Auth0's own
/// domain. An administrator of the installation may also name a custom domain, but one of a
/// workspace must not point the server at a host of the installation's network.
fn own_tenant(value: &str) -> Option<String> {
    let host = tenant_origin(value)?.host_str()?.to_owned();
    host.ends_with(".auth0.com").then_some(host)
}

/// The Auth0 connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Auth0;

    const PROVIDER: Provider = Provider::Auth0;
    const ACCOUNT: &'static str = DOMAIN;
    const TOKEN: &'static str = CLIENT_SECRET_FILE;
    const REST: &'static [&'static str] = &[CLIENT_ID];
    const ORIGIN: &'static str = "https://auth0.com/";

    fn client(origin: Url) -> Option<Auth0> {
        Auth0::for_tenants(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        own_tenant(account).is_some()
    }

    fn valid_rest(_key: &str, client_id: &str) -> bool {
        valid_client_id(client_id.trim())
    }

    fn named(account: String) -> Option<String> {
        own_tenant(&account)
    }

    fn new(workspace: String, scope_id: String, secret: TokenSource, auth0: Auth0) -> Self {
        let auth0 = auth0.at(&scope_id);
        Self {
            workspace,
            scope_id,
            client_id: String::new(),
            secret,
            auth0,
        }
    }

    fn with_rest(self, rest: Vec<String>) -> Self {
        let client_id = rest.into_iter().next().unwrap_or_default();
        Self { client_id, ..self }
    }

    fn rest(&self) -> &[String] {
        std::slice::from_ref(&self.client_id)
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The tenant domain, such as `example.eu.auth0.com`.
    fn target(&self) -> &str {
        &self.scope_id
    }

    fn token(&self) -> &TokenSource {
        &self.secret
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
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        let reading = self
            .auth0
            .read_mfa(&self.client_id, &token, deadline())
            .await;
        reading.policies.is_ok() && reading.factors.is_ok()
    }

    /// Reads the settings at startup. `None` when no Auth0 setting is present. Refuses to start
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
                "the Auth0 connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Auth0 connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = read(DOMAIN)
            .as_deref()
            .and_then(tenant_origin)
            .ok_or_else(|| {
                invalid_setting(
                    DOMAIN,
                    "must be the Auth0 tenant domain, such as example.eu.auth0.com, with no https:// and no path",
                )
            })?;
        let scope_id = origin.host_str().unwrap_or_default().to_owned();
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| {
                invalid_setting(CLIENT_ID, "must be the Auth0 application's client ID")
            })?;
        let secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the Auth0 application client secret file on the server",
                )
            })?;
        let auth0 =
            Auth0::new(origin).map_err(|_| io::Error::other("no HTTPS client for Auth0"))?;
        let secret = TokenSource::File(secret_file);
        let account = Self::new(workspace, scope_id, secret, auth0);
        Ok(Some(Arc::new(account.with_rest(vec![client_id]))))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Auth0RunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Auth0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Auth0RunFailure)]
pub enum Failure {
    /// The client secret file could not be read, is not a regular file, exceeds 64 KiB, or holds
    /// no usable secret.
    SecretUnreadable,
    /// Auth0 refused the application's client ID or secret.
    TokenRefused,
    /// The Auth0 tenant could not be reached or timed out before returning any data.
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

/// Connection health after a run: a refused application revokes the connection; an unreadable
/// secret file, missing scope (403), rate limit (429), or unavailability degrades it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || rules::primary_source_error(inputs) == Some(SourceError::Authentication)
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

/// Reads the tenant for one run without holding a transaction: reads the client secret, the
/// MFA policy and the factors, and evaluates `auth0.mfa-required@1`.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        scope_id: config.scope_id.clone(),
        observed_at: started_at,
        parameters: MfaParameters::from_settings(settings),
        policies: None,
        policies_error: None,
        factors: None,
        factors_error: None,
    };

    let secret = config.read_token(ClientSecret::new).await;

    let failure = match secret {
        None => {
            inputs.policies_error = Some(SourceError::SecretUnreadable);
            inputs.factors_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(secret) => {
            let reading = config
                .auth0
                .read_mfa(&config.client_id, &secret, deadline)
                .await;
            match reading.policies {
                Ok(policies) => inputs.policies = Some(policies),
                Err(error) => inputs.policies_error = Some(error),
            }
            match reading.factors {
                Ok(factors) => inputs.factors = Some(factors),
                Err(error) => inputs.factors_error = Some(error),
            }
            let nothing_read = inputs.policies.is_none() && inputs.factors.is_none();
            match rules::primary_source_error(&inputs) {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if nothing_read => Some(Failure::Unavailable),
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
