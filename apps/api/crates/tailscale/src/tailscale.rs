//! Tailscale connector: an OAuth client with the `devices:core:read` scope lists the tailnet's
//! devices (`GET /api/v2/tailnet/{tailnet}/devices`), evaluates
//! `tailscale.device-key-expiry-enabled@1`, and stores a receipt that replays offline.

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
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ClientSecret, Tailscale, valid_client_id, valid_tailnet},
    rules::{Inputs, KeyExpiryParameters, Receipt, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_TAILSCALE_WORKSPACE";
const TAILNET: &str = "OPEN_COMPLIANCE_TAILSCALE_TAILNET";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_TAILSCALE_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE";

/// Every Tailscale deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, TAILNET, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "tailscale_collected";

/// The tailnet that one workspace reads. The client secret is read when each run starts, so a
/// rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    scope_id: String,
    client_id: String,
    secret: TokenSource,
    tailscale: Tailscale,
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

/// The Tailscale connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Tailscale;

    const PROVIDER: Provider = Provider::Tailscale;
    const ACCOUNT: &'static str = TAILNET;
    const TOKEN: &'static str = CLIENT_SECRET_FILE;
    const REST: &'static [&'static str] = &[CLIENT_ID];
    const ORIGIN: &'static str = "https://api.tailscale.com/";

    fn client(origin: Url) -> Option<Tailscale> {
        Tailscale::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        let account = account.trim();
        // `-` is whichever tailnet a client belongs to, so a new secret could open another one.
        account != "-" && valid_tailnet(account)
    }

    fn valid_rest(_key: &str, client_id: &str) -> bool {
        valid_client_id(client_id.trim())
    }

    fn new(workspace: String, scope_id: String, secret: TokenSource, tailscale: Tailscale) -> Self {
        Self {
            workspace,
            scope_id,
            client_id: String::new(),
            secret,
            tailscale,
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

    /// The tailnet name, such as `example.com`.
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
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        self.tailscale
            .list_devices(&self.scope_id, &self.client_id, &token, deadline())
            .await
            .error
            .is_none()
    }

    /// Reads the settings at startup. `None` when no Tailscale setting is present. Refuses to start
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
                "the Tailscale connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Tailscale connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let scope_id = read(TAILNET)
            .map(|tailnet| tailnet.trim().to_owned())
            .filter(|tailnet| valid_tailnet(tailnet))
            .ok_or_else(|| {
                invalid_setting(
                    TAILNET,
                    "must be the tailnet name shown under Settings > General in the Tailscale admin console",
                )
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| invalid_setting(CLIENT_ID, "must be the Tailscale OAuth client ID"))?;
        let secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the Tailscale OAuth client secret file on the server",
                )
            })?;
        let secret = TokenSource::File(secret_file);
        let account = Self::new(workspace, scope_id, secret, Self::production()?);
        Ok(Some(Arc::new(account.with_rest(vec![client_id]))))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Tailscale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleRunFailure)]
pub enum Failure {
    /// The client secret file could not be read, is not a regular file, exceeds 64 KiB, or holds
    /// no usable secret.
    SecretUnreadable,
    /// Tailscale refused the OAuth client ID or secret.
    TokenRefused,
    /// The Tailscale API could not be reached or timed out before returning any data.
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

/// Connection health after a run: a refused OAuth client revokes the connection; an unreadable
/// secret file, missing scope (403), rate limit (429), or unavailability degrades it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.devices_error == Some(SourceError::Authentication)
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

/// Reads the tailnet for one run without holding a transaction: reads the client secret,
/// lists `GET /api/v2/tailnet/{tailnet}/devices`, and evaluates
/// `tailscale.device-key-expiry-enabled@1` under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        scope_id: config.scope_id.clone(),
        observed_at: started_at,
        parameters: KeyExpiryParameters::from_settings(settings),
        devices: Vec::new(),
        devices_error: None,
    };

    let token = config.read_token(ClientSecret::new).await;

    let failure = match token {
        None => {
            inputs.devices_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config
                .tailscale
                .list_devices(&config.scope_id, &config.client_id, &token, deadline)
                .await;
            inputs.devices = listing.devices;
            inputs.devices_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.devices.is_empty() => {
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
