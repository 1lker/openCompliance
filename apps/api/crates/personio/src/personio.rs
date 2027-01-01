//! Personio connector: an API credential with the `personio:persons:read` scope lists the
//! account's people (`GET /v2/persons`), evaluates `personio.roster-complete@1`, and stores a
//! receipt that replays offline.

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
    client::{ClientSecret, Personio, valid_client_id},
    rules::{Inputs, Receipt, RosterParameters, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_PERSONIO_WORKSPACE";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_PERSONIO_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE";

/// Every Personio deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "personio_collected";

/// The Personio account that one workspace reads. The client secret is read when each run starts, so a
/// replaced one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    scope_id: String,
    secret: TokenSource,
    personio: Personio,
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

/// The Personio connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Personio;

    const PROVIDER: Provider = Provider::Personio;
    const ACCOUNT: &'static str = CLIENT_ID;
    const TOKEN: &'static str = CLIENT_SECRET_FILE;
    const ORIGIN: &'static str = "https://api.personio.de/";

    fn client(origin: Url) -> Option<Personio> {
        Personio::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        valid_client_id(account.trim())
    }

    fn new(workspace: String, scope_id: String, secret: TokenSource, personio: Personio) -> Self {
        Self {
            workspace,
            scope_id,
            secret,
            personio,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The API credential's client ID, which names the Personio account this connector reads.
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
        let listing = self
            .personio
            .list_people(&self.scope_id, &token, deadline())
            .await;
        listing.error.is_none() && listing.employments_error.is_none()
    }

    /// Reads the settings at startup. `None` when no Personio setting is present. Refuses to start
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
                "the Personio connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Personio connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let scope_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_ID,
                    "must be the client ID of the Personio API credential",
                )
            })?;
        let secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the Personio API client secret file on the server",
                )
            })?;
        let secret = TokenSource::File(secret_file);
        let client = Self::production()?;
        Ok(Some(Arc::new(Self::new(
            workspace, scope_id, secret, client,
        ))))
    }
}

/// The workspace the deployment's Personio settings name, whether or not the rest of them are
/// valid: that workspace's people roster must wait for Personio rather than read the other HR
/// sources as if they were complete.
pub fn configured_workspace() -> Option<String> {
    setting(WORKSPACE).filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PersonioRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Personio.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PersonioRunFailure)]
pub enum Failure {
    /// The client secret file could not be read, is not a regular file, exceeds 64 KiB, or holds
    /// no usable secret.
    SecretUnreadable,
    /// Personio refused the client ID or secret.
    TokenRefused,
    /// The Personio API could not be reached or timed out before returning any data.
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

/// Connection health after a run: a refused API credential revokes the connection; an unreadable
/// secret file, missing scope (403), rate limit (429), or unavailability degrades it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.people_error == Some(SourceError::Authentication)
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

/// Reads Personio for one run without holding a transaction: reads the client secret,
/// lists `GET /v2/persons`, and evaluates `personio.roster-complete@1`.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        scope_id: config.scope_id.clone(),
        observed_at: started_at,
        parameters: RosterParameters::from_settings(settings),
        people: Vec::new(),
        people_error: None,
        employments_error: None,
    };

    let token = config.read_token(ClientSecret::new).await;

    let failure = match token {
        None => {
            inputs.people_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config
                .personio
                .list_people(&config.scope_id, &token, deadline)
                .await;
            inputs.people = listing.people;
            inputs.people_error = listing.error;
            inputs.employments_error = listing.employments_error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.people.is_empty() => {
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
