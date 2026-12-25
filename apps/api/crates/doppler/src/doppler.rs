//! Read-only Doppler workplace collection: an Audit token for members, an optional service
//! account token for service account tokens.
pub mod client;
pub mod constants;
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
    client::{AuthToken, Doppler},
    constants::API_ORIGIN,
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
    saved_settings,
    test_settings::Settings,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_DOPPLER_WORKSPACE";
const WORKPLACE: &str = "OPEN_COMPLIANCE_DOPPLER_WORKPLACE_ID";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE";
const SERVICE_ACCOUNT_TOKEN_FILE: &str = "OPEN_COMPLIANCE_DOPPLER_SERVICE_ACCOUNT_TOKEN_FILE";

/// Every Doppler deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [
    WORKSPACE,
    WORKPLACE,
    AUTH_TOKEN_FILE,
    SERVICE_ACCOUNT_TOKEN_FILE,
];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "doppler_collected";

/// The Doppler workplace of one workspace. Each token is read when each run starts, so a rotated
/// token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    token: TokenSource,
    /// The file of the installation's service account token, if the settings name one. A workspace
    /// with settings of its own saves that token among them.
    service_account_token_file: Option<PathBuf>,
    doppler: Doppler,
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

/// The Doppler connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Doppler;

    const PROVIDER: Provider = Provider::Doppler;
    const ACCOUNT: &'static str = WORKPLACE;
    const TOKEN: &'static str = AUTH_TOKEN_FILE;
    const ORIGIN: &'static str = API_ORIGIN;

    fn client(origin: Url) -> Option<Doppler> {
        Doppler::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        client::valid_doppler_id(account)
    }

    fn new(workspace: String, target: String, token: TokenSource, doppler: Doppler) -> Self {
        Self {
            workspace,
            target,
            token,
            service_account_token_file: None,
            doppler,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The expected workplace ID, verified before each collection.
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
    /// Read from the connected workplace with a proposed token, without recording evidence or
    /// changing health. `setting` names which of the two tokens is being replaced.
    pub async fn accepts_replacement(&self, setting: &str, value: &str) -> bool {
        if setting == SERVICE_ACCOUNT_TOKEN_FILE {
            let Some(token) = AuthToken::service_account(value) else {
                return false;
            };
            return self
                .doppler
                .collect_service_accounts(&token, self.target(), deadline(), &mut Vec::new())
                .await
                .is_ok();
        }
        let Some(token) = AuthToken::audit(value) else {
            return false;
        };
        self.doppler
            .workplace(&token, self.target(), deadline())
            .await
            .is_ok()
    }

    #[cfg(feature = "test-support")]
    pub fn fixture(workspace: &str, address: std::net::SocketAddr, token_file: PathBuf) -> Self {
        assert!(address.ip().is_loopback());
        Self {
            workspace: workspace.into(),
            target: "example".into(),
            token: TokenSource::File(token_file),
            service_account_token_file: None,
            doppler: Doppler::new(Url::parse(&format!("http://{address}")).unwrap()).unwrap(),
        }
    }

    /// The service account token as it stands now: `None` when the connection has none, and
    /// `Some(None)` when it cannot be read.
    async fn service_account_token(&self) -> Option<Option<AuthToken>> {
        let (key, parse) = (SERVICE_ACCOUNT_TOKEN_FILE, AuthToken::service_account);
        match &self.token {
            TokenSource::File(_) => {
                let file = self.service_account_token_file.as_ref()?;
                Some(saved_settings::credential(Self::PROVIDER, key, file, parse).await)
            }
            TokenSource::Saved { pool, secrets } => secrets
                .read_optional(pool, &self.workspace, Self::PROVIDER, key, parse)
                .await
                .unwrap_or(Some(None)),
        }
    }

    /// Reads the settings at startup. `None` when no Doppler setting is present. Refuses to start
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
                "the Doppler connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Doppler connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let workplace = read(WORKPLACE)
            .map(|id| id.trim().to_owned())
            .filter(|id| Self::valid_account(id))
            .ok_or_else(|| invalid_setting(WORKPLACE, "must be the Doppler workplace ID"))?;
        let token_file = read(AUTH_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    AUTH_TOKEN_FILE,
                    "must name the Doppler Audit token file on the server",
                )
            })?;
        let service_account_token_file = read(SERVICE_ACCOUNT_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from);
        Ok(Some(Arc::new(Self {
            workspace,
            target: workplace,
            token: TokenSource::File(token_file),
            service_account_token_file,
            doppler: Self::production()?,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DopplerRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Doppler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DopplerRunFailure)]
pub enum Failure {
    /// The Audit token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// Audit token.
    SecretUnreadable,
    /// Doppler refused the Audit token (HTTP 401).
    TokenRefused,
    /// Doppler could not be reached or timed out before returning any data.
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
    pub settings: [Settings; 2],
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

/// Reads Doppler for one run without holding a transaction: loads each token through the active
/// credential source, reads the workplace and evaluates its checks under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: [Settings; 2],
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        target: config.target.clone(),
        observed_at: started_at,
        parameters: Parameters::from_settings(&settings),
        data: Default::default(),
        source_error: None,
        tokens_error: None,
    };

    let token = config.read_token(AuthToken::audit).await;

    let failure = match token {
        None => {
            inputs.source_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            inputs.source_error = config
                .doppler
                .collect_members(&token, config.target(), deadline, &mut inputs.data)
                .await
                .err();
            match inputs.source_error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) => Some(Failure::Unavailable),
                _ => None,
            }
        }
    };

    if let Some(token) = config.service_account_token().await {
        match token {
            None => inputs.tokens_error = Some(SourceError::SecretUnreadable),
            Some(token) => {
                let mut accounts = Vec::new();
                inputs.tokens_error = config
                    .doppler
                    .collect_service_accounts(&token, config.target(), deadline, &mut accounts)
                    .await
                    .err();
                if inputs.tokens_error.is_none() || !accounts.is_empty() {
                    inputs.data.service_accounts = Some(accounts);
                }
            }
        }
    }

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        settings,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}
