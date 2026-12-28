//! Read-only Anthropic Admin API collection.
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
    client::{Anthropic, AuthToken},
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
    hr_roster,
    test_settings::Settings,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_ANTHROPIC_WORKSPACE";
const ORGANIZATION: &str = "OPEN_COMPLIANCE_ANTHROPIC_ORGANIZATION";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE";

/// Every Anthropic deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, ORGANIZATION, AUTH_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "anthropic_collected";

/// The Anthropic organization of one workspace. The Admin API key is read when each run starts, so a rotated
/// one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    token: TokenSource,
    anthropic: Anthropic,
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

/// The Anthropic connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Anthropic;

    const PROVIDER: Provider = Provider::Anthropic;
    const ACCOUNT: &'static str = ORGANIZATION;
    const TOKEN: &'static str = AUTH_TOKEN_FILE;
    const ORIGIN: &'static str = "https://api.anthropic.com";

    fn client(origin: Url) -> Option<Anthropic> {
        Anthropic::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        client::valid_anthropic_id(account)
    }

    fn new(workspace: String, target: String, token: TokenSource, anthropic: Anthropic) -> Self {
        Self {
            workspace,
            target,
            token,
            anthropic,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The expected organization ID, verified before each collection.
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
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        self.anthropic
            .collect(
                &token,
                self.target(),
                deadline(),
                &mut client::Data::default(),
            )
            .await
            .is_ok_and(|keys_error| keys_error.is_none())
    }

    #[cfg(feature = "test-support")]
    pub fn fixture(workspace: &str, address: std::net::SocketAddr, token_file: PathBuf) -> Self {
        assert!(address.ip().is_loopback());
        Self {
            workspace: workspace.into(),
            target: "org_example".into(),
            token: TokenSource::File(token_file),
            anthropic: Anthropic::new(Url::parse(&format!("http://{address}")).unwrap()).unwrap(),
        }
    }

    /// Reads the settings at startup. `None` when no Anthropic setting is present. Refuses to start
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
                "the Anthropic connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Anthropic connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let organization = read(ORGANIZATION)
            .filter(|id| Self::valid_account(id))
            .ok_or_else(|| {
                invalid_setting(ORGANIZATION, "must be the Claude Console organization ID")
            })?;
        let token_file = read(AUTH_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    AUTH_TOKEN_FILE,
                    "must name the Anthropic Admin API key file on the server",
                )
            })?;
        Ok(Some(Arc::new(Self {
            workspace,
            target: organization,
            token: TokenSource::File(token_file),
            anthropic: Self::production()?,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AnthropicRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Anthropic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AnthropicRunFailure)]
pub enum Failure {
    /// The Admin API key file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Anthropic refused the Admin API key (HTTP 401).
    TokenRefused,
    /// Anthropic could not be reached or timed out before returning any data.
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
/// file, a missing scope (403) on any read, the API key read included, a rate limit (429), a
/// pagination gap, or unavailability degrades it.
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

/// Reads Anthropic for one run without holding a transaction: loads the Admin API key through the active credential source,
/// reads the organization and evaluates its checks under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: [Settings; 2],
    roster: hr_roster::Latest,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        target: config.target.clone(),
        observed_at: started_at,
        parameters: Parameters::from_settings(&settings),
        roster: roster.into_parts().0.map(|r| {
            // Only matching data belongs in the offline leaver receipt.
            let mut snapshot = r.roster;
            for person in &mut snapshot.people {
                person.screening = None;
                person.candidate_id = None;
                person.manager_id = None;
                person.country = None;
                person.title = None;
                person.department = None;
                person.start_date = None;
                person.sources.clear();
            }
            snapshot
        }),
        data: Default::default(),
        source_error: None,
        keys_source_error: None,
    };

    let token = config.read_token(AuthToken::new).await;

    let failure = match token {
        None => {
            inputs.source_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            match config
                .anthropic
                .collect(&token, config.target(), deadline, &mut inputs.data)
                .await
            {
                Ok(keys_error) => inputs.keys_source_error = keys_error,
                Err(error) => inputs.source_error = Some(error),
            }
            match inputs.source_error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) => Some(Failure::Unavailable),
                _ => None,
            }
        }
    };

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
