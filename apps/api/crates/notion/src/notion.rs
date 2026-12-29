//! Notion connector: an internal integration token that may read user information lists the
//! members of one workspace (`GET /v1/users`), evaluates `notion.members-allowed-domains@1`, and
//! stores a receipt that replays offline.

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
    client::{AuthToken, Notion},
    rules::{Inputs, Parameters, Receipt, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged},
    store::{RunError, rule_scope_decided, store_run},
};
use open_compliance_connectors::saved_settings::Candidate;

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

const WORKSPACE: &str = "OPEN_COMPLIANCE_NOTION_WORKSPACE";
const NAME: &str = "OPEN_COMPLIANCE_NOTION_NAME";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_NOTION_TOKEN_FILE";

/// Every Notion deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, NAME, TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "notion_collected";

/// The Notion workspace that one workspace reads. The integration token is read when each run
/// starts, so a rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    token: TokenSource,
    notion: Notion,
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

/// The name the operator gives the Notion workspace the integration belongs to: one line of up
/// to 80 characters. An integration token reads exactly one Notion workspace, so the name only
/// labels what was read.
pub(crate) fn workspace_name(value: &str) -> Option<String> {
    let name = value.trim();
    ((1..=80).contains(&name.chars().count()) && !name.chars().any(char::is_control))
        .then(|| name.to_owned())
}

/// The Notion connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Notion;

    const PROVIDER: Provider = Provider::Notion;
    const ACCOUNT: &'static str = NAME;
    const TOKEN: &'static str = TOKEN_FILE;
    const ORIGIN: &'static str = "https://api.notion.com/";

    fn client(origin: Url) -> Option<Notion> {
        Notion::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        workspace_name(account).is_some()
    }

    fn new(workspace: String, target: String, token: TokenSource, notion: Notion) -> Self {
        Self {
            workspace,
            target,
            token,
            notion,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The Notion workspace the connection reads, by the name the operator gave it.
    fn target(&self) -> &str {
        &self.target
    }

    fn token(&self) -> &TokenSource {
        &self.token
    }

    /// The ID of the Notion workspace the integration belongs to. The name alone does not say
    /// whether another token opens the same one.
    async fn named_by_provider(&self) -> Option<String> {
        let token = self.read_token(AuthToken::new).await?;
        self.notion.workspace_id(&token, deadline()).await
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
    /// Whether the proposed token belongs to the Notion workspace with the ID `expected`.
    pub async fn accepts_replacement(&self, candidate: &Candidate<'_>, expected: &str) -> bool {
        let Some(token) = candidate.get(TOKEN_FILE).and_then(AuthToken::new) else {
            return false;
        };
        let id = self.notion.workspace_id(&token, deadline()).await;
        id.as_deref() == Some(expected)
    }

    /// Reads the settings at startup. `None` when no Notion setting is present. Refuses to start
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
                "the Notion connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Notion connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let target = read(NAME)
            .as_deref()
            .and_then(workspace_name)
            .ok_or_else(|| {
                invalid_setting(
                    NAME,
                    "must be the name of the Notion workspace, one line of up to 80 characters",
                )
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    TOKEN_FILE,
                    "must name the Notion integration token file on the server",
                )
            })?;
        Ok(Some(Arc::new(Self {
            workspace,
            target,
            token: TokenSource::File(token_file),
            notion: Self::production()?,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotionRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Notion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotionRunFailure)]
pub enum Failure {
    /// The integration token file could not be read, is not a regular file, exceeds 64 KiB, or
    /// holds no usable token.
    SecretUnreadable,
    /// Notion refused the integration token (HTTP 401).
    TokenRefused,
    /// Notion could not be reached or timed out before returning any data.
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
/// file, a missing capability (403), a rate limit (429), a pagination gap, or unavailability degrades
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

/// Reads Notion for one run with no database: loads the integration token through
/// the active credential reader, pages the user listing, and evaluates the rule under the resolved settings.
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
            let listing = config.notion.list_members(&token, deadline).await;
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
