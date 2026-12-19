//! SentinelOne connector: the API token of a service user with the Viewer role lists agents
//! (`GET /web/api/v2.1/agents`), evaluates `sentinelone.agent-protection-enabled@1`, and stores a
//! receipt that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use utoipa::ToSchema;

use self::{
    client::{ApiToken, Sentinelone},
    rules::{Inputs, ProtectionParameters, Receipt, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, claim_now, rule_scope_decided, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_SENTINELONE_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_SENTINELONE_URL";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE";

/// Every SentinelOne deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, API_URL, API_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "sentinelone_collected";

/// The SentinelOne connection settings of this installation. The API token is read from its file
/// when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    scope_id: String,
    secret_file: PathBuf,
    sentinelone: Sentinelone,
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

/// Validates a SentinelOne console URL: strict `https://` origin with a DNS hostname and an optional
/// port (no userinfo, path, query, fragment, localhost, or IP literals, to prevent SSRF).
pub(crate) fn api_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || !lower.contains('.')
    {
        return None;
    }
    Some(url)
}

impl Config {
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ApiToken::new(value) else {
            return false;
        };
        self.sentinelone
            .list_agents(&token, deadline())
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The Management Console hostname, such as `usea1-northwind.sentinelone.net`.
    pub fn scope_id(&self) -> &str {
        &self.scope_id
    }

    /// Where the API token is read from; the token itself stays in memory only.
    pub fn secret_file(&self) -> String {
        self.secret_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no SentinelOne setting is present. Refuses to start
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
                "the SentinelOne connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the SentinelOne connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = read(API_URL)
            .as_deref()
            .and_then(api_origin)
            .ok_or_else(|| {
                invalid_setting(
                    API_URL,
                    "must be the https:// address of the SentinelOne Management Console, with a DNS name and no path",
                )
            })?;
        let secret_file = read(API_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_TOKEN_FILE,
                    "must name the SentinelOne API token file on the server",
                )
            })?;
        let scope_id = match origin.port() {
            Some(port) => format!("{}:{port}", origin.host_str().unwrap_or_default()),
            None => origin.host_str().unwrap_or_default().to_owned(),
        }
        .to_ascii_lowercase();
        let sentinelone = Sentinelone::new(origin)
            .map_err(|_| io::Error::other("no HTTPS client for SentinelOne"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            scope_id,
            secret_file,
            sentinelone,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentineloneRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach SentinelOne.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentineloneRunFailure)]
pub enum Failure {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// SentinelOne refused the API token (HTTP 401).
    TokenRefused,
    /// The Management Console could not be reached or timed out before returning any data.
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

/// Connection health after a run: HTTP 401 token refusal revokes the connection; an unreadable
/// token file, missing role (403), rate limit (429), pagination gap, or unavailability degrades
/// it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.agents_error == Some(SourceError::Authentication)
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

/// Reads the Management Console for one run without holding a transaction: loads the API token through
/// the active credential source, pages `GET /web/api/v2.1/agents`, and evaluates
/// `sentinelone.agent-protection-enabled@1` under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        scope_id: config.scope_id.clone(),
        observed_at: started_at,
        parameters: ProtectionParameters::from_settings(settings),
        agents: Vec::new(),
        agents_error: None,
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Sentinelone,
        API_TOKEN_FILE,
        &config.secret_file,
        ApiToken::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.agents_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config.sentinelone.list_agents(&token, deadline).await;
            inputs.agents = listing.agents;
            inputs.agents_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.agents.is_empty() => {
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
