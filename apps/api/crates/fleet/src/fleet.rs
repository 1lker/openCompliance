//! Fleet connector: a Bearer API token of an API-only user with the Observer role lists hosts
//! (`GET /api/v1/fleet/hosts`), records the shared `device_rosters` snapshot, evaluates
//! `fleet.disk-encryption-enabled@1`, and stores a receipt that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;
use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use utoipa::ToSchema;

use self::{
    client::{ApiToken, Fleet},
    rules::{EncryptionParameters, Inputs, Receipt, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_FLEET_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_FLEET_URL";
const TEAM_ID: &str = "OPEN_COMPLIANCE_FLEET_TEAM_ID";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE";

/// Every Fleet deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, API_URL, TEAM_ID, API_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "fleet_collected";

/// The Fleet connection settings of this installation. The Bearer API token is read from
/// its file when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    api_host: String,
    team_id: Option<u64>,
    token_file: PathBuf,
    fleet: Fleet,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("api_host", &self.api_host)
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

/// Validates a Fleet server URL: strict `https://` origin with a DNS hostname and an optional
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

/// A Fleet team ID: a positive whole number.
pub(crate) fn team_id(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    (!trimmed.is_empty() && trimmed.len() <= 19 && trimmed.bytes().all(|b| b.is_ascii_digit()))
        .then(|| trimmed.parse::<u64>().ok())
        .flatten()
        .filter(|team| *team > 0)
}

impl Config {
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ApiToken::new(value) else {
            return false;
        };
        self.fleet
            .list_hosts(&token, self.team_id, deadline())
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The Fleet server hostname, such as `fleet.northwind.example`.
    pub fn api_host(&self) -> &str {
        &self.api_host
    }

    /// The Fleet team the connection reads; `None` reads every host.
    pub fn team_id(&self) -> Option<u64> {
        self.team_id
    }

    /// Where the Bearer API token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Fleet setting is present. Refuses to start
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
                "the Fleet connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Fleet connector",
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
                    "must be the https:// address of the Fleet server, with a DNS name and no path",
                )
            })?;
        let team_id = match read(TEAM_ID) {
            None => None,
            Some(value) => Some(team_id(&value).ok_or_else(|| {
                invalid_setting(TEAM_ID, "must be a Fleet team ID, a positive whole number")
            })?),
        };
        let token_file = read(API_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_TOKEN_FILE,
                    "must name the Fleet API token file on the server",
                )
            })?;
        let api_host = match origin.port() {
            Some(port) => format!("{}:{port}", origin.host_str().unwrap_or_default()),
            None => origin.host_str().unwrap_or_default().to_owned(),
        }
        .to_ascii_lowercase();
        let fleet =
            Fleet::new(origin).map_err(|_| io::Error::other("no HTTPS client for Fleet"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            api_host,
            team_id,
            token_file,
            fleet,
        })))
    }

    /// A connector served from a test origin (`http://127.0.0.1:<port>`), for unit and router
    /// tests against a synthetic Fleet server.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin_for_test(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        let api_host = origin.host_str().unwrap_or("fleet.fixture").to_owned();
        let fleet = Fleet::new(origin)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        Self::with_client_for_test(workspace, &api_host, None, token_file, fleet)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_client_for_test(
        workspace: &str,
        api_host: &str,
        team_id: Option<u64>,
        token_file: PathBuf,
        fleet: Fleet,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            api_host: api_host.to_owned(),
            team_id,
            token_file,
            fleet,
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FleetRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Fleet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FleetRunFailure)]
pub enum Failure {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Fleet refused the Bearer API token (HTTP 401).
    TokenRefused,
    /// Fleet endpoints could not be reached or timed out before returning any data.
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
        || inputs.hosts_error == Some(SourceError::Authentication)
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

/// Reads the Fleet server for one run without holding a transaction: loads the Bearer token through
/// the active credential source, pages `GET /api/v1/fleet/hosts`, and evaluates
/// `fleet.disk-encryption-enabled@1` under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        api_host: config.api_host.clone(),
        team_id: config.team_id,
        observed_at: started_at,
        parameters: EncryptionParameters::from_settings(settings),
        hosts: Vec::new(),
        hosts_error: None,
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Fleet,
        API_TOKEN_FILE,
        &config.token_file,
        ApiToken::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.hosts_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config
                .fleet
                .list_hosts(&token, config.team_id, deadline)
                .await;
            inputs.hosts = listing.hosts;
            inputs.hosts_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.hosts.is_empty() => {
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

#[cfg(test)]
mod tests;
