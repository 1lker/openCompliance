//! Read-only Kubernetes connection.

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
    client::AuthToken,
    rules::{Inputs, Receipt, SourceError},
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
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_KUBERNETES_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_KUBERNETES_URL";
const CA_FILE: &str = "OPEN_COMPLIANCE_KUBERNETES_CA_FILE";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE";

/// Every Kubernetes deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, API_URL, CA_FILE, AUTH_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "kubernetes_collected";

/// The Kubernetes connection settings of this installation. The auth token is read from its file
/// when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    ca_file: PathBuf,
    token_file: PathBuf,
    origin: Url,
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

/// Validates a Kubernetes address: strict `https://` origin with a DNS hostname and an optional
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
    /// Trust the same API host and CA as first setup. Never upload an existing token
    /// to a server trusted only by a candidate CA.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        let until = deadline();
        tokio::time::timeout_at(until, async {
            let Ok(http) = client::connect(self).await else {
                return false;
            };
            let mut inputs = Inputs::new(self.target.clone(), Utc::now());
            client::collect(&http, &self.origin, &token, &mut inputs, until).await;
            inputs.errors.iter().all(Option::is_none)
        })
        .await
        .unwrap_or(false)
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn ca_file(&self) -> &std::path::Path {
        &self.ca_file
    }
    /// Where the auth token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Kubernetes setting is present. Refuses to start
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
                "the Kubernetes connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Kubernetes connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = api_origin(read(API_URL).as_deref().unwrap_or_default()).ok_or_else(|| {
            invalid_setting(
                API_URL,
                "must be the https:// address of Kubernetes, with a DNS name and no path",
            )
        })?;
        let ca_file = read(CA_FILE)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| invalid_setting(CA_FILE, "must name the cluster CA file"))?;
        let token_file = read(AUTH_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    AUTH_TOKEN_FILE,
                    "must name the Kubernetes auth token file on the server",
                )
            })?;
        let host = match origin.port() {
            Some(port) => format!("{}:{port}", origin.host_str().unwrap_or_default()),
            None => origin.host_str().unwrap_or_default().to_owned(),
        }
        .to_ascii_lowercase();
        Ok(Some(Arc::new(Self {
            workspace,
            target: host,
            ca_file,
            token_file,
            origin,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KubernetesRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Kubernetes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KubernetesRunFailure)]
pub enum Failure {
    /// The auth token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Kubernetes refused the auth token (HTTP 401).
    TokenRefused,
    /// Kubernetes could not be reached or timed out before returning any data.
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

/// Connection health after a run: a refused token revokes the connection; an unreadable token
/// file, a missing scope (403), a rate limit (429), a pagination gap, or unavailability degrades
/// it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.errors.contains(&Some(SourceError::Authentication))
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

pub async fn observe(config: &Config, deadline: tokio::time::Instant) -> Collected {
    let started_at = Utc::now();
    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Kubernetes,
        AUTH_TOKEN_FILE,
        &config.token_file,
        AuthToken::new,
    )
    .await;
    let mut inputs = Inputs::new(config.target.clone(), started_at);
    let result = async {
        let token = token.ok_or(SourceError::SecretUnreadable)?;
        let http = client::connect(config).await?;
        client::collect(&http, &config.origin, &token, &mut inputs, deadline).await;
        Ok(())
    };
    match tokio::time::timeout_at(deadline, result).await {
        Ok(Ok(())) => (),
        Ok(Err(error)) => inputs.errors.fill(Some(error)),
        Err(_) => {} // Unfinished sources start unavailable. Preserve completed lists.
    }
    inputs.observed_at = Utc::now().max(started_at);
    let failure = if inputs.errors.contains(&Some(SourceError::Authentication)) {
        Some(Failure::TokenRefused)
    } else if inputs.errors.contains(&Some(SourceError::SecretUnreadable)) {
        Some(Failure::SecretUnreadable)
    } else if inputs
        .errors
        .iter()
        .all(|e| *e == Some(SourceError::Unavailable))
    {
        Some(Failure::Unavailable)
    } else {
        None
    };
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}
