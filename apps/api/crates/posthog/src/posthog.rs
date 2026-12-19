//! Read-only PostHog access, collection and health.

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
    client::{AuthToken, Posthog},
    rules::{RULES, Receipt, Source, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, claim_now, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::health::{HealthChange, HealthState},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_POSTHOG_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_POSTHOG_URL";
const ORGANIZATION: &str = "OPEN_COMPLIANCE_POSTHOG_ORGANIZATION";
const PROJECT: &str = "OPEN_COMPLIANCE_POSTHOG_PROJECT";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE";

/// Where PostHog's own service answers; a self-hosted PostHog sets `OPEN_COMPLIANCE_POSTHOG_URL`.
const DEFAULT_API_URL: &str = "https://us.posthog.com";

/// Every PostHog deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 5] = [WORKSPACE, API_URL, ORGANIZATION, AUTH_TOKEN_FILE, PROJECT];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "posthog_collected";

/// The PostHog connection settings of this installation. The auth token is read from its file
/// when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    organization: String,
    project: u64,
    token_file: PathBuf,
    posthog: Posthog,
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

/// Validates a PostHog address: strict `https://` origin with a DNS hostname and an optional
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

/// An administrator must supply a new key when redirecting a connection.
/// Reject malformed public settings before the form can persist or echo them.
pub fn valid_changes(
    changes: &[(String, open_compliance_connectors::saved_settings::Change)],
) -> bool {
    use open_compliance_connectors::saved_settings::Change;
    let mut origin_changed = false;
    let mut key_supplied = false;
    for (name, change) in changes {
        match (name.as_str(), change) {
            (API_URL, change) => {
                origin_changed = true;
                if let Change::Set(value) = change
                    && api_origin(value).is_none()
                {
                    return false;
                }
            }
            (ORGANIZATION, Change::Set(value)) if uuid(value.trim()).is_none() => return false,
            (PROJECT, Change::Set(value)) if project_id(value.trim()).is_none() => return false,
            (AUTH_TOKEN_FILE, Change::Set(_)) => key_supplied = true,
            _ => (),
        }
    }
    !origin_changed
        || key_supplied
        || (changes
            .iter()
            .all(|(_, value)| matches!(value, Change::Clear))
            && changes.iter().any(|(name, _)| name == AUTH_TOKEN_FILE))
}

fn project_id(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|id| *id > 0)
}

fn uuid(value: &str) -> Option<String> {
    (value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        }))
    .then(|| value.to_ascii_lowercase())
}
impl Config {
    /// Probe the fixed origin and require both organization and project ownership.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        self.posthog
            .collect(&token, &self.organization, self.project, deadline())
            .await
            .iter()
            .all(|source| matches!(source.error, None | Some(SourceError::Unsupported)))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The organization the connection reads, as host, organization ID and project ID.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The organization UUID.
    pub fn organization(&self) -> &str {
        &self.organization
    }

    /// Where the auth token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no PostHog setting is present. Refuses to start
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
                "the PostHog connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the PostHog connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin =
            api_origin(read(API_URL).as_deref().unwrap_or(DEFAULT_API_URL)).ok_or_else(|| {
                invalid_setting(
                    API_URL,
                    "must be the https:// address of PostHog, with a DNS name and no path",
                )
            })?;
        let organization = read(ORGANIZATION)
            .as_deref()
            .and_then(uuid)
            .ok_or_else(|| {
                invalid_setting(
                    ORGANIZATION,
                    "must be the organization UUID in PostHog settings",
                )
            })?;
        let project = read(PROJECT)
            .as_deref()
            .and_then(project_id)
            .ok_or_else(|| invalid_setting(PROJECT, "must be a positive numeric project ID"))?;
        let token_file = read(AUTH_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    AUTH_TOKEN_FILE,
                    "must name the PostHog auth token file on the server",
                )
            })?;
        let host = match origin.port() {
            Some(port) => format!("{}:{port}", origin.host_str().unwrap_or_default()),
            None => origin.host_str().unwrap_or_default().to_owned(),
        }
        .to_ascii_lowercase();
        let posthog = Posthog { origin };
        Ok(Some(Arc::new(Self {
            workspace,
            target: format!("{host}/{organization}/{project}"),
            project,
            organization,
            token_file,
            posthog,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PosthogRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach PostHog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PosthogRunFailure)]
pub enum Failure {
    /// The auth token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// PostHog refused the auth token (HTTP 401).
    TokenRefused,
    /// PostHog could not be reached or timed out before returning any data.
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

pub async fn observe(config: &Config, deadline: tokio::time::Instant) -> Collected {
    let started_at = Utc::now();
    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Posthog,
        AUTH_TOKEN_FILE,
        &config.token_file,
        AuthToken::new,
    )
    .await;
    let sources = match token {
        Some(key) => {
            config
                .posthog
                .collect(&key, &config.organization, config.project, deadline)
                .await
        }
        None => std::array::from_fn(|_| Source::gap(SourceError::SecretUnreadable)),
    };
    let error = sources
        .iter()
        .filter_map(|s| s.error)
        .filter(|e| *e != SourceError::Unsupported)
        .min_by_key(|e| *e != SourceError::Authentication);
    let failure = match error {
        Some(SourceError::SecretUnreadable) => Some(Failure::SecretUnreadable),
        Some(SourceError::Authentication) => Some(Failure::TokenRefused),
        Some(SourceError::Unavailable) if sources.iter().all(|s| s.error.is_some()) => {
            Some(Failure::Unavailable)
        }
        _ => None,
    };
    let health = match error {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(e) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(e)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    };
    Collected {
        started_at,
        health,
        failure,
        receipt: Receipt {
            target: config.target.clone(),
            observed_at: Utc::now().max(started_at),
            versions: RULES.map(|r| r.version.into()),
            sources,
        },
    }
}

#[cfg(test)]
mod tests;
