//! Zendesk connector: an API token of an admin lists the admins and agents of one account
//! (`GET /api/v2/users`), evaluates `zendesk.team-members-two-factor@1`, and stores a receipt
//! that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Credential, Zendesk},
    rules::{Inputs, Parameters, Receipt, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_ZENDESK_WORKSPACE";
const SUBDOMAIN: &str = "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN";
const EMAIL: &str = "OPEN_COMPLIANCE_ZENDESK_EMAIL";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE";

/// Every Zendesk deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, SUBDOMAIN, EMAIL, API_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "zendesk_collected";

/// The Zendesk connection settings of this installation. The API token is read from its file
/// when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    email: String,
    token_file: PathBuf,
    zendesk: Zendesk,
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

/// A Zendesk subdomain, the `northwind` of `northwind.zendesk.com`: lower-case letters, digits
/// and hyphens, never starting or ending with a hyphen. Fixing the host to `zendesk.com` keeps
/// the credential from being sent anywhere else.
pub(crate) fn subdomain(value: &str) -> Option<String> {
    let name = value.trim().to_ascii_lowercase();
    let name = name
        .strip_prefix("https://")
        .unwrap_or(&name)
        .trim_end_matches('/')
        .strip_suffix(".zendesk.com")
        .map(str::to_owned)
        .unwrap_or_else(|| name.clone());
    ((1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-'))
    .then_some(name)
}

/// The email address of the admin the API token belongs to.
pub(crate) fn account_email(value: &str) -> Option<String> {
    let email = value.trim();
    (email.len() <= 254
        && email.bytes().all(|byte| byte.is_ascii_graphic())
        && !email.contains(['/', ':'])
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.')))
    .then(|| email.to_owned())
}

impl Config {
    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = Credential::new(&self.email, value) else {
            return false;
        };
        self.zendesk
            .list_members(&token, deadline())
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The account the connection reads, as its host, such as `northwind.zendesk.com`.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Where the API token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Zendesk setting is present. Refuses to start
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
                "the Zendesk connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Zendesk connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let subdomain = read(SUBDOMAIN)
            .as_deref()
            .and_then(subdomain)
            .ok_or_else(|| {
                invalid_setting(
                    SUBDOMAIN,
                    "must be the account's subdomain, the first part of its zendesk.com address",
                )
            })?;
        let email = read(EMAIL)
            .as_deref()
            .and_then(account_email)
            .ok_or_else(|| {
                invalid_setting(
                    EMAIL,
                    "must be the email address of the admin the API token belongs to",
                )
            })?;
        let token_file = read(API_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_TOKEN_FILE,
                    "must name the Zendesk API token file on the server",
                )
            })?;
        let target = format!("{subdomain}.zendesk.com");
        let origin = Url::parse(&format!("https://{target}"))
            .map_err(|_| invalid_setting(SUBDOMAIN, "is not a Zendesk subdomain"))?;
        let zendesk =
            Zendesk::new(origin).map_err(|_| io::Error::other("no HTTPS client for Zendesk"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            target,
            email,
            token_file,
            zendesk,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Zendesk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskRunFailure)]
pub enum Failure {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Zendesk refused the email address and API token (HTTP 401).
    TokenRefused,
    /// Zendesk could not be reached or timed out before returning any data.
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
/// file, a missing permission (403), a rate limit (429), a pagination gap, or unavailability degrades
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

/// Reads Zendesk for one run without holding a transaction: loads the API token from the configured source,
/// pages the listing of admins and agents, and evaluates the rule under the resolved settings.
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

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Zendesk,
        API_TOKEN_FILE,
        &config.token_file,
        |value| Credential::new(&config.email, value),
    )
    .await;

    let failure = match token {
        None => {
            inputs.source_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config.zendesk.list_members(&token, deadline).await;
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
