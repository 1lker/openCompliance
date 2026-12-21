//! Read MFA enrollment for built-in organization administrators on one Clerk instance.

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
    client::{AuthToken, Clerk},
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
    test_settings::Settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_CLERK_WORKSPACE";
const INSTANCE_ID: &str = "OPEN_COMPLIANCE_CLERK_INSTANCE_ID";
const SECRET_KEY_FILE: &str = "OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE";
pub const SETTINGS: [&str; 3] = [WORKSPACE, INSTANCE_ID, SECRET_KEY_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "clerk_collected";

/// The Clerk connection settings of this installation. The secret key is read from its file
/// when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    token_file: PathBuf,
    clerk: Clerk,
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

impl Config {
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        self.clerk
            .list_members(&token, &self.target, &[], deadline())
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The expected instance ID, verified before each collection.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Where the secret key is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Clerk setting is present. Refuses to start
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
                "the Clerk connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Clerk connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = Url::parse("https://api.clerk.com/v1/").map_err(io::Error::other)?;
        let target = read(INSTANCE_ID)
            .filter(|id| client::valid_clerk_id(id, "ins_"))
            .ok_or_else(|| invalid_setting(INSTANCE_ID, "must be a Clerk instance ID"))?;
        let token_file = read(SECRET_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    SECRET_KEY_FILE,
                    "must name the Clerk secret key file on the server",
                )
            })?;
        let clerk =
            Clerk::new(origin).map_err(|_| io::Error::other("no HTTPS client for Clerk"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            target,
            token_file,
            clerk,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ClerkRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Clerk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ClerkRunFailure)]
pub enum Failure {
    /// The secret key file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Clerk refused the secret key (HTTP 401).
    TokenRefused,
    /// Clerk could not be reached or timed out before returning any data.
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

/// Reads Clerk for one run with no database: loads the secret key through `secret_file::read`,
/// pages the member listing, and evaluates the rule under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        target: config.target.clone(),
        observed_at: started_at,
        staff_organizations: settings.names(rules::STAFF_ORGANIZATIONS),
        environment: None,
        members: Vec::new(),
        source_error: None,
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Clerk,
        SECRET_KEY_FILE,
        &config.token_file,
        AuthToken::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.source_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config
                .clerk
                .list_members(
                    &token,
                    &config.target,
                    inputs.staff_organizations.as_deref().unwrap_or_default(),
                    deadline,
                )
                .await;
            inputs.environment = listing.environment;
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
