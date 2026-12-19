//! Tailscale connector: an OAuth client with the `devices:core:read` scope lists the tailnet's
//! devices (`GET /api/v2/tailnet/{tailnet}/devices`), evaluates
//! `tailscale.device-key-expiry-enabled@1`, and stores a receipt that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use self::{
    client::{ClientSecret, Tailscale, valid_client_id, valid_tailnet},
    rules::{Inputs, KeyExpiryParameters, Receipt, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_TAILSCALE_WORKSPACE";
const TAILNET: &str = "OPEN_COMPLIANCE_TAILSCALE_TAILNET";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_TAILSCALE_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE";

/// Every Tailscale deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, TAILNET, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "tailscale_collected";

/// The Tailscale connection settings of this installation. The client secret is read from its
/// file when each run starts, so a rotated secret needs no restart; it never prints.
pub struct Config {
    workspace: String,
    scope_id: String,
    secret_file: PathBuf,
    tailscale: Tailscale,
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

impl Config {
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        self.tailscale
            .list_devices(&token, deadline())
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The tailnet name, such as `example.com`.
    pub fn scope_id(&self) -> &str {
        &self.scope_id
    }

    /// Where the client secret is read from; the secret itself stays in memory only.
    pub fn secret_file(&self) -> String {
        self.secret_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Tailscale setting is present. Refuses to start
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
                "the Tailscale connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Tailscale connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let scope_id = read(TAILNET)
            .map(|tailnet| tailnet.trim().to_owned())
            .filter(|tailnet| valid_tailnet(tailnet))
            .ok_or_else(|| {
                invalid_setting(
                    TAILNET,
                    "must be the tailnet name shown under Settings > General in the Tailscale admin console",
                )
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| invalid_setting(CLIENT_ID, "must be the Tailscale OAuth client ID"))?;
        let secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the Tailscale OAuth client secret file on the server",
                )
            })?;
        let tailscale = Tailscale::new(scope_id.clone(), client_id)
            .map_err(|_| io::Error::other("no HTTPS client for Tailscale"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            scope_id,
            secret_file,
            tailscale,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Tailscale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TailscaleRunFailure)]
pub enum Failure {
    /// The client secret file could not be read, is not a regular file, exceeds 64 KiB, or holds
    /// no usable secret.
    SecretUnreadable,
    /// Tailscale refused the OAuth client ID or secret.
    TokenRefused,
    /// The Tailscale API could not be reached or timed out before returning any data.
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

/// Connection health after a run: a refused OAuth client revokes the connection; an unreadable
/// secret file, missing scope (403), rate limit (429), or unavailability degrades it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.devices_error == Some(SourceError::Authentication)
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

/// Reads the tailnet for one run without holding a transaction: loads the client secret through
/// the active credential source, lists `GET /api/v2/tailnet/{tailnet}/devices`, and evaluates
/// `tailscale.device-key-expiry-enabled@1` under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        scope_id: config.scope_id.clone(),
        observed_at: started_at,
        parameters: KeyExpiryParameters::from_settings(settings),
        devices: Vec::new(),
        devices_error: None,
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Tailscale,
        CLIENT_SECRET_FILE,
        &config.secret_file,
        ClientSecret::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.devices_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config.tailscale.list_devices(&token, deadline).await;
            inputs.devices = listing.devices;
            inputs.devices_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.devices.is_empty() => {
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
