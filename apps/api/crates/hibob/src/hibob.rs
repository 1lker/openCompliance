//! HiBob connector: a HiBob service user lists the company's people
//! (`POST /v1/people/search`), evaluates `hibob.roster-complete@1`, and stores a receipt that
//! replays offline.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{collections::BTreeSet, fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use open_compliance_connectors::saved_settings::Change;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use self::{
    client::{Hibob, ServiceToken, valid_service_user_id},
    rules::{Inputs, Receipt, RosterParameters, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, erase_person, erase_roster, rule_scope_decided},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_HIBOB_WORKSPACE";
const SERVICE_USER_ID: &str = "OPEN_COMPLIANCE_HIBOB_SERVICE_USER_ID";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_HIBOB_TOKEN_FILE";

/// Every HiBob deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, SERVICE_USER_ID, TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "hibob_collected";

/// The HiBob connection settings of this installation. The token is read from its file
/// when each run starts, so a replaced token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    scope_id: String,
    token_file: PathBuf,
    hibob: Hibob,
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

/// Refuses a malformed service user ID before the connector is connected with it.
pub fn valid_changes(changes: &[(String, Change)]) -> bool {
    changes.iter().all(|(key, change)| match change {
        Change::Set(value) if key == SERVICE_USER_ID => valid_service_user_id(value.trim()),
        _ => true,
    })
}

impl Config {
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ServiceToken::new(value) else {
            return false;
        };
        let listing = self.hibob.list_people(&token, deadline()).await;
        listing.error.is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The service user's ID, which names the HiBob company this connector reads.
    pub fn scope_id(&self) -> &str {
        &self.scope_id
    }

    /// Where the token is read from; the token itself stays in memory only.
    pub fn secret_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no HiBob setting is present. Refuses to start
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
                "the HiBob connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the HiBob connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let service_user_id = read(SERVICE_USER_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_service_user_id(id))
            .ok_or_else(|| {
                invalid_setting(SERVICE_USER_ID, "must be the ID of the HiBob service user")
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    TOKEN_FILE,
                    "must name the HiBob service user token file on the server",
                )
            })?;
        let scope_id = service_user_id.clone();
        let hibob = Hibob::new(service_user_id)
            .map_err(|_| io::Error::other("no HTTPS client for HiBob"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            scope_id,
            token_file,
            hibob,
        })))
    }
}

/// The workspace the deployment's HiBob settings name, whether or not the rest of them are
/// valid: that workspace's people roster must wait for HiBob rather than read the other HR
/// sources as if they were complete.
pub fn configured_workspace() -> Option<String> {
    setting(WORKSPACE).filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HibobRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach HiBob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HibobRunFailure)]
pub enum Failure {
    /// The token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// HiBob refused the service user's ID or token.
    TokenRefused,
    /// The HiBob API could not be reached or timed out before returning any data.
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

impl Collected {
    /// Drops the missing people whose details were erased while the run read.
    pub(crate) fn without_erased(mut self, erased: &BTreeSet<String>) -> Self {
        let mut inputs = self.receipt.inputs;
        inputs
            .no_longer_shown
            .retain(|person| !erased.contains(&person.id));
        self.receipt = Receipt::new(inputs);
        self
    }
}

/// Connection health after a run: a refused service user revokes the connection; an unreadable
/// token file, a refused search (403), a field HiBob left out, a rate limit (429), or
/// unavailability degrades it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.people_error == Some(SourceError::Authentication)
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
    match rules::connection_gap(inputs) {
        Some((reason, _)) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(reason),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads HiBob for one run without holding a transaction: loads the token through the
/// active credential source, reads every person, compares them with the people `expected`
/// from earlier runs, and evaluates `hibob.roster-complete@1`.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    expected: &[rules::Person],
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        scope_id: config.scope_id.clone(),
        observed_at: started_at,
        parameters: RosterParameters::from_settings(settings),
        people: Vec::new(),
        people_error: None,
        no_longer_shown: Vec::new(),
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Hibob,
        TOKEN_FILE,
        &config.token_file,
        ServiceToken::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.people_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let listing = config.hibob.list_people(&token, deadline).await;
            inputs.people = listing.people;
            inputs.people_error = listing.error;
            match listing.error {
                Some(SourceError::Authentication) => Some(Failure::TokenRefused),
                Some(SourceError::Unavailable) if inputs.people.is_empty() => {
                    Some(Failure::Unavailable)
                }
                _ => None,
            }
        }
    };

    // Only a run that read everyone can tell who is gone.
    if inputs.people_error.is_none() && !inputs.people.is_empty() {
        inputs.no_longer_shown = rules::no_longer_shown(expected, &inputs.people);
    }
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
