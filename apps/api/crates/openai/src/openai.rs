//! OpenAI Admin API. The server reads the key anew for each run.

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
    client::{AuthToken, Openai},
    rules::SourceError,
};
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, rule_scope_decided},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::health::{HealthChange, HealthState},
    test_settings::Settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_OPENAI_WORKSPACE";
const ORGANIZATION: &str = "OPEN_COMPLIANCE_OPENAI_ORGANIZATION";
const ADMIN_KEY_FILE: &str = "OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE";

/// Every OpenAI deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, ORGANIZATION, ADMIN_KEY_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "openai_collected";

/// The OpenAI connection settings of this installation. The admin key is read from its file
/// when each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    target: String,
    token_file: PathBuf,
    openai: Openai,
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
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        self.openai
            .collect(&token, self.target(), deadline())
            .await
            .error()
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// Where the admin key is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no OpenAI setting is present. Refuses to start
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
                "the OpenAI connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the OpenAI connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let organization = read(ORGANIZATION)
            .filter(|id| client::valid_identifier(id) && id.starts_with("org-"))
            .ok_or_else(|| invalid_setting(ORGANIZATION, "must be an OpenAI organization ID"))?;
        let token_file = read(ADMIN_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    ADMIN_KEY_FILE,
                    "must name the OpenAI admin key file on the server",
                )
            })?;
        let origin =
            Url::parse("https://api.openai.com/v1/organization/").map_err(io::Error::other)?;
        let openai =
            Openai::new(origin).map_err(|_| io::Error::other("no HTTPS client for OpenAI"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            target: organization,
            token_file,
            openai,
        })))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OpenaiRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach OpenAI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OpenaiRunFailure)]
pub enum Failure {
    /// The admin key file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// OpenAI refused the admin key (HTTP 401).
    TokenRefused,
    /// OpenAI could not be reached or timed out before returning any data.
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

struct Collected {
    started_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    checks: Vec<crate::connector_contract::CheckResult>,
    error: Option<SourceError>,
}

impl Collected {
    fn failure(&self) -> Option<Failure> {
        match self.error {
            Some(SourceError::Authentication) => Some(Failure::TokenRefused),
            Some(SourceError::SecretUnreadable) => Some(Failure::SecretUnreadable),
            Some(SourceError::Unavailable) => Some(Failure::Unavailable),
            _ => None,
        }
    }
    fn health(&self) -> HealthChange {
        match self.error {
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
        }
    }
}

async fn observe(
    config: &Config,
    settings: &[Settings],
    roster: Option<&crate::hr_roster::Recorded>,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Openai,
        ADMIN_KEY_FILE,
        &config.token_file,
        AuthToken::new,
    )
    .await;
    let data = match token {
        None => client::Data::unreadable(),
        Some(token) => {
            config
                .openai
                .collect(&token, config.target(), deadline)
                .await
        }
    };
    let observed_at = Utc::now().max(started_at);
    let checks = rules::checks(config, &data, settings, roster, started_at, observed_at);
    Collected {
        started_at,
        observed_at,
        checks,
        error: data.error(),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::*;
    use crate::{
        connector_contract::{Outcome, Provider, portable},
        hr_roster::{Recorded, Roster},
        test_settings::Value,
    };

    pub async fn exercise(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Config> {
        assert_eq!(origin.host_str(), Some("127.0.0.1"));
        let config = Arc::new(Config {
            workspace: workspace.into(),
            target: "org-example".into(),
            token_file,
            openai: Openai::new(origin).unwrap(),
        });
        let mut settings = rules::PARAMETERS.map(|p| Settings::defaults(p.parameters));
        let unset = observe(&config, &settings, None, deadline()).await;
        assert!(
            unset
                .checks
                .iter()
                .all(|check| check.outcome() == Outcome::InsufficientEvidence)
        );
        settings[0] = settings[0]
            .clone()
            .with("leaver_grace_days", Value::Days { days: 0 });
        settings[1] = settings[1]
            .clone()
            .with("max_key_age_days", Value::Days { days: 30 });
        settings[2] = settings[2]
            .clone()
            .with("max_owners", Value::Count { count: 1 });
        let person = serde_json::from_value(serde_json::json!({
            "id":"former","status":"leaver","sourceStatus":"left",
            "endDate":"2020-01-01","workEmail":"Former@example.test"
        }))
        .unwrap();
        let roster = Recorded {
            provider: Provider::Rippling,
            roster: Roster {
                as_of: Utc::now(),
                complete: true,
                people: vec![person],
                sources: vec![],
                conflicts: vec![],
            },
        };
        let collected = observe(&config, &settings, Some(&roster), deadline()).await;
        for (check, id) in
            collected
                .checks
                .iter()
                .zip(["invitation", "proj_example/key_old", "user_a"])
        {
            assert_eq!(check.outcome(), Outcome::Failed);
            assert!(check.failing_resources().iter().any(|r| r.id == id));
            let bundle = portable::export(workspace, check).unwrap();
            assert_eq!(
                bundle
                    .replay_judged(rules::RULES, &rules::JUDGES)
                    .unwrap()
                    .outcome,
                Outcome::Failed
            );
        }
        config
    }
}
