//! Oracle Cloud Infrastructure tenancy configuration and collection.
pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{fmt, io, path::PathBuf, sync::Arc};

use self::rules::Receipt;
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, claim_now, rule_scope_decided, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::health::{HealthChange, HealthState},
    test_settings::Settings,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const WORKSPACE: &str = "OPEN_COMPLIANCE_OCI_WORKSPACE";
pub const SETTINGS: [&str; 6] = [
    WORKSPACE,
    "OPEN_COMPLIANCE_OCI_TENANCY",
    "OPEN_COMPLIANCE_OCI_USER",
    "OPEN_COMPLIANCE_OCI_REGION",
    "OPEN_COMPLIANCE_OCI_FINGERPRINT",
    "OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE",
];
pub const COLLECTED: &str = "oci_collected";

#[derive(Clone)]
pub struct Config {
    workspace: String,
    target: String,
    tenancy: String,
    region: String,
    key_id: String,
    token_file: PathBuf,
    #[cfg(feature = "test-support")]
    test_origin: Option<url::Url>,
}
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}
fn ocid(value: &str, kind: &str) -> bool {
    value.strip_prefix(kind).is_some_and(|s| {
        !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    })
}
impl Config {
    fn with_fingerprint(&self, fingerprint: &str) -> Option<Self> {
        if fingerprint.split(':').count() != 16
            || !fingerprint
                .split(':')
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return None;
        }
        let mut current = self.clone();
        current.key_id = format!("{}/{}", self.key_id.rsplit_once('/')?.0, fingerprint);
        Some(current)
    }

    pub async fn accepts_replacement(
        &self,
        changes: &open_compliance_connectors::saved_settings::Candidate<'_>,
    ) -> bool {
        if !changes.only(&[SETTINGS[4], SETTINGS[5]]) {
            return false;
        }
        let Some(key) = changes.get(SETTINGS[5]).and_then(client::signing_key) else {
            return false;
        };
        let current = match changes.get(SETTINGS[4]) {
            Some(id) => {
                let Some(config) = self.with_fingerprint(id) else {
                    return false;
                };
                config
            }
            None => self.clone(),
        };
        let (sources, failure) = client::collect(&current, Some(key), deadline()).await;
        failure.is_none() && sources.iter().any(|s| s.gap.is_none())
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }
    pub fn target(&self) -> &str {
        &self.target
    }
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }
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
        if policy.public_demo || !shared_oidc {
            return Err(io::Error::other(
                "OCI requires shared OIDC outside public demo mode",
            ));
        }
        let required = |i: usize| {
            read(SETTINGS[i])
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid_setting(SETTINGS[i], "is required"))
        };
        let workspace = required(0)?;
        if !crate::valid_id(&workspace) || workspace == access::DEMO_WORKSPACE {
            return Err(invalid_setting(WORKSPACE, "must name a workspace"));
        }
        let tenancy = required(1)?;
        let user = required(2)?;
        let region = required(3)?;
        let fingerprint = required(4)?;
        if !ocid(&tenancy, "ocid1.tenancy.oc1..")
            || !ocid(&user, "ocid1.user.oc1..")
            || region.len() > 48
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || region.split('-').count() < 3
            || region.split('-').any(str::is_empty)
            || fingerprint.split(':').count() != 16
            || !fingerprint
                .split(':')
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(io::Error::other(
                "Invalid OCI tenancy, user, region or signing key fingerprint",
            ));
        }
        Ok(Some(Arc::new(Self {
            workspace,
            target: format!("{tenancy}/{region}"),
            key_id: format!("{tenancy}/{user}/{fingerprint}"),
            tenancy,
            region,
            token_file: required(5)?.into(),
            #[cfg(feature = "test-support")]
            test_origin: None,
        })))
    }
}
/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OciRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach OCI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OciRunFailure)]
pub enum Failure {
    /// The signing key file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable RSA private key.
    SecretUnreadable,
    /// OCI refused the signing key (HTTP 401).
    TokenRefused,
    /// OCI could not be reached or timed out before returning any data.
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
    pub(super) settings: Vec<Settings>,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

async fn observe(
    config: &Config,
    settings: &[Settings],
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let fingerprint = config.key_id.rsplit('/').next().unwrap_or_default();
    let current = open_compliance_connectors::saved_settings::credential_pair(
        crate::connector_contract::Provider::Oci,
        SETTINGS[5],
        SETTINGS[4],
        &config.token_file,
        fingerprint,
        |id, pem| {
            Some((
                if id == fingerprint {
                    config.clone()
                } else {
                    config.with_fingerprint(id)?
                },
                client::signing_key(pem)?,
            ))
        },
    )
    .await;
    let (sources, failure) = match current {
        Some((active, key)) => client::collect(&active, Some(key), deadline).await,
        None => client::collect(config, None, deadline).await,
    };
    let reason = sources.iter().find_map(|s| s.gap);
    let health = if failure == Some(Failure::TokenRefused) {
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    } else if reason.is_some() {
        HealthChange {
            state: HealthState::Degraded,
            reason,
        }
    } else {
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    };
    Collected {
        started_at,
        settings: settings.to_vec(),
        receipt: Receipt::new(config.target.clone(), sources, settings),
        failure,
        health,
    }
}

#[cfg(feature = "test-support")]
pub mod test_support {
    use super::*;
    use crate::{connector_contract::CheckResult, test_settings::Value};
    pub fn fixture(workspace: String, origin: url::Url, token_file: PathBuf) -> Config {
        assert_eq!(origin.host_str(), Some("127.0.0.1"));
        Config {
            workspace,
            tenancy: "ocid1.tenancy.oc1..example".into(),
            target: "ocid1.tenancy.oc1..example/eu-frankfurt-1".into(),
            region: "eu-frankfurt-1".into(),
            key_id: "example/user/fingerprint".into(),
            test_origin: Some(origin),
            token_file,
        }
    }
    pub async fn checks(config: &Config, limits: bool) -> (Vec<CheckResult>, String) {
        let settings: Vec<_> = rules::RULES
            .iter()
            .map(|rule| {
                let params = rules::PARAMETERS
                    .iter()
                    .find(|p| p.rule_id == rule.id)
                    .map_or(&[][..], |p| p.parameters);
                let settings = Settings::defaults(params);
                if limits && let Some(p) = params.first() {
                    settings.with(p.key, Value::Days { days: 90 })
                } else {
                    settings
                }
            })
            .collect();
        let run = observe(config, &settings, deadline()).await;
        let json = serde_json::to_string(&run.receipt).unwrap();
        let replay: Receipt = serde_json::from_str(&json).unwrap();
        (
            settings
                .iter()
                .enumerate()
                .map(|(i, s)| replay.check(i, config.workspace(), s, run.started_at))
                .collect(),
            json,
        )
    }
}
