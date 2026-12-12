//! Tenable Vulnerability Management connector: read-only API keys read scan history
//! (`GET /scans`), asset inventory exports (`POST /assets/v2/export`), and vulnerability exports
//! (`POST /vulns/export`), feed open findings into the vulnerabilities register, evaluate in-scope
//! asset scan coverage and critical/high remediation SLA compliance, and store receipts that
//! replay offline.

pub mod client;
pub mod model;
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
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::client::{ApiKeys, TenableVmClient};
#[cfg(test)]
pub(crate) use self::model::is_official_origin;
pub(crate) use self::model::{PERM_ASSETS_AND_VULNS, PERM_SCANS_VIEW};
pub use self::model::{
    Deployment, DisposedVulnerability, EXTERNAL_KEY_MAX, Inputs, ScannedParameters, SlaParameters,
    SourceError, TenableAsset, TenableFinding, TenableFindingState, TenableScan, TenableSeverity,
    TenableVmParameters, VulnerabilityDisposition, cap_external_key, finding_external_key,
};
pub use self::{
    rules::{
        CATALOG, EvaluatedRun, JUDGES, PARAMETER_INPUTS, PARAMETERS, RULES, Receipt, RuleSettings,
    },
    schedule::{deadline, run, run_logged, schedule},
    store::{
        Claim, RunError, RunSummary, claim_due, claim_now, interval_hours, rule_scope_decided,
        store_run,
    },
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason,
        health::{HealthChange, HealthState},
    },
    secret_file,
    test_settings::Settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE";
const ACCESS_KEY_FILE: &str = "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE";
const SECRET_KEY_FILE: &str = "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE";
const DEPLOYMENT: &str = "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT";

/// Every Tenable VM deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, ACCESS_KEY_FILE, SECRET_KEY_FILE, DEPLOYMENT];

/// The Activity event recorded when an operator triggers a manual Tenable VM run.
pub const COLLECTED: &str = "tenable_vm_collected";

/// Deployment settings for one workspace's Tenable Vulnerability Management connection. Both API
/// key files are read fresh on each run so rotation needs no restart; neither file paths nor key
/// contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    deployment: Deployment,
    access_key_file: PathBuf,
    secret_key_file: PathBuf,
    tenable: TenableVmClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Configured official Tenable VM cloud deployment (`cloud` or `fedcloud`).
    pub fn deployment(&self) -> Deployment {
        self.deployment
    }

    /// Stable non-secret scope identifier (`"cloud"` or `"fedcloud"`).
    pub fn scope_id(&self) -> String {
        self.deployment.as_str().to_owned()
    }

    /// Where the Tenable VM access key is read from; the key itself stays in memory only.
    pub fn access_key_file(&self) -> String {
        self.access_key_file.display().to_string()
    }

    /// Where the Tenable VM secret key is read from; the key itself stays in memory only.
    pub fn secret_key_file(&self) -> String {
        self.secret_key_file.display().to_string()
    }

    /// Configured read-only Tenable VM REST API client.
    pub fn client(&self) -> &TenableVmClient {
        &self.tenable
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when no Tenable VM setting is
    /// present. Refuses public demo mode, approval example mode, and starting without shared OIDC
    /// sign-in.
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
                "the Tenable VM connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Tenable VM connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Tenable VM connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let access_key_file = read(ACCESS_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    ACCESS_KEY_FILE,
                    "must name the Tenable VM access key file on the server",
                )
            })?;
        let secret_key_file = read(SECRET_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    SECRET_KEY_FILE,
                    "must name the Tenable VM secret key file on the server",
                )
            })?;
        let deployment = match read(DEPLOYMENT) {
            None => Deployment::Cloud,
            Some(raw) => Deployment::parse(&raw)
                .ok_or_else(|| invalid_setting(DEPLOYMENT, "must be cloud or fedcloud"))?,
        };
        let tenable = TenableVmClient::new(deployment.api_origin())
            .map_err(|_| io::Error::other("no HTTPS client for Tenable VM"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            deployment,
            access_key_file,
            secret_key_file,
            tenable,
        })))
    }

    /// A connector served from a local loopback synthetic HTTP origin for unit and API tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin_for_test(
        workspace: &str,
        deployment: Deployment,
        origin: Url,
        access_key_file: PathBuf,
        secret_key_file: PathBuf,
    ) -> Arc<Self> {
        let tenable = TenableVmClient::new_for_test(origin)
            .expect("valid loopback Tenable VM fixture origin")
            .with_backoff_unit(Duration::from_millis(1));
        Self::with_client_for_test(
            workspace,
            deployment,
            access_key_file,
            secret_key_file,
            tenable,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_client_for_test(
        workspace: &str,
        deployment: Deployment,
        access_key_file: PathBuf,
        secret_key_file: PathBuf,
        tenable: TenableVmClient,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            deployment,
            access_key_file,
            secret_key_file,
            tenable,
        })
    }
}

/// Who started a Tenable VM collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a Tenable VM collection run could not authenticate or reach Tenable VM at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmRunFailure)]
pub enum Failure {
    /// One of the API key files could not be read, is not a regular file, exceeds 64 KiB, or holds
    /// no usable key.
    SecretUnreadable,
    /// Tenable VM refused the `X-ApiKeys` credentials (HTTP 401).
    CredentialsRefused,
    /// Tenable VM export endpoints could not be reached or timed out before returning any data.
    Unavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::CredentialsRefused => "credentials_refused",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What one Tenable VM collection run observed over HTTP before rule evaluation or persistence.
#[derive(Debug)]
pub struct Observed {
    pub started_at: DateTime<Utc>,
    pub inputs: Inputs,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Complete evaluated Tenable VM collection run ready for persistence.
#[derive(Debug)]
pub struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub scanned_settings: Settings,
    pub sla_settings: Settings,
    pub receipt: Receipt,
    pub(crate) scanned_judged: serde_json::Value,
    pub(crate) sla_judged: serde_json::Value,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn push_unique_permission(missing_permissions: &mut Vec<String>, label: &str) {
    if !missing_permissions.iter().any(|existing| existing == label) {
        missing_permissions.push(label.to_owned());
    }
}

/// Derives connection health from the observed Tenable VM inputs and top-level connection failure.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::CredentialsRefused) || inputs.has_error(SourceError::Authentication)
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
    match inputs.primary_error() {
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(error.coverage_reason()),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads Tenable VM REST API for one run with no database transaction held:
/// loads both API key files fresh via `secret_file::read`, collects `/scans`, `/assets/v2/export`,
/// and `/vulns/export` with independent per-endpoint error capture (short-circuiting remaining
/// calls only on HTTP 401 or unreadable credentials), and classifies failure and health.
pub async fn observe(
    config: &Config,
    parameters: TenableVmParameters,
    deadline: tokio::time::Instant,
) -> Observed {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        deployment: config.deployment,
        observed_at: started_at,
        parameters,
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        scans_error: None,
        assets_error: None,
        vulns_error: None,
        scans: Vec::new(),
        assets: Vec::new(),
        findings: Vec::new(),
    };

    let keys = match (
        secret_file::read(&config.access_key_file).await,
        secret_file::read(&config.secret_key_file).await,
    ) {
        (Ok(access), Ok(secret)) => ApiKeys::new(access.as_str(), secret.as_str()),
        _ => None,
    };

    let failure = match keys {
        None => {
            inputs.scans_error = Some(SourceError::SecretUnreadable);
            inputs.assets_error = Some(SourceError::SecretUnreadable);
            inputs.vulns_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(keys) => {
            let mut revoked = false;

            match config.tenable.list_scans(&keys, deadline).await {
                Ok(scans) => inputs.scans = scans,
                Err(error) => {
                    inputs.scans_error = Some(error);
                    if error == SourceError::PermissionDenied {
                        push_unique_permission(&mut inputs.missing_permissions, PERM_SCANS_VIEW);
                    }
                    if error == SourceError::Authentication {
                        revoked = true;
                        inputs.assets_error = Some(SourceError::Authentication);
                        inputs.vulns_error = Some(SourceError::Authentication);
                    }
                }
            }

            if !revoked {
                let assets_listing = config.tenable.export_assets(&keys, deadline).await;
                inputs.assets = assets_listing.items;
                inputs.assets_error = assets_listing.error;
                if assets_listing.error == Some(SourceError::PermissionDenied) {
                    push_unique_permission(&mut inputs.missing_permissions, PERM_ASSETS_AND_VULNS);
                }
                if assets_listing.error == Some(SourceError::Authentication) {
                    revoked = true;
                    inputs.vulns_error = Some(SourceError::Authentication);
                }
            }

            if !revoked {
                let vulns_listing = config.tenable.export_vulns(&keys, deadline).await;
                inputs.findings = vulns_listing.items;
                inputs.vulns_error = vulns_listing.error;
                if vulns_listing.error == Some(SourceError::PermissionDenied) {
                    push_unique_permission(&mut inputs.missing_permissions, PERM_ASSETS_AND_VULNS);
                }
            }

            if inputs.has_error(SourceError::Authentication) {
                Some(Failure::CredentialsRefused)
            } else if inputs.assets.is_empty()
                && inputs.findings.is_empty()
                && matches!(
                    inputs.assets_error,
                    Some(SourceError::Unavailable | SourceError::ExportFailed)
                )
                && matches!(
                    inputs.vulns_error,
                    Some(SourceError::Unavailable | SourceError::ExportFailed)
                )
            {
                Some(Failure::Unavailable)
            } else {
                None
            }
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Observed {
        started_at,
        inputs,
        failure,
        health,
    }
}

/// Evaluates an [`Observed`] Tenable VM HTTP snapshot with in-transaction Open Compliance
/// vulnerability register dispositions and resolved rule settings into a [`Collected`] run in a
/// single pass (reusing the compact judged payloads during persistence).
pub fn finalize_observed(
    mut observed: Observed,
    register_dispositions: Vec<DisposedVulnerability>,
    settings: &RuleSettings,
) -> Collected {
    observed.inputs.register_dispositions = register_dispositions;
    let (receipt, scanned_judged, sla_judged) = EvaluatedRun::new(observed.inputs).into_parts();
    Collected {
        started_at: observed.started_at,
        scanned_settings: settings.scanned.clone(),
        sla_settings: settings.sla.clone(),
        receipt,
        scanned_judged,
        sla_judged,
        failure: observed.failure,
        health: observed.health,
    }
}

/// Collects Tenable VM data over HTTP using resolved workspace test settings and active Open
/// Compliance vulnerability dispositions, evaluating both Tenable VM rules once into an
/// offline-replayable [`Receipt`].
pub async fn collect_with_settings(
    config: &Config,
    register_dispositions: Vec<DisposedVulnerability>,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let observed = observe(config, settings.parameters(), deadline).await;
    finalize_observed(observed, register_dispositions, settings)
}

#[cfg(test)]
mod client_tests;
#[cfg(test)]
mod tests;
