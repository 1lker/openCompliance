//! Qualys VMDR connector: read-only Reader-role API credentials read host inventory
//! (`GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic`) and host VM
//! detections (`GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&status=New,Active,Re-Opened,Fixed`)
//! from one configured official Qualys regional platform pod.

pub mod client;
pub mod model;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod xml;

#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;
use std::{collections::BTreeMap, fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::client::{BasicCredentials, DetectionHostScan, QualysClient};
#[cfg(test)]
pub(crate) use self::model::is_official_origin;
pub(crate) use self::model::PERM_READER_API;
pub use self::model::{
    DisposedVulnerability, Inputs, QualysDetection, QualysDetectionStatus, QualysDetectionType,
    QualysHost, QualysPlatform, QualysSeverity, QualysVmdrParameters, ScannedParameters,
    SlaParameters, SourceError, VulnerabilityDisposition,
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE";
const PLATFORM: &str = "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM";
const USERNAME_FILE: &str = "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE";
const PASSWORD_FILE: &str = "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE";

/// Every Qualys VMDR deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, PLATFORM, USERNAME_FILE, PASSWORD_FILE];

/// The Activity event recorded when an operator triggers a manual Qualys VMDR run.
pub const COLLECTED: &str = "qualys_vmdr_collected";

/// Deployment settings for one workspace's Qualys VMDR connection. Username and password files
/// are read fresh on each run so credential rotation needs no restart; neither file paths nor
/// credential contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    platform: QualysPlatform,
    username_file: PathBuf,
    password_file: PathBuf,
    qualys: QualysClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Configured official Qualys VMDR platform pod (one of the 13 pods `US1`..`KSA1`).
    pub fn platform(&self) -> QualysPlatform {
        self.platform
    }

    /// Stable non-secret scope identifier (the canonical platform pod code).
    pub fn scope_id(&self) -> String {
        self.platform.as_str().to_owned()
    }

    /// Where the Qualys API username is read from; never exposed in API responses or `Debug`.
    pub fn username_file(&self) -> String {
        self.username_file.display().to_string()
    }

    /// Where the Qualys API password is read from; never exposed in API responses or `Debug`.
    pub fn password_file(&self) -> String {
        self.password_file.display().to_string()
    }

    /// Configured read-only Qualys VM API v2 client.
    pub fn client(&self) -> &QualysClient {
        &self.qualys
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when no Qualys VMDR setting is
    /// present. Refuses public demo mode, approval example mode, and starting without shared OIDC.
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
                "the Qualys VMDR connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Qualys VMDR connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Qualys VMDR connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let platform = read(PLATFORM)
            .as_deref()
            .and_then(QualysPlatform::parse)
            .ok_or_else(|| {
                invalid_setting(
                    PLATFORM,
                    "must be one of US1, US2, US3, US4, EU1, EU2, EU3, IN1, CA1, AE1, UK1, AU1, or KSA1",
                )
            })?;
        let username_file = read(USERNAME_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    USERNAME_FILE,
                    "must name the Qualys VMDR API username file on the server",
                )
            })?;
        let password_file = read(PASSWORD_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    PASSWORD_FILE,
                    "must name the Qualys VMDR API password file on the server",
                )
            })?;
        let qualys = QualysClient::new(platform.api_origin())
            .map_err(|_| io::Error::other("no HTTPS client for Qualys VMDR"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            platform,
            username_file,
            password_file,
            qualys,
        })))
    }

    /// A connector served from a local loopback synthetic HTTP origin (`http://127.0.0.1:<port>`)
    /// for unit and API tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin_for_test(
        workspace: &str,
        platform: QualysPlatform,
        origin: Url,
        username_file: PathBuf,
        password_file: PathBuf,
    ) -> Arc<Self> {
        let qualys = QualysClient::new_for_test(origin)
            .expect("valid loopback Qualys VMDR fixture origin")
            .with_backoff_unit(Duration::from_millis(1));
        Self::with_client_for_test(workspace, platform, username_file, password_file, qualys)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_client_for_test(
        workspace: &str,
        platform: QualysPlatform,
        username_file: PathBuf,
        password_file: PathBuf,
        qualys: QualysClient,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            platform,
            username_file,
            password_file,
            qualys,
        })
    }
}

/// Who started a Qualys VMDR collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a Qualys VMDR collection run could not authenticate or reach Qualys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrRunFailure)]
pub enum Failure {
    /// The username or password file could not be read, is not a regular file, exceeds 64 KiB, or
    /// holds invalid credentials.
    SecretUnreadable,
    /// Qualys VMDR refused the credentials (HTTP 401 or authentication XML error).
    CredentialsRefused,
    /// Both Qualys VMDR endpoints were unreachable or returned unreadable XML before producing data.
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

/// What one Qualys VMDR collection run observed over HTTP before rule evaluation or persistence.
#[derive(Debug)]
pub struct Observed {
    pub started_at: DateTime<Utc>,
    pub inputs: Inputs,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Complete evaluated Qualys VMDR collection run ready for persistence.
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

/// Merges `LAST_VM_SCANNED_DATE`, `LAST_VM_AUTH_SCANNED_DATE`, `LAST_VULN_SCAN_DATETIME`, and
/// `LAST_SCAN_DATETIME` observed on `asset/host/vm/detection/` `<HOST>` elements into `hosts`
/// so each host's `last_scan_at` is the latest valid UTC timestamp across both endpoints.
fn merge_detection_host_scans(hosts: &mut [QualysHost], host_scans: &[DetectionHostScan]) {
    if hosts.is_empty() || host_scans.is_empty() {
        return;
    }
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, host) in hosts.iter().enumerate() {
        by_id.insert(host.id.clone(), idx);
    }
    for scan in host_scans {
        let Some(&idx) = by_id.get(scan.host_id.as_str()) else {
            continue;
        };
        let host = &mut hosts[idx];
        if let Some(ts) = scan.last_vm_scanned_at {
            host.last_vm_scanned_at = Some(host.last_vm_scanned_at.map_or(ts, |prev| prev.max(ts)));
        }
        if let Some(ts) = scan.last_vm_auth_scanned_at {
            host.last_vm_auth_scanned_at = Some(
                host.last_vm_auth_scanned_at
                    .map_or(ts, |prev| prev.max(ts)),
            );
        }
        if let Some(ts) = scan.last_vuln_scan_at {
            host.last_vuln_scan_at = Some(host.last_vuln_scan_at.map_or(ts, |prev| prev.max(ts)));
        }
        if let Some(ts) = scan.last_scan_at {
            host.last_detection_scan_at =
                Some(host.last_detection_scan_at.map_or(ts, |prev| prev.max(ts)));
        }
        if host.ip.is_none() {
            host.ip = scan.ip.clone();
        }
        if host.dns.is_none() {
            host.dns = scan.dns.clone();
        }
        host.recompute_last_scan_at();
    }
}

/// Derives connection health from the observed Qualys VMDR inputs and top-level failure.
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

/// Reads Qualys VM API v2 for one run with no database transaction held:
/// loads username and password files fresh via `secret_file::read`, constructs redacted Basic
/// credentials, fetches `/api/2.0/fo/asset/host/` and `/api/2.0/fo/asset/host/vm/detection/`
/// independently, merges host scan timestamps across both endpoints, and classifies health.
pub async fn observe(
    config: &Config,
    parameters: QualysVmdrParameters,
    deadline: tokio::time::Instant,
) -> Observed {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        platform: config.platform,
        observed_at: started_at,
        parameters,
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: Vec::new(),
        detections: Vec::new(),
    };

    let credentials = match (
        secret_file::read(&config.username_file).await,
        secret_file::read(&config.password_file).await,
    ) {
        (Ok(user), Ok(pass)) => BasicCredentials::new(user.as_str(), pass.as_str()),
        _ => None,
    };

    let failure = match credentials {
        None => {
            inputs.hosts_error = Some(SourceError::SecretUnreadable);
            inputs.detections_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(creds) => {
            let hosts_listing = config.qualys.list_hosts(&creds, deadline).await;
            inputs.hosts = hosts_listing.items;
            inputs.hosts_error = hosts_listing.error;
            if inputs.hosts_error == Some(SourceError::PermissionDenied) {
                push_unique_permission(&mut inputs.missing_permissions, PERM_READER_API);
            }

            if inputs.hosts_error == Some(SourceError::Authentication) {
                inputs.detections_error = Some(SourceError::Authentication);
            } else {
                let detections_listing = config.qualys.list_detections(&creds, deadline).await;
                merge_detection_host_scans(&mut inputs.hosts, &detections_listing.host_scans);
                inputs.detections = detections_listing.detections;
                inputs.detections_error = detections_listing.error;
                if inputs.detections_error == Some(SourceError::PermissionDenied) {
                    push_unique_permission(&mut inputs.missing_permissions, PERM_READER_API);
                }
            }

            if inputs.has_error(SourceError::Authentication) {
                Some(Failure::CredentialsRefused)
            } else if inputs.hosts_error == Some(SourceError::Unavailable)
                && inputs.detections_error == Some(SourceError::Unavailable)
                && inputs.hosts.is_empty()
                && inputs.detections.is_empty()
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

/// Evaluates an [`Observed`] Qualys VMDR HTTP snapshot with in-transaction Open Compliance
/// vulnerability register dispositions and resolved rule settings into a [`Collected`] run in a
/// single pass.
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

/// Collects Qualys VMDR data over HTTP using resolved workspace test settings and active Open
/// Compliance vulnerability dispositions, evaluating both rules once into an offline-replayable
/// [`Receipt`].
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
