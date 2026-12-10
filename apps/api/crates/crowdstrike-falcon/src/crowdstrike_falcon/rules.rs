//! CrowdStrike Falcon sensor coverage rule as pure functions of what one run read.
//!
//! A stored receipt carries every input (including the device roster snapshot read when the run
//! started) and the operator parameters used, and each recorded check carries its operator
//! settings and compact judged inputs (`JudgedInputs`), so both [`Receipt::replay`] and
//! connector-check replay reproduce the verdict offline.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Failure, alerts_triaged, discover_asset_discovery, edr_telemetry_coverage,
    sensor_uninstall_protection, spotlight_scanner_active,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
    },
    device_roster::{self, Platform},
    test_settings::{
        self, Kind, Parameter, RuleParameterInput, RuleParameters, Settings, State as SettingState,
    },
};

/// Narrowest CrowdStrike Falcon scope required for host coverage and EDR telemetry.
pub const HOSTS_SCOPE: &str = "Hosts: READ";
/// Narrowest CrowdStrike Falcon scope required for Alerts v2 timely triage.
pub const ALERTS_SCOPE: &str = "Alerts: READ";
/// Narrowest CrowdStrike Falcon scope required for Falcon Discover host asset discovery.
pub const ASSETS_SCOPE: &str = "Assets: READ";
/// Optional CrowdStrike Falcon scope for Falcon Network Scan configurations and scan runs.
pub const NETWORK_SCANNING_SCOPE: &str = "Network scanning: READ";
/// Narrowest CrowdStrike Falcon scope required for sensor update policy uninstall protection.
pub const SENSOR_UPDATE_POLICIES_SCOPE: &str = "Sensor update policies: READ";
/// Narrowest CrowdStrike Falcon scope required for Falcon Spotlight vulnerability evaluations.
pub const VULNERABILITIES_SCOPE: &str = "Vulnerabilities: READ";
/// Scope required by the sensor coverage rule (`crowdstrike-falcon-sensor-coverage@1`).
pub const SCOPES: [&str; 1] = [HOSTS_SCOPE];
/// Every read-only scope used across all CrowdStrike Falcon checks.
pub const ALL_SCOPES: [&str; 6] = [
    HOSTS_SCOPE,
    ALERTS_SCOPE,
    ASSETS_SCOPE,
    NETWORK_SCANNING_SCOPE,
    SENSOR_UPDATE_POLICIES_SCOPE,
    VULNERABILITIES_SCOPE,
];

pub const RULE_ID: &str = "crowdstrike-falcon-sensor-coverage";
pub const RULE_VERSION: &str = "crowdstrike-falcon-sensor-coverage@1";
pub const SOURCE: &str = "CrowdStrike Falcon API";
pub const COLLECTOR_VERSION: &str = "crowdstrike-falcon-collector@1";

/// Maximum forward clock skew tolerated between a CrowdStrike timestamp and `observed_at`
/// before treating the timestamp as corrupt/undecided (`InsufficientEvidence`).
pub const MAX_CLOCK_SKEW: Duration = Duration::minutes(2);

/// Research parameter names reported in `missing_parameters` and observations.
pub const MAX_DAYS_PARAMETER: &str = "maxDaysSinceLastSeen";
pub const MAX_WITHOUT_SERIAL_PARAMETER: &str = "maxComputersWithoutSerial";
pub const EXCLUDED_SERIALS_PARAMETER: &str = "excludedSerialNumbers";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::CrowdstrikeFalcon,
    permissions: &SCOPES,
    check_prefix: "crowdstrike-falcon-sensor-coverage",
    record_addressed: true,
    title: "CrowdStrike Falcon sensor coverage of managed computers",
    statement: "Every managed computer on the workspace's device roster (excluding operator-approved serial numbers) must match a CrowdStrike Falcon host whose last_seen timestamp is within the operator's window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The managed computers of the workspace's recorded device roster matched against the hosts of one CrowdStrike Falcon tenant.",
    how_to_fix: "Install the CrowdStrike Falcon sensor on the listed computers, for example through device management, and confirm each host appears in the Falcon console. When evidence is insufficient, grant the API client the Hosts: READ scope, connect a device connector with a complete device listing, configure this test's settings, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists every host in the CrowdStrike Falcon tenant (GET /devices/combined/devices/v1) and joins them against the managed computers in the workspace's latest device roster by serial number, falling back to exact hostname, checking each matched host's last_seen timestamp against the operator's window.",
        passes_when: "Both the Falcon host listing and the device roster were read in full, at least one computer is in scope, the missing-serial limit and last-seen window are satisfied, and every in-scope managed computer (excluding operator-approved serial numbers) matches a Falcon host whose last_seen is within the operator's window.",
        fails_when: "Both the Falcon host listing and the device roster were read in full, settings allow deciding, and an in-scope managed computer has no matching Falcon host or only a host whose last_seen is older than the operator's window.",
        insufficient_when: "The Falcon API client lacks Hosts: READ, a host listing page fails, loops, truncates or exceeds the 429 retry budget, no device connector has recorded a complete device roster, required operator settings are unset or invalid, more computers than allowed lack a serial number, a computer cannot be matched unambiguously or has an unknown platform or missing last_seen, or no computer is in scope.",
    }],
};

/// Longest time since a host's `last_seen` for the sensor to count as reporting. No default is
/// stated by CrowdStrike, so it starts unset.
pub const MAX_DAYS_SINCE_LAST_SEEN: Parameter = Parameter {
    key: "max_days_since_last_seen",
    label: "Last-seen window",
    description: "Longest whole number of days since a Falcon host's last_seen timestamp for its sensor to count as reporting.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Maximum number of managed computers without a serial number allowed before the join stays
/// undecided. Starts unset.
pub const MAX_COMPUTERS_WITHOUT_SERIAL: Parameter = Parameter {
    key: "max_computers_without_serial",
    label: "Computers without a serial number allowed",
    description: "Maximum number of managed computers lacking a serial number before the join stays undecided (0 allows none).",
    kind: Kind::Count,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Serial numbers of managed computers approved as out of scope or exempt. Specific to the
/// organisation, so it starts unset.
pub const EXCLUDED_SERIAL_NUMBERS: Parameter = Parameter {
    key: "excluded_serial_numbers",
    label: "Excluded serial numbers",
    description: "Serial numbers of managed computers the operator approved as out of scope or exempt.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Device serial number",
    ignore_case: true,
};

/// All operator parameters of the CrowdStrike Falcon sensor coverage rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_DAYS_SINCE_LAST_SEEN,
        MAX_COMPUTERS_WITHOUT_SERIAL,
        EXCLUDED_SERIAL_NUMBERS,
    ],
};

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_hosts,
};

/// All six CrowdStrike Falcon catalog rules.
pub const CATALOGS: [CatalogRule; 6] = [
    CATALOG,
    alerts_triaged::CATALOG,
    discover_asset_discovery::CATALOG,
    edr_telemetry_coverage::CATALOG,
    sensor_uninstall_protection::CATALOG,
    spotlight_scanner_active::CATALOG,
];

/// All six CrowdStrike Falcon rule identities.
pub const RULES: [RuleIdentity; 6] = [
    RULE,
    alerts_triaged::RULE,
    discover_asset_discovery::RULE,
    edr_telemetry_coverage::RULE,
    sensor_uninstall_protection::RULE,
    spotlight_scanner_active::RULE,
];

/// Operator parameter definitions for all parameter-bearing CrowdStrike Falcon rules.
/// (`crowdstrike-falcon-sensor-uninstall-protection` has no operator parameters.)
pub const ALL_PARAMETERS: [RuleParameters; 5] = [
    PARAMETERS,
    alerts_triaged::PARAMETERS,
    discover_asset_discovery::PARAMETERS,
    edr_telemetry_coverage::PARAMETERS,
    spotlight_scanner_active::PARAMETERS,
];

/// Explicit parameter input metadata registered with `test_catalog::rule_parameter_inputs()`.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    alerts_triaged::PARAMETER_INPUTS[0],
    alerts_triaged::PARAMETER_INPUTS[1],
    alerts_triaged::PARAMETER_INPUTS[2],
    alerts_triaged::PARAMETER_INPUTS[3],
    alerts_triaged::PARAMETER_INPUTS[4],
    alerts_triaged::PARAMETER_INPUTS[5],
    discover_asset_discovery::PARAMETER_INPUTS[0],
    discover_asset_discovery::PARAMETER_INPUTS[1],
    edr_telemetry_coverage::PARAMETER_INPUTS[0],
    edr_telemetry_coverage::PARAMETER_INPUTS[1],
    spotlight_scanner_active::PARAMETER_INPUTS[0],
    spotlight_scanner_active::PARAMETER_INPUTS[1],
    spotlight_scanner_active::PARAMETER_INPUTS[2],
];

/// Offline replay judges for all six CrowdStrike Falcon rules.
pub const JUDGES: [Judge; 6] = [
    JUDGE,
    alerts_triaged::JUDGE,
    discover_asset_discovery::JUDGE,
    edr_telemetry_coverage::JUDGE,
    sensor_uninstall_protection::JUDGE,
    spotlight_scanner_active::JUDGE,
];

/// Looks up the operator parameter definition for `rule_id`, if any.
pub fn parameters_for(rule_id: &str) -> Option<&'static RuleParameters> {
    ALL_PARAMETERS.iter().find(|rule| rule.rule_id == rule_id)
}

/// Why the CrowdStrike Falcon host listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconSourceError)]
pub enum SourceError {
    /// CrowdStrike refused the client credentials or bearer token (`401`).
    Authentication,
    /// The API client lacks the `Hosts: READ` scope (`403`).
    ScopeDenied,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A later page failed, `meta.pagination` was absent or null, a cursor repeated, a full page
    /// stopped without a cursor or `total`, or the listing ended below `meta.pagination.total`.
    PaginationGap,
    /// Network error, timeout or 5xx from CrowdStrike.
    Unavailable,
    /// Unreadable JSON body or unexpected API error envelope.
    InvalidResponse,
}

/// Maps a Falcon API error to a contract [`CoverageReason`]. Expired or invalid credentials
/// (`Authentication`) are never classified as `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication | SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Derives connection health from the CrowdStrike Falcon API outcome of a run.
///
/// Missing or incomplete device rosters leave Falcon health `Verified` because CrowdStrike Falcon
/// itself answered in full. Expired or invalid credentials (`Authentication`) record `Revoked`
/// with `reason: None`. Optional non-authentication Network Scan errors do not degrade health when
/// `require_network_scans` is false (HTTP 401 `Authentication` still records `Revoked`).
pub fn run_health(
    inputs: &Inputs,
    failure: Option<Failure>,
    require_network_scans: bool,
) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            Failure::SecretUnreadable | Failure::TokenRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::RateLimited => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            },
            Failure::TokenUnavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    let mut errors = Vec::with_capacity(6);
    if let Some(error) = inputs.hosts_error {
        errors.push(error);
    }
    if inputs.multi_rule_collected {
        if let Some(error) = inputs.alerts_error {
            errors.push(error);
        }
        if let Some(error) = inputs.discover_hosts_error {
            errors.push(error);
        }
        if let Some(error) = inputs.netscan_error
            && (require_network_scans || error == SourceError::Authentication)
        {
            errors.push(error);
        }
        if let Some(error) = inputs.sensor_update_policies_error {
            errors.push(error);
        }
        if let Some(error) = inputs.spotlight_vulnerabilities_error {
            errors.push(error);
        }
    }
    if errors.contains(&SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if let Some(error) = inputs.hosts_error {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(error)),
        };
    }
    if errors.contains(&SourceError::RateLimited) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        };
    }
    if errors.contains(&SourceError::ScopeDenied) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if errors.contains(&SourceError::PaginationGap) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::PaginationGap),
        };
    }
    if errors.contains(&SourceError::Unavailable) || errors.contains(&SourceError::InvalidResponse)
    {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Operator settings resolved for [`PARAMETERS`]. All parameters start unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconParameters)]
pub struct Parameters {
    /// Longest whole number of days since `last_seen`; null while unset.
    #[schema(required = true)]
    pub max_days_since_last_seen: Option<u32>,
    /// Maximum allowed computers without a serial number; null while unset.
    #[schema(required = true)]
    pub max_computers_without_serial: Option<u32>,
    /// Normalized excluded serial numbers (`None` while unset; `Some([])` when confirmed none).
    #[schema(required = true)]
    pub excluded_serial_numbers: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let max_days_since_last_seen = settings.days(MAX_DAYS_SINCE_LAST_SEEN.key).map(u32::from);
        let max_computers_without_serial = settings.count(MAX_COMPUTERS_WITHOUT_SERIAL.key);
        let excluded_serial_numbers = settings.names(EXCLUDED_SERIAL_NUMBERS.key).map(|names| {
            names
                .iter()
                .filter_map(|name| device_roster::normalize_serial(name))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        });
        Self {
            max_days_since_last_seen,
            max_computers_without_serial,
            excluded_serial_numbers,
        }
    }
}

/// Applied sensor update policy metadata on one Falcon host (`device_policies.sensor_update`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconHostSensorUpdatePolicy)]
pub struct HostSensorUpdatePolicy {
    pub policy_id: Option<String>,
    pub applied: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exempt: Option<bool>,
    pub uninstall_protection: Option<String>,
}

/// One CrowdStrike Falcon host as returned by `GET /devices/combined/devices/v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconHost)]
pub struct Host {
    pub device_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub platform_name: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub agent_version: Option<String>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub reduced_functionality_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_type_desc: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_update_policy: Option<HostSensorUpdatePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internet_exposure: Option<String>,
}

/// One CrowdStrike Falcon alert entity from Alerts v2 (`GET /alerts/queries/alerts/v2` +
/// `POST /alerts/entities/alerts/v2`). Strictly allowlisted: never carries raw command lines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconAlert)]
pub struct Alert {
    pub composite_id: String,
    pub severity: Option<u32>,
    pub severity_name: Option<String>,
    pub status: Option<String>,
    pub product: Option<String>,
    pub tactic: Option<String>,
    pub technique: Option<String>,
    pub device_id: Option<String>,
    pub hostname: Option<String>,
    pub created_timestamp: Option<DateTime<Utc>>,
    pub updated_timestamp: Option<DateTime<Utc>>,
}

/// One CrowdStrike Falcon Discover host entity from `GET /discover/combined/hosts/v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconDiscoverHost)]
pub struct DiscoverHost {
    pub id: String,
    pub entity_type: Option<String>,
    pub last_seen_timestamp: Option<DateTime<Utc>>,
    pub first_discoverer_aid: Option<String>,
    pub last_discoverer_aid: Option<String>,
}

/// One CrowdStrike Falcon Network Scan configuration from `GET /netscan/entities/scans/v1`
/// (`nvaapi.Scan`). Strictly allowlisted: never carries scan authentication credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconNetworkScan)]
pub struct NetworkScan {
    pub id: String,
    pub name: Option<String>,
    /// `nvaapi.Scan.frequency`: `not_scheduled`, `once`, `daily`, `weekly`, `biweekly`, `monthly`.
    #[serde(default)]
    pub frequency: Option<String>,
    /// `nvaapi.Scan.type`: `discovery`, `assessment`.
    #[serde(default)]
    pub scan_type: Option<String>,
    /// `nvaapi.Scan.scheduling.frequency`: `not_scheduled`, `daily`, `weekly`, `monthly`, `one-time`.
    #[serde(default)]
    pub scheduling_frequency: Option<String>,
    /// `nvaapi.Scan.scheduling.end_date` (raw string; parsed conservatively during evaluation).
    #[serde(default)]
    pub scheduling_end_date: Option<String>,
    /// `nvaapi.Scan.next_run_timestamp` (RFC 3339 when present).
    #[serde(default)]
    pub next_run_timestamp: Option<DateTime<Utc>>,
}

/// One CrowdStrike Falcon Network Scan run from `GET /netscan/entities/scan-runs/v1`
/// (`nvaapi.ScanRun`). `started_at` maps exclusively from `start_timestamp` and `completed_at`
/// exclusively from `end_timestamp` (never `updated_timestamp` or `created_timestamp`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconNetworkScanRun)]
pub struct NetworkScanRun {
    pub id: String,
    pub scan_id: Option<String>,
    pub status: Option<String>,
    #[serde(default)]
    pub trigger_type: Option<String>,
    /// True when `nvaapi.ScanRun.config` object was present (documented for empty-`scan_id` ad-hoc runs).
    #[serde(default)]
    pub has_config: bool,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// One CrowdStrike Falcon sensor update policy from `GET /policy/combined/sensor-update/v2`.
/// Strictly allowlisted: never carries maintenance tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconSensorUpdatePolicy)]
pub struct SensorUpdatePolicy {
    pub id: String,
    pub name: Option<String>,
    pub platform_name: Option<String>,
    pub enabled: Option<bool>,
    pub build: Option<String>,
    pub uninstall_protection: Option<String>,
}

/// One CrowdStrike Falcon Spotlight vulnerability evaluation from
/// `GET /spotlight/combined/vulnerabilities/v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconSpotlightVulnerability)]
pub struct SpotlightVulnerability {
    pub id: String,
    pub aid: Option<String>,
    pub status: Option<String>,
    pub created_timestamp: Option<DateTime<Utc>>,
    pub updated_timestamp: Option<DateTime<Utc>>,
    pub cve_id: Option<String>,
    pub cve_severity: Option<String>,
    pub hostname: Option<String>,
    pub platform_name: Option<String>,
    pub internet_exposure: Option<String>,
}

/// Host internet-exposure claim extracted from Spotlight `host_info.internet_exposure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconSpotlightExposureClaim)]
pub enum SpotlightExposureClaim {
    Yes,
    No,
    Pending,
    Unknown,
}

impl SpotlightExposureClaim {
    /// Parses Spotlight `host_info.internet_exposure`; `None`/blank returns `None`.
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
        if trimmed.eq_ignore_ascii_case("yes") {
            Some(Self::Yes)
        } else if trimmed.eq_ignore_ascii_case("no") {
            Some(Self::No)
        } else if trimmed.eq_ignore_ascii_case("pending") {
            Some(Self::Pending)
        } else {
            Some(Self::Unknown)
        }
    }

    /// Conservative merge across multiple vulnerability records for the same host:
    /// `Yes` > `Unknown` > `Pending` > `No`.
    pub fn merge(a: Self, b: Self) -> Self {
        match (a, b) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Pending, _) | (_, Self::Pending) => Self::Pending,
            (Self::No, Self::No) => Self::No,
        }
    }
}

/// Per-host Spotlight summary entry (bounded by unique hosts, not unique CVEs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconSpotlightHostExposure)]
pub struct SpotlightHostExposure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internet_exposure: Option<SpotlightExposureClaim>,
}

/// Compact `O(hosts)` summary of CrowdStrike Falcon Spotlight vulnerability evaluations
/// collected during a run, replacing unbounded raw CVE arrays in `crowdstrike_falcon_runs.receipt`
/// while preserving 100% lossless offline replay across all operator settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconSpotlightSummary)]
pub struct SpotlightSummary {
    pub evaluated_records: u32,
    pub open_records: u32,
    pub closed_records: u32,
    pub expired_records: u32,
    pub unknown_status_records: u32,
    pub future_timestamp_records: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_updated_timestamp: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_created_timestamp: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_exposures: Vec<SpotlightHostExposure>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SpotlightHostKey {
    Aid(String),
    Hostname(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpotlightRecordStatus {
    Open,
    Closed,
    Expired,
    Unknown,
}

impl SpotlightRecordStatus {
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) if s.eq_ignore_ascii_case("open") || s.eq_ignore_ascii_case("reopen") => {
                Self::Open
            }
            Some(s) if s.eq_ignore_ascii_case("closed") => Self::Closed,
            Some(s) if s.eq_ignore_ascii_case("expired") => Self::Expired,
            _ => Self::Unknown,
        }
    }
}

fn checked_inc(counter: &mut u32) -> bool {
    match counter.checked_add(1) {
        Some(next) => {
            *counter = next;
            true
        }
        None => false,
    }
}

/// Streaming `O(hosts)` accumulator folding Spotlight vulnerability pages into a compact
/// [`SpotlightSummary`] with deduplication, conservative exposure merging, status classification,
/// and clock-skew validation.
#[derive(Debug)]
pub struct SpotlightAccumulator {
    reference_time: DateTime<Utc>,
    seen_ids: HashSet<String>,
    evaluated_records: u32,
    open_records: u32,
    closed_records: u32,
    expired_records: u32,
    unknown_status_records: u32,
    future_timestamp_records: u32,
    newest_updated_timestamp: Option<DateTime<Utc>>,
    newest_created_timestamp: Option<DateTime<Utc>>,
    hosts: BTreeMap<SpotlightHostKey, SpotlightHostExposure>,
}

impl SpotlightAccumulator {
    pub fn new(reference_time: DateTime<Utc>) -> Self {
        Self {
            reference_time,
            seen_ids: HashSet::new(),
            evaluated_records: 0,
            open_records: 0,
            closed_records: 0,
            expired_records: 0,
            unknown_status_records: 0,
            future_timestamp_records: 0,
            newest_updated_timestamp: None,
            newest_created_timestamp: None,
            hosts: BTreeMap::new(),
        }
    }

    /// Updates the reference timestamp before folding each HTTP page so multi-page Spotlight pulls
    /// lasting >2 minutes never falsely classify newly updated records as far-future.
    pub fn set_reference_time(&mut self, reference_time: DateTime<Utc>) {
        self.reference_time = reference_time;
    }

    /// Returns true once at least one unique vulnerability record has been folded.
    pub fn has_records(&self) -> bool {
        self.evaluated_records > 0
    }

    /// Folds one Spotlight vulnerability record (deduplicating by trimmed non-empty `id`).
    /// Returns `false` only on `u32` counter overflow.
    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        id: &str,
        aid: Option<&str>,
        status: Option<&str>,
        created_timestamp: Option<DateTime<Utc>>,
        updated_timestamp: Option<DateTime<Utc>>,
        hostname: Option<&str>,
        platform: Option<&str>,
        internet_exposure: Option<&str>,
    ) -> bool {
        let trimmed_id = id.trim();
        if !trimmed_id.is_empty() && !self.seen_ids.insert(trimmed_id.to_owned()) {
            return true;
        }
        if !checked_inc(&mut self.evaluated_records) {
            return false;
        }
        let kind = SpotlightRecordStatus::parse(status);
        let status_counter = match kind {
            SpotlightRecordStatus::Open => &mut self.open_records,
            SpotlightRecordStatus::Closed => &mut self.closed_records,
            SpotlightRecordStatus::Expired => &mut self.expired_records,
            SpotlightRecordStatus::Unknown => &mut self.unknown_status_records,
        };
        if !checked_inc(status_counter) {
            return false;
        }

        if matches!(
            kind,
            SpotlightRecordStatus::Open | SpotlightRecordStatus::Closed
        ) {
            let max_allowed = self.reference_time + MAX_CLOCK_SKEW;
            let mut has_future_timestamp = false;
            if let Some(updated) = updated_timestamp {
                if updated > max_allowed {
                    has_future_timestamp = true;
                } else {
                    self.newest_updated_timestamp = Some(
                        self.newest_updated_timestamp
                            .map_or(updated, |newest| newest.max(updated)),
                    );
                }
            }
            if let Some(created) = created_timestamp {
                if created > max_allowed {
                    has_future_timestamp = true;
                } else {
                    self.newest_created_timestamp = Some(
                        self.newest_created_timestamp
                            .map_or(created, |newest| newest.max(created)),
                    );
                }
            }
            if has_future_timestamp && !checked_inc(&mut self.future_timestamp_records) {
                return false;
            }
        }

        if kind != SpotlightRecordStatus::Expired {
            let norm_aid = aid
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);
            let trimmed_hostname = hostname.map(str::trim).filter(|s| !s.is_empty());
            let norm_hostname = trimmed_hostname.and_then(device_roster::normalize_hostname);
            let trimmed_platform = platform.map(str::trim).filter(|s| !s.is_empty());
            let claim = SpotlightExposureClaim::parse(internet_exposure);

            let key = norm_aid
                .as_ref()
                .map(|aid_key| SpotlightHostKey::Aid(aid_key.clone()))
                .or_else(|| norm_hostname.map(SpotlightHostKey::Hostname));

            if let Some(host_key) = key {
                let entry = self
                    .hosts
                    .entry(host_key)
                    .or_insert_with(|| SpotlightHostExposure {
                        aid: norm_aid,
                        hostname: None,
                        platform: None,
                        internet_exposure: None,
                    });
                if entry.hostname.is_none() {
                    entry.hostname = trimmed_hostname.map(str::to_owned);
                }
                if entry.platform.is_none() {
                    entry.platform = trimmed_platform.map(str::to_owned);
                }
                if let Some(new_claim) = claim {
                    entry.internet_exposure = Some(match entry.internet_exposure {
                        Some(existing) => SpotlightExposureClaim::merge(existing, new_claim),
                        None => new_claim,
                    });
                }
            }
        }

        true
    }

    pub fn finish(self) -> SpotlightSummary {
        let mut host_exposures: Vec<SpotlightHostExposure> = self.hosts.into_values().collect();
        host_exposures.sort_by(|a, b| (&a.aid, &a.hostname).cmp(&(&b.aid, &b.hostname)));
        SpotlightSummary {
            evaluated_records: self.evaluated_records,
            open_records: self.open_records,
            closed_records: self.closed_records,
            expired_records: self.expired_records,
            unknown_status_records: self.unknown_status_records,
            future_timestamp_records: self.future_timestamp_records,
            newest_updated_timestamp: self.newest_updated_timestamp,
            newest_created_timestamp: self.newest_created_timestamp,
            host_exposures,
        }
    }
}

/// Summarizes an in-memory slice of `SpotlightVulnerability` records (for unit tests and legacy
/// in-memory fixtures that populate `Inputs.spotlight_vulnerabilities` directly).
pub fn summarize_spotlight(
    vulnerabilities: &[SpotlightVulnerability],
    reference_time: DateTime<Utc>,
) -> Option<SpotlightSummary> {
    let mut acc = SpotlightAccumulator::new(reference_time);
    for vuln in vulnerabilities {
        if !acc.push(
            &vuln.id,
            vuln.aid.as_deref(),
            vuln.status.as_deref(),
            vuln.created_timestamp,
            vuln.updated_timestamp,
            vuln.hostname.as_deref(),
            vuln.platform_name.as_deref(),
            vuln.internet_exposure.as_deref(),
        ) {
            return None;
        }
    }
    Some(acc.finish())
}

/// Everything one run read from CrowdStrike Falcon and the workspace's recorded device roster.
/// Stored in full in `crowdstrike_falcon_runs.receipt` for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub roster: Option<device_roster::Recorded>,
    pub hosts: Vec<Host>,
    #[schema(required = true)]
    pub hosts_error: Option<SourceError>,
    /// Scopes CrowdStrike refused the client for (such as `"Hosts: READ"`).
    pub missing_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<Alert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discover_hosts: Vec<DiscoverHost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discover_hosts_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub netscan_scans: Vec<NetworkScan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub netscan_runs: Vec<NetworkScanRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netscan_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensor_update_policies: Vec<SensorUpdatePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_update_policies_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spotlight_vulnerabilities: Vec<SpotlightVulnerability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spotlight_summary: Option<SpotlightSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spotlight_vulnerabilities_error: Option<SourceError>,
    /// True when this run collected the multi-rule endpoints (false on legacy single-rule receipts).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multi_rule_collected: bool,
}

impl Inputs {
    /// Empty [`Inputs`] at `observed_at` with no errors and `multi_rule_collected: true`.
    pub fn empty(observed_at: DateTime<Utc>) -> Self {
        Self {
            observed_at,
            roster: None,
            hosts: Vec::new(),
            hosts_error: None,
            missing_scopes: Vec::new(),
            alerts: Vec::new(),
            alerts_error: None,
            discover_hosts: Vec::new(),
            discover_hosts_error: None,
            netscan_scans: Vec::new(),
            netscan_runs: Vec::new(),
            netscan_error: None,
            sensor_update_policies: Vec::new(),
            sensor_update_policies_error: None,
            spotlight_vulnerabilities: Vec::new(),
            spotlight_summary: None,
            spotlight_vulnerabilities_error: None,
            multi_rule_collected: true,
        }
    }

    pub(crate) fn has_spotlight_records(&self) -> bool {
        !self.spotlight_vulnerabilities.is_empty()
            || self
                .spotlight_summary
                .as_ref()
                .is_some_and(|summary| summary.evaluated_records > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// How a roster computer was matched to a CrowdStrike Falcon host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconMatchedBy)]
pub enum MatchedBy {
    Serial,
    Hostname,
}

/// What the rule established for one device on the roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconComputerStanding)]
pub enum Standing {
    /// In-scope managed computer matched a Falcon host seen within the window.
    Covered,
    /// In-scope managed computer matched a Falcon host whose `last_seen` is older than the window.
    Stale,
    /// In-scope managed computer had a match key but matched no Falcon host.
    Unmatched,
    /// Multiple Falcon hosts matched, or multiple computers collided on the same Falcon host.
    Ambiguous,
    /// Matched a Falcon host whose `last_seen` timestamp is missing or unparseable.
    LastSeenUnknown,
    /// In-scope managed computer has neither serial number nor hostname.
    NoMatchKey,
    /// Device has an unmapped or missing platform (`Platform::Other`).
    PlatformUnknown,
    /// Excluded by `excludedSerialNumbers`.
    Excluded,
    /// Explicitly non-computer mobile or browser-OS device (iOS, iPadOS, Android, ChromeOS).
    OutOfScope,
    /// Matched a Falcon host, but `maxDaysSinceLastSeen` is not set.
    NotDecided,
}

impl Standing {
    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::Ambiguous
                | Self::LastSeenUnknown
                | Self::NoMatchKey
                | Self::PlatformUnknown
                | Self::NotDecided
        )
    }
}

/// Per-computer result stored in the full DB receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconComputerResult)]
pub struct ComputerResult {
    pub device_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    pub platform: Platform,
    #[schema(required = true)]
    pub matched_falcon_device_id: Option<String>,
    #[schema(required = true)]
    pub matched_by: Option<MatchedBy>,
    #[schema(required = true)]
    pub agent_version: Option<String>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
    pub standing: Standing,
    pub reason: String,
}

/// A Falcon host that matched no in-scope managed computer on the roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconUnmatchedHost)]
pub struct UnmatchedHost {
    pub device_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub platform_name: Option<String>,
    #[schema(required = true)]
    pub agent_version: Option<String>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
}

/// Full assessment stored in the receipt and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Research names of unset parameters that block deciding.
    pub missing_parameters: Vec<String>,
    /// Human-readable name of the device connector that supplied the roster, if any.
    #[schema(required = true)]
    pub roster_source: Option<String>,
    /// Whether the latest device roster was complete.
    pub roster_complete: bool,
    pub in_scope: u32,
    pub covered: u32,
    pub stale: u32,
    pub unmatched: u32,
    pub undecided: u32,
    pub excluded: u32,
    pub without_serial: u32,
    pub computers: Vec<ComputerResult>,
    /// Device IDs of in-scope computers that matched no Falcon host.
    pub unmatched_computers: Vec<String>,
    /// Falcon hosts that matched no in-scope computer.
    pub unmatched_hosts: Vec<UnmatchedHost>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any fleet size while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub unknown_platform: u32,
    pub excluded: u32,
    pub without_serial: u32,
    pub matched_with_serial: u32,
    pub oldest_matched_with_serial_last_seen: Option<DateTime<Utc>>,
    pub matched_without_serial: u32,
    pub oldest_matched_without_serial_last_seen: Option<DateTime<Utc>>,
    pub unmatched_with_serial: u32,
    pub unmatched_without_serial: u32,
    pub undecided: u32,
}

impl JudgedInputs {
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.unknown_platform == 0
                && self.excluded == 0
                && self.without_serial == 0
                && self.matched_with_serial == 0
                && self.oldest_matched_with_serial_last_seen.is_none()
                && self.matched_without_serial == 0
                && self.oldest_matched_without_serial_last_seen.is_none()
                && self.unmatched_with_serial == 0
                && self.unmatched_without_serial == 0
                && self.undecided == 0;
        }
        if (self.matched_with_serial > 0) != self.oldest_matched_with_serial_last_seen.is_some()
            || (self.matched_without_serial > 0)
                != self.oldest_matched_without_serial_last_seen.is_some()
        {
            return false;
        }
        let Some(decided_without_serial) = self
            .matched_without_serial
            .checked_add(self.unmatched_without_serial)
        else {
            return false;
        };
        if decided_without_serial > self.without_serial {
            return false;
        }
        let Some(max_without_serial) = decided_without_serial.checked_add(self.undecided) else {
            return false;
        };
        if self.without_serial > max_without_serial {
            return false;
        }
        self.unknown_platform
            .checked_add(self.excluded)
            .and_then(|n| n.checked_add(self.matched_with_serial))
            .and_then(|n| n.checked_add(self.matched_without_serial))
            .and_then(|n| n.checked_add(self.unmatched_with_serial))
            .and_then(|n| n.checked_add(self.unmatched_without_serial))
            .and_then(|n| n.checked_add(self.undecided))
            .is_some()
    }

    /// Recomputes the contract outcome from the compact judged inputs and recorded settings.
    pub fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(days) = parameters.max_days_since_last_seen else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        if self.without_serial > 0 {
            let Some(max_allowed) = parameters.max_computers_without_serial else {
                return Some(ContractOutcome::InsufficientEvidence);
            };
            if self.without_serial > max_allowed {
                return Some(ContractOutcome::InsufficientEvidence);
            }
        }
        let in_scope = self
            .unknown_platform
            .checked_add(self.matched_with_serial)?
            .checked_add(self.matched_without_serial)?
            .checked_add(self.unmatched_with_serial)?
            .checked_add(self.unmatched_without_serial)?
            .checked_add(self.undecided)?;
        let stale_with_serial = self
            .oldest_matched_with_serial_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > window);
        let stale_without_serial = self
            .oldest_matched_without_serial_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > window);
        let has_undecided = self.unknown_platform > 0 || self.undecided > 0 || in_scope == 0;
        Some(if parameters.excluded_serial_numbers.is_none() {
            if self.unmatched_without_serial > 0 || stale_without_serial {
                ContractOutcome::Failed
            } else if self.unmatched_with_serial > 0 || stale_with_serial || has_undecided {
                ContractOutcome::InsufficientEvidence
            } else {
                ContractOutcome::Passed
            }
        } else if self.unmatched_without_serial > 0
            || stale_without_serial
            || self.unmatched_with_serial > 0
            || stale_with_serial
        {
            ContractOutcome::Failed
        } else if has_undecided {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

/// One record per ID, last occurrence winning (so a host seen twice across cursor pages counts
/// once). Returned deterministically ordered by ID.
pub(crate) fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
}

struct NormalizedComputer<'a> {
    device: &'a device_roster::Device,
    norm_serial: Option<String>,
    norm_hostname: Option<String>,
}

#[derive(Clone, Copy)]
enum MatchCandidate<'a> {
    Matched(&'a Host, MatchedBy),
    Ambiguous(&'static str),
    NoMatchKey,
    Unmatched,
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let roster_source = inputs.roster.as_ref().map(|recorded| {
        if recorded.roster.complete {
            recorded.source_label()
        } else {
            recorded
                .incomplete_source_label()
                .unwrap_or_else(|| recorded.source_label())
        }
    });
    let roster_complete = inputs
        .roster
        .as_ref()
        .is_some_and(|recorded| recorded.roster.complete);

    if let Some(error) = inputs.hosts_error {
        let coverage = Coverage::interrupted(!inputs.hosts.is_empty(), coverage_reason(error));
        let mut missing_parameters = Vec::new();
        if parameters.max_days_since_last_seen.is_none() {
            missing_parameters.push(MAX_DAYS_PARAMETER.to_owned());
        }
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters,
                roster_source,
                roster_complete,
                in_scope: 0,
                covered: 0,
                stale: 0,
                unmatched: 0,
                undecided: 0,
                excluded: 0,
                without_serial: 0,
                computers: Vec::new(),
                unmatched_computers: Vec::new(),
                unmatched_hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }

    let Some(recorded) = inputs
        .roster
        .as_ref()
        .filter(|recorded| recorded.roster.complete)
    else {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        let mut missing_parameters = Vec::new();
        if parameters.max_days_since_last_seen.is_none() {
            missing_parameters.push(MAX_DAYS_PARAMETER.to_owned());
        }
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters,
                roster_source,
                roster_complete,
                in_scope: 0,
                covered: 0,
                stale: 0,
                unmatched: 0,
                undecided: 0,
                excluded: 0,
                without_serial: 0,
                computers: Vec::new(),
                unmatched_computers: Vec::new(),
                unmatched_hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    };

    let hosts = latest_by_id(&inputs.hosts, |host| &host.device_id);
    let mut host_serials: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut hosts_by_serial: BTreeMap<String, Vec<&Host>> = BTreeMap::new();
    let mut hosts_by_hostname: BTreeMap<String, Vec<&Host>> = BTreeMap::new();
    for host in &hosts {
        let serial = host
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial);
        if let Some(serial_key) = &serial {
            hosts_by_serial
                .entry(serial_key.clone())
                .or_default()
                .push(*host);
        }
        host_serials.insert(host.device_id.as_str(), serial);
        if let Some(hostname_key) = host
            .hostname
            .as_deref()
            .and_then(device_roster::normalize_hostname)
        {
            hosts_by_hostname
                .entry(hostname_key)
                .or_default()
                .push(*host);
        }
    }

    let excluded_set: BTreeSet<&str> = parameters
        .excluded_serial_numbers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();

    let roster_devices = latest_by_id(&recorded.roster.devices, |device| &device.id);
    let mut roster_serials: BTreeSet<String> = BTreeSet::new();
    for device in &roster_devices {
        if let Some(serial) = device
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial)
        {
            roster_serials.insert(serial);
        }
    }

    let mut judged = JudgedInputs {
        judged: true,
        ..JudgedInputs::default()
    };
    let mut computer_results: Vec<ComputerResult> = Vec::new();
    let mut candidates: Vec<NormalizedComputer<'_>> = Vec::new();

    for device in roster_devices {
        if device.platform.is_non_computer() {
            computer_results.push(ComputerResult {
                device_id: device.id.clone(),
                serial_number: device.serial_number.clone(),
                hostname: device.hostname.clone(),
                platform: device.platform,
                matched_falcon_device_id: None,
                matched_by: None,
                agent_version: None,
                last_seen: None,
                standing: Standing::OutOfScope,
                reason: "Non-computer mobile or browser-OS platform is out of scope.".to_owned(),
            });
            continue;
        }
        if !device.platform.is_computer() {
            judged.unknown_platform = judged.unknown_platform.saturating_add(1);
            computer_results.push(ComputerResult {
                device_id: device.id.clone(),
                serial_number: device.serial_number.clone(),
                hostname: device.hostname.clone(),
                platform: device.platform,
                matched_falcon_device_id: None,
                matched_by: None,
                agent_version: None,
                last_seen: None,
                standing: Standing::PlatformUnknown,
                reason: "Device platform is unmapped or missing, so scope is undecided.".to_owned(),
            });
            continue;
        }
        let norm_serial = device
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial);
        if norm_serial
            .as_deref()
            .is_some_and(|serial| excluded_set.contains(serial))
        {
            judged.excluded = judged.excluded.saturating_add(1);
            computer_results.push(ComputerResult {
                device_id: device.id.clone(),
                serial_number: device.serial_number.clone(),
                hostname: device.hostname.clone(),
                platform: device.platform,
                matched_falcon_device_id: None,
                matched_by: None,
                agent_version: None,
                last_seen: None,
                standing: Standing::Excluded,
                reason: "Serial number is listed in excludedSerialNumbers.".to_owned(),
            });
            continue;
        }
        if norm_serial.is_none() {
            judged.without_serial = judged.without_serial.saturating_add(1);
        }
        let norm_hostname = device
            .hostname
            .as_deref()
            .and_then(device_roster::normalize_hostname);
        candidates.push(NormalizedComputer {
            device,
            norm_serial,
            norm_hostname,
        });
    }

    // Reserve every Falcon host whose normalized serial matches ANY roster device (including
    // excluded, ambiguous, Platform::Other and non-computer devices) so Pass 2 hostname fallback
    // can never steal another roster device's host.
    let mut serial_claimed_hosts: BTreeSet<&str> = BTreeSet::new();
    for serial in &roster_serials {
        if let Some(matched) = hosts_by_serial.get(serial) {
            for host in matched {
                serial_claimed_hosts.insert(host.device_id.as_str());
            }
        }
    }

    // Pass 1: primary exact serial-number matching.
    let mut tentative: Vec<Option<MatchCandidate<'_>>> = vec![None; candidates.len()];
    for (index, computer) in candidates.iter().enumerate() {
        if let Some(serial) = &computer.norm_serial
            && let Some(matched) = hosts_by_serial.get(serial)
        {
            if matched.len() == 1 {
                tentative[index] = Some(MatchCandidate::Matched(matched[0], MatchedBy::Serial));
            } else {
                tentative[index] = Some(MatchCandidate::Ambiguous(
                    "Multiple CrowdStrike Falcon hosts share this serial number.",
                ));
            }
        }
    }

    // Pass 2: exact normalized hostname fallback for computers without a serial match.
    for (index, computer) in candidates.iter().enumerate() {
        if tentative[index].is_some() {
            continue;
        }
        if let Some(hostname) = &computer.norm_hostname {
            let matching_hosts: Vec<&Host> = hosts_by_hostname
                .get(hostname)
                .into_iter()
                .flatten()
                .copied()
                .filter(|host| {
                    if serial_claimed_hosts.contains(host.device_id.as_str()) {
                        return false;
                    }
                    let host_serial = host_serials
                        .get(host.device_id.as_str())
                        .and_then(Option::as_deref);
                    !matches!(
                        (computer.norm_serial.as_deref(), host_serial),
                        (Some(comp_serial), Some(falcon_serial)) if comp_serial != falcon_serial
                    )
                })
                .collect();
            tentative[index] = Some(match matching_hosts.as_slice() {
                [host] => MatchCandidate::Matched(host, MatchedBy::Hostname),
                [] => MatchCandidate::Unmatched,
                _ => MatchCandidate::Ambiguous(
                    "Multiple CrowdStrike Falcon hosts share this hostname.",
                ),
            });
        } else if computer.norm_serial.is_none() {
            tentative[index] = Some(MatchCandidate::NoMatchKey);
        } else {
            tentative[index] = Some(MatchCandidate::Unmatched);
        }
    }

    // Pass 3: cross-computer collision detection (two roster computers resolving to the same host).
    let mut host_match_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in tentative.iter().flatten() {
        if let MatchCandidate::Matched(host, _) = *entry {
            *host_match_counts
                .entry(host.device_id.as_str())
                .or_default() += 1;
        }
    }
    for slot in &mut tentative {
        if let Some(MatchCandidate::Matched(host, _)) = *slot
            && host_match_counts
                .get(host.device_id.as_str())
                .copied()
                .unwrap_or(0)
                > 1
        {
            *slot = Some(MatchCandidate::Ambiguous(
                "Multiple managed computers matched the same CrowdStrike Falcon host.",
            ));
        }
    }

    let window = parameters
        .max_days_since_last_seen
        .and_then(|days| Duration::try_days(i64::from(days)));
    let mut matched_host_ids: BTreeSet<&str> = BTreeSet::new();
    let mut unmatched_computers: Vec<String> = Vec::new();

    for (computer, resolved) in candidates.iter().zip(tentative) {
        let resolved = resolved.unwrap_or(MatchCandidate::Unmatched);
        let has_serial = computer.norm_serial.is_some();
        match resolved {
            MatchCandidate::Matched(host, matched_by) => {
                matched_host_ids.insert(host.device_id.as_str());
                let (standing, reason) = match host.last_seen {
                    Some(last_seen) => {
                        if has_serial {
                            judged.matched_with_serial =
                                judged.matched_with_serial.saturating_add(1);
                            judged.oldest_matched_with_serial_last_seen = Some(
                                judged
                                    .oldest_matched_with_serial_last_seen
                                    .map_or(last_seen, |oldest| oldest.min(last_seen)),
                            );
                        } else {
                            judged.matched_without_serial =
                                judged.matched_without_serial.saturating_add(1);
                            judged.oldest_matched_without_serial_last_seen = Some(
                                judged
                                    .oldest_matched_without_serial_last_seen
                                    .map_or(last_seen, |oldest| oldest.min(last_seen)),
                            );
                        }
                        match window {
                            Some(window) => {
                                if inputs.observed_at - last_seen <= window {
                                    (
                                        Standing::Covered,
                                        "Matched a Falcon host reporting within the last-seen window."
                                            .to_owned(),
                                    )
                                } else {
                                    (
                                        Standing::Stale,
                                        "Matched a Falcon host whose last_seen is older than the last-seen window."
                                            .to_owned(),
                                    )
                                }
                            }
                            None => (
                                Standing::NotDecided,
                                "Matched a Falcon host, waiting for maxDaysSinceLastSeen to be set."
                                    .to_owned(),
                            ),
                        }
                    }
                    None => {
                        judged.undecided = judged.undecided.saturating_add(1);
                        let standing = if window.is_none() {
                            Standing::NotDecided
                        } else {
                            Standing::LastSeenUnknown
                        };
                        let reason = if window.is_none() {
                            "Matched a Falcon host with no usable last_seen; maxDaysSinceLastSeen is also unset."
                                .to_owned()
                        } else {
                            "Matched a Falcon host whose last_seen timestamp is missing or unreadable."
                                .to_owned()
                        };
                        (standing, reason)
                    }
                };
                computer_results.push(ComputerResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: Some(host.device_id.clone()),
                    matched_by: Some(matched_by),
                    agent_version: host.agent_version.clone(),
                    last_seen: host.last_seen,
                    standing,
                    reason,
                });
            }
            MatchCandidate::Ambiguous(message) => {
                judged.undecided = judged.undecided.saturating_add(1);
                computer_results.push(ComputerResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: None,
                    matched_by: None,
                    agent_version: None,
                    last_seen: None,
                    standing: Standing::Ambiguous,
                    reason: message.to_owned(),
                });
            }
            MatchCandidate::NoMatchKey => {
                judged.undecided = judged.undecided.saturating_add(1);
                computer_results.push(ComputerResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: None,
                    matched_by: None,
                    agent_version: None,
                    last_seen: None,
                    standing: Standing::NoMatchKey,
                    reason: "Managed computer has neither a serial number nor a hostname to match against Falcon."
                        .to_owned(),
                });
            }
            MatchCandidate::Unmatched => {
                if has_serial {
                    judged.unmatched_with_serial = judged.unmatched_with_serial.saturating_add(1);
                } else {
                    judged.unmatched_without_serial =
                        judged.unmatched_without_serial.saturating_add(1);
                }
                unmatched_computers.push(computer.device.id.clone());
                computer_results.push(ComputerResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: None,
                    matched_by: None,
                    agent_version: None,
                    last_seen: None,
                    standing: Standing::Unmatched,
                    reason: "No matching CrowdStrike Falcon host was found.".to_owned(),
                });
            }
        }
    }

    computer_results
        .sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));
    unmatched_computers.sort();

    let mut unmatched_hosts: Vec<UnmatchedHost> = hosts
        .into_iter()
        .filter(|host| !matched_host_ids.contains(host.device_id.as_str()))
        .map(|host| UnmatchedHost {
            device_id: host.device_id.clone(),
            serial_number: host.serial_number.clone(),
            hostname: host.hostname.clone(),
            platform_name: host.platform_name.clone(),
            agent_version: host.agent_version.clone(),
            last_seen: host.last_seen,
        })
        .collect();
    unmatched_hosts
        .sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));

    let count = |pred: fn(Standing) -> bool| -> u32 {
        computer_results
            .iter()
            .filter(|computer| pred(computer.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let covered = count(|standing| standing == Standing::Covered);
    let stale = count(|standing| standing == Standing::Stale);
    let unmatched = count(|standing| standing == Standing::Unmatched);
    let undecided = count(Standing::is_undecided);
    let excluded = count(|standing| standing == Standing::Excluded);
    let in_scope = covered
        .saturating_add(stale)
        .saturating_add(unmatched)
        .saturating_add(undecided);

    let mut missing_parameters = Vec::new();
    if parameters.max_days_since_last_seen.is_none() {
        missing_parameters.push(MAX_DAYS_PARAMETER.to_owned());
    }
    if judged.without_serial > 0 && parameters.max_computers_without_serial.is_none() {
        missing_parameters.push(MAX_WITHOUT_SERIAL_PARAMETER.to_owned());
    }
    let without_serial_blocked = judged.without_serial > 0
        && parameters
            .max_computers_without_serial
            .is_none_or(|max| judged.without_serial > max);
    if let Some(window) = window
        && !without_serial_blocked
        && parameters.excluded_serial_numbers.is_none()
    {
        let stale_without_serial = judged
            .oldest_matched_without_serial_last_seen
            .is_some_and(|last_seen| inputs.observed_at - last_seen > window);
        let stale_with_serial = judged
            .oldest_matched_with_serial_last_seen
            .is_some_and(|last_seen| inputs.observed_at - last_seen > window);
        if judged.unmatched_without_serial == 0
            && !stale_without_serial
            && (judged.unmatched_with_serial > 0 || stale_with_serial)
        {
            missing_parameters.push(EXCLUDED_SERIALS_PARAMETER.to_owned());
        }
    }

    let outcome = Outcome::from_contract(
        judged
            .outcome(parameters, inputs.observed_at)
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    );
    let mut coverage = Coverage::complete();
    if outcome == Outcome::InsufficientEvidence && !missing_parameters.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            roster_source,
            roster_complete,
            in_scope,
            covered,
            stale,
            unmatched,
            undecided,
            excluded,
            without_serial: judged.without_serial,
            computers: computer_results,
            unmatched_computers,
            unmatched_hosts,
        },
        judged,
    )
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    evaluate(inputs, &parameters).0
}

pub(crate) fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_hosts(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let excluded_allowed = matches!(
        judged
            .settings
            .get(EXCLUDED_SERIAL_NUMBERS.key)
            .map(|setting| &setting.state),
        Some(SettingState::Operator { .. })
    );
    if !excluded_allowed && inputs.excluded > 0 {
        return None;
    }
    inputs.outcome(
        &Parameters::from_settings(&judged.settings),
        judged.finished_at,
    )
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|name| match name.as_str() {
            MAX_DAYS_PARAMETER => Some(MAX_DAYS_SINCE_LAST_SEEN.key),
            MAX_WITHOUT_SERIAL_PARAMETER => Some(MAX_COMPUTERS_WITHOUT_SERIAL.key),
            EXCLUDED_SERIALS_PARAMETER => Some(EXCLUDED_SERIAL_NUMBERS.key),
            _ => None,
        })
        .collect()
}

pub(crate) fn rebuilt_coverage(state: CoverageState, reasons: &[CoverageReason]) -> Coverage {
    let observed_any = state == CoverageState::Partial;
    reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
}

pub(crate) fn when(value: Option<DateTime<Utc>>) -> String {
    value.map_or_else(
        || "never".to_owned(),
        |value| value.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
}

pub(crate) fn source_error_detail(
    error: SourceError,
    endpoint: &str,
    scope: &str,
    resource: &str,
) -> String {
    match error {
        SourceError::Authentication => format!(
            "CrowdStrike Falcon refused the client credentials or bearer token, so {resource} could not be read."
        ),
        SourceError::ScopeDenied => format!(
            "CrowdStrike Falcon refused {endpoint}: grant the API client the {scope} scope (and confirm the required Falcon module is licensed)."
        ),
        SourceError::RateLimited => format!(
            "CrowdStrike Falcon returned HTTP 429 beyond the retry budget, so {resource} could not be read in full."
        ),
        SourceError::PaginationGap => format!(
            "The CrowdStrike Falcon {resource} listing stopped before its final page or returned an inconsistent cursor/total, so coverage is incomplete."
        ),
        SourceError::Unavailable => {
            format!("CrowdStrike Falcon could not be reached, so {resource} could not be read.")
        }
        SourceError::InvalidResponse => {
            format!("CrowdStrike Falcon returned an unreadable {resource} response.")
        }
    }
}

fn computer_observation(computer: &ComputerResult, observed_at: DateTime<Utc>) -> Observation {
    let label_id = computer
        .serial_number
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            computer
                .hostname
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or(&computer.device_id);
    let matched = match (&computer.matched_falcon_device_id, computer.matched_by) {
        (Some(falcon_id), Some(MatchedBy::Serial)) => format!("Falcon host {falcon_id} (serial)"),
        (Some(falcon_id), Some(MatchedBy::Hostname)) => {
            format!("Falcon host {falcon_id} (hostname)")
        }
        _ => "no Falcon host".to_owned(),
    };
    Observation {
        key: format!("computer-{}", computer.device_id),
        label: format!("Computer {label_id}"),
        detail: format!(
            "Platform {:?}; serial {}; hostname {}; matched {matched}; agent {}; last seen {}. {}",
            computer.platform,
            computer.serial_number.as_deref().unwrap_or("none"),
            computer.hostname.as_deref().unwrap_or("none"),
            computer.agent_version.as_deref().unwrap_or("unknown"),
            when(computer.last_seen),
            computer.reason,
        ),
        source: format!("{SOURCE}, roster device {}", computer.device_id),
        observed_at,
    }
}

fn hosts_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "CrowdStrike Falcon refused the client credentials or bearer token, so hosts could not be read."
        }
        SourceError::ScopeDenied => {
            "CrowdStrike Falcon refused GET /devices/combined/devices/v1: grant the API client the Hosts: READ scope."
        }
        SourceError::RateLimited => {
            "CrowdStrike Falcon returned HTTP 429 beyond the retry budget, so hosts could not be read in full."
        }
        SourceError::PaginationGap => {
            "The CrowdStrike Falcon host listing stopped before its final page or returned an inconsistent cursor/total, so coverage is incomplete."
        }
        SourceError::Unavailable => {
            "CrowdStrike Falcon could not be reached, so hosts could not be read."
        }
        SourceError::InvalidResponse => {
            "CrowdStrike Falcon returned an unreadable host listing response."
        }
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs (including errors and missing/incomplete rosters) and
/// binary-searching listed computer observations to guarantee the export stays within
/// `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = Parameters::from_settings(settings);
    let (_, judged_inputs) = evaluate(inputs, &parameters);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);

    let summary_detail = if let Some(error) = inputs.hosts_error {
        hosts_error_detail(error).to_owned()
    } else if inputs.roster.is_none() {
        "No device connector has recorded a device roster for this workspace yet, so managed computers cannot be judged."
            .to_owned()
    } else if !assessment.roster_complete {
        if let Some(recorded) = inputs.roster.as_ref() {
            let all = recorded.source_label();
            match recorded.incomplete_source_label() {
                Some(incomplete) if incomplete != all => format!(
                    "The latest device roster from {incomplete} is incomplete (active device connectors: {all}), so managed computers cannot be judged."
                ),
                Some(incomplete) => format!(
                    "The latest device roster from {incomplete} is incomplete, so managed computers cannot be judged."
                ),
                None => format!(
                    "The latest device roster from {all} is incomplete, so managed computers cannot be judged."
                ),
            }
        } else {
            format!(
                "The latest device roster from {} is incomplete, so managed computers cannot be judged.",
                assessment
                    .roster_source
                    .as_deref()
                    .unwrap_or("the device connector")
            )
        }
    } else {
        format!(
            "{} of {} managed computers in scope have a reporting Falcon sensor; {} stale, {} unmatched, {} undecided, {} excluded.",
            assessment.covered,
            assessment.in_scope,
            assessment.stale,
            assessment.unmatched,
            assessment.undecided,
            assessment.excluded,
        )
    };

    let mut facts = vec![Observation {
        key: "computers".to_owned(),
        label: "Managed computers".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if inputs.hosts_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: format!("scope-{HOSTS_SCOPE}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused the host listing that requires {HOSTS_SCOPE}."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if judged_inputs.judged
        && assessment.without_serial > 0
        && let Some(max_allowed) = parameters.max_computers_without_serial
        && assessment.without_serial > max_allowed
    {
        facts.push(Observation {
            key: "computers-without-serial-limit".to_owned(),
            label: "Serial-number limit exceeded".to_owned(),
            detail: format!(
                "{} managed computers lack a serial number, exceeding the operator limit of {max_allowed} ({MAX_WITHOUT_SERIAL_PARAMETER}), so the join stays undecided.",
                assessment.without_serial
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for name in &assessment.missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let mut listed: Vec<&ComputerResult> = assessment
        .computers
        .iter()
        .filter(|computer| computer.standing != Standing::OutOfScope)
        .collect();
    listed.sort_by_key(|computer| match computer.standing {
        Standing::Unmatched | Standing::Stale => 0,
        Standing::Covered => 2,
        Standing::Excluded => 3,
        _ => 1,
    });

    let description = if inputs.hosts_error.is_some() || !assessment.roster_complete {
        "CrowdStrike Falcon sensor coverage could not be judged because the host listing or device roster was incomplete."
            .to_owned()
    } else {
        format!(
            "CrowdStrike Falcon sensor coverage of the {} managed computers in scope.",
            assessment.in_scope
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|computer| computer_observation(computer, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "computers-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more computers are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["device_roster".to_owned(), "hosts".to_owned()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// Resolved test settings for all five parameter-bearing CrowdStrike Falcon rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSettings {
    pub sensor_coverage: Settings,
    pub alerts_triaged: Settings,
    pub discover_asset_discovery: Settings,
    pub edr_telemetry_coverage: Settings,
    pub spotlight_scanner_active: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            sensor_coverage: Settings::defaults(PARAMETERS.parameters),
            alerts_triaged: Settings::defaults(alerts_triaged::PARAMETERS.parameters),
            discover_asset_discovery: Settings::defaults(
                discover_asset_discovery::PARAMETERS.parameters,
            ),
            edr_telemetry_coverage: Settings::defaults(
                edr_telemetry_coverage::PARAMETERS.parameters,
            ),
            spotlight_scanner_active: Settings::defaults(
                spotlight_scanner_active::PARAMETERS.parameters,
            ),
        }
    }

    pub fn with_sensor_coverage(sensor_coverage: Settings) -> Self {
        Self {
            sensor_coverage,
            ..Self::defaults()
        }
    }

    pub async fn resolve(
        connection: &mut sqlx::PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            sensor_coverage: test_settings::resolve(connection, workspace, &PARAMETERS).await?,
            alerts_triaged: test_settings::resolve(
                connection,
                workspace,
                &alerts_triaged::PARAMETERS,
            )
            .await?,
            discover_asset_discovery: test_settings::resolve(
                connection,
                workspace,
                &discover_asset_discovery::PARAMETERS,
            )
            .await?,
            edr_telemetry_coverage: test_settings::resolve(
                connection,
                workspace,
                &edr_telemetry_coverage::PARAMETERS,
            )
            .await?,
            spotlight_scanner_active: test_settings::resolve(
                connection,
                workspace,
                &spotlight_scanner_active::PARAMETERS,
            )
            .await?,
        })
    }

    pub fn require_network_scans(&self) -> bool {
        discover_asset_discovery::require_network_scans(&self.discover_asset_discovery)
            == Some(true)
    }
}

/// Stored record of one run: rule version, full inputs (including the roster snapshot), parameters
/// used, and full assessments across all six CrowdStrike Falcon checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub parameters: Parameters,
    pub assessment: Assessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub alerts_triaged: Option<alerts_triaged::RuleReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub discover_asset_discovery: Option<discover_asset_discovery::RuleReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub edr_telemetry_coverage: Option<edr_telemetry_coverage::RuleReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub sensor_uninstall_protection: Option<sensor_uninstall_protection::RuleReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub spotlight_scanner_active: Option<spotlight_scanner_active::RuleReceipt>,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        Self::new_all(
            inputs,
            &RuleSettings::with_sensor_coverage(settings.clone()),
        )
    }

    pub fn new_all(inputs: Inputs, settings: &RuleSettings) -> Self {
        let parameters = Parameters::from_settings(&settings.sensor_coverage);
        let assessment = assess_parameters(&inputs, &parameters);
        let alerts_triaged = Some(alerts_triaged::RuleReceipt::new(
            &inputs,
            &settings.alerts_triaged,
        ));
        let discover_asset_discovery = Some(discover_asset_discovery::RuleReceipt::new(
            &inputs,
            &settings.discover_asset_discovery,
        ));
        let edr_telemetry_coverage = Some(edr_telemetry_coverage::RuleReceipt::new(
            &inputs,
            &settings.edr_telemetry_coverage,
        ));
        let sensor_uninstall_protection =
            Some(sensor_uninstall_protection::RuleReceipt::new(&inputs));
        let spotlight_scanner_active = Some(spotlight_scanner_active::RuleReceipt::new(
            &inputs,
            &settings.spotlight_scanner_active,
        ));
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            parameters,
            assessment,
            alerts_triaged,
            discover_asset_discovery,
            edr_telemetry_coverage,
            sensor_uninstall_protection,
            spotlight_scanner_active,
        }
    }

    /// Recomputes the sensor-coverage assessment offline from the stored inputs under `settings`
    /// without network or database calls.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays sensor coverage using the parameters recorded on the receipt, returning `None` if
    /// `rule_version` is not recognized by this release.
    pub fn replay_recorded(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(&self.inputs, &self.parameters).outcome)
    }

    /// The stored outcome for `rule_id` from this receipt, if this receipt evaluated `rule_id`.
    pub fn stored_outcome_for(&self, rule_id: &str) -> Option<Outcome> {
        if rule_id == RULE_ID {
            return Some(self.assessment.outcome);
        }
        if !self.inputs.multi_rule_collected {
            return None;
        }
        match rule_id {
            alerts_triaged::RULE_ID => self.alerts_triaged.as_ref().map(|r| r.assessment.outcome),
            discover_asset_discovery::RULE_ID => self
                .discover_asset_discovery
                .as_ref()
                .map(|r| r.assessment.outcome),
            edr_telemetry_coverage::RULE_ID => self
                .edr_telemetry_coverage
                .as_ref()
                .map(|r| r.assessment.outcome),
            sensor_uninstall_protection::RULE_ID => self
                .sensor_uninstall_protection
                .as_ref()
                .map(|r| r.assessment.outcome),
            spotlight_scanner_active::RULE_ID => self
                .spotlight_scanner_active
                .as_ref()
                .map(|r| r.assessment.outcome),
            _ => None,
        }
    }

    /// Recomputes `rule_id`'s outcome offline from the stored inputs under `settings`.
    pub fn replay_rule(&self, rule_id: &str, settings: Option<&Settings>) -> Option<Outcome> {
        if rule_id == RULE_ID {
            return settings.map(|s| assess(&self.inputs, s).outcome);
        }
        if !self.inputs.multi_rule_collected {
            return None;
        }
        match rule_id {
            alerts_triaged::RULE_ID => {
                settings.map(|s| alerts_triaged::assess(&self.inputs, s).outcome)
            }
            discover_asset_discovery::RULE_ID => {
                settings.map(|s| discover_asset_discovery::assess(&self.inputs, s).outcome)
            }
            edr_telemetry_coverage::RULE_ID => {
                settings.map(|s| edr_telemetry_coverage::assess(&self.inputs, s).outcome)
            }
            sensor_uninstall_protection::RULE_ID => {
                Some(sensor_uninstall_protection::assess(&self.inputs).outcome)
            }
            spotlight_scanner_active::RULE_ID => {
                settings.map(|s| spotlight_scanner_active::assess(&self.inputs, s).outcome)
            }
            _ => None,
        }
    }
}
