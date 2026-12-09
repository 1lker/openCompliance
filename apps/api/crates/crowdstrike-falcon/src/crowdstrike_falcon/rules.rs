//! CrowdStrike Falcon sensor coverage rule as pure functions of what one run read.
//!
//! A stored receipt carries every input (including the device roster snapshot read when the run
//! started) and the operator parameters used, and each recorded check carries its operator
//! settings and compact judged inputs (`JudgedInputs`), so both [`Receipt::replay`] and
//! connector-check replay reproduce the verdict offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
    },
    device_roster::{self, Platform},
    test_settings::{self, Kind, Parameter, RuleParameters, Settings, State as SettingState},
};

/// Narrowest CrowdStrike Falcon scope required for host coverage.
pub const HOSTS_SCOPE: &str = "Hosts: READ";
/// Every scope the connector reads with; read-only only.
pub const SCOPES: [&str; 1] = [HOSTS_SCOPE];

pub const RULE_ID: &str = "crowdstrike-falcon-sensor-coverage";
pub const RULE_VERSION: &str = "crowdstrike-falcon-sensor-coverage@1";
pub const SOURCE: &str = "CrowdStrike Falcon API";
pub const COLLECTOR_VERSION: &str = "crowdstrike-falcon-collector@1";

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

/// Derives connection health from the Falcon API outcome of a run.
///
/// Missing or incomplete device rosters leave Falcon health `Verified` because CrowdStrike Falcon
/// itself answered in full. Expired or invalid credentials record `Revoked` with `reason: None`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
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
    match inputs.hosts_error {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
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

fn rebuilt_coverage(assessment: &Assessment) -> Coverage {
    let observed_any = assessment.coverage == CoverageState::Partial;
    assessment
        .coverage_reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
}

fn when(value: Option<DateTime<Utc>>) -> String {
    value.map_or_else(
        || "never".to_owned(),
        |value| value.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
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

    for scope in &inputs.missing_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("CrowdStrike Falcon refused the host listing that requires {scope}."),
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
                coverage: rebuilt_coverage(assessment),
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

/// Stored record of one run: rule version, full inputs (including the roster snapshot), parameters
/// used, and full assessment including per-computer evidence and unmatched lists on both sides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub parameters: Parameters,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let assessment = assess_parameters(&inputs, &parameters);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            parameters,
            assessment,
        }
    }

    /// Recomputes the assessment offline from the stored inputs under `settings` without network or
    /// database calls.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays using the parameters recorded on the receipt, returning `None` if `rule_version` is
    /// not recognized by this release.
    pub fn replay_recorded(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(&self.inputs, &self.parameters).outcome)
    }
}
