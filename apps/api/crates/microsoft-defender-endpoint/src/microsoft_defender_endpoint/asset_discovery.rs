//! Pure evaluation rules, catalog metadata, test settings, portable replay judge, and offline
//! receipt for Microsoft Defender for Endpoint automated asset discovery and authenticated
//! network device scanning (`microsoft-defender-endpoint-asset-discovery-and-network-scanning@1`).
//!
//! Evaluates:
//! 1. Tenant machine inventory from `GET https://api.security.microsoft.com/api/machines` grouped
//!    by `onboardingStatus` (`Onboarded`, `CanBeOnboarded`, `Unsupported`, `InsufficientInfo`),
//! 2. Configured Authenticated Network Device Scan definitions from the documented preview API
//!    `GET https://api.security.microsoft.com/api/DeviceAuthenticatedScanDefinitions` (sanitized
//!    at the wire boundary so SNMP authentication payloads are never read, stored, or logged),
//! 3. Per-definition scan history from
//!    `POST https://api.security.microsoft.com/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`,
//! 4. Optional aggregate `DeviceInfo` hunting telemetry from
//!    `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery` (`ThreatHunting.Read.All`).
//!
//! Sources:
//! - Australian Signals Directorate ISM `ism-1807` (fortnightly = 14 days / 336 hours):
//!   <https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/v2026.09.4/ISM_catalog.json>
//! - Device discovery in Microsoft Defender for Endpoint (continuous passive observation; Standard
//!   discovery active probing runs typically no more than once every three weeks when network
//!   characteristics do not change):
//!   <https://learn.microsoft.com/en-us/defender-endpoint/device-discovery>
//! - List machines (`$top` max 10,000, 100 calls/min, 1,500 calls/hr):
//!   <https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines>
//! - Authenticated scan definitions & scan history (100 calls/min, 1,500 calls/hr):
//!   <https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-scan-definitions>
//!   <https://learn.microsoft.com/en-us/defender-endpoint/api/get-scan-history-by-definition>

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    AuthenticatedScanDefinition, AuthenticatedScanHistoryEntry, COLLECTOR_VERSION,
    DeviceInfoHuntingSummary, MACHINE_READ_ALL_PERMISSION, Machine, Outcome, PROVIDER, SOURCE,
    SourceError, coverage_reason, fit_check_result, is_future_timestamp, rebuilt_coverage_parts,
    sanitize_text, when,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Fixed, Kind, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings as TestSettings, Sourced, State as SettingState,
    },
};

/// Every required WindowsDefenderATP application permission for this rule.
/// Optional Microsoft Graph `ThreatHunting.Read.All` is never required to pass.
pub const PERMISSIONS: [&str; 1] = [MACHINE_READ_ALL_PERMISSION];

/// Current rule version recorded on checks and receipts.
pub const RULE_VERSION: &str = "microsoft-defender-endpoint-asset-discovery-and-network-scanning@1";

/// Australian Signals Directorate ISM `ISM-1807` fortnightly asset discovery cadence (14 days).
pub const DEFAULT_MAX_DISCOVERY_AGE_DAYS: u16 = 14;
pub const DEFAULT_MAX_DISCOVERY_AGE_SOURCE: &str =
    "Australian Signals Directorate Information Security Manual (ISM-1807)";
pub const DEFAULT_MAX_DISCOVERY_AGE_URL: &str = "https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/v2026.09.4/ISM_catalog.json";

/// Calendar hours per day used with checked arithmetic to derive the maximum scan interval
/// (`14 * 24 = 336` hours at the ISM-1807 fortnightly default).
const HOURS_PER_DAY: u32 = 24;

/// Research parameter names reported in observations and `missing_parameters`.
pub const MAX_DISCOVERY_AGE_DAYS_PARAMETER_NAME: &str = "maxDiscoveryAgeDays";
pub const REQUIRE_AUTHENTICATED_NETWORK_SCANS_PARAMETER_NAME: &str =
    "requireAuthenticatedNetworkScans";

/// Required scope and active-probing cadence caveat surfaced in catalog copy and observations.
pub const DISCOVERY_SCOPE_CAVEAT: &str = "Microsoft states Standard discovery active probing runs typically no more than once every three weeks when network characteristics do not change (while passive observation is continuous). Microsoft Defender for Endpoint covers internal subnets observed by onboarded sensors and SNMP scan targets only; external internet-facing attack surface discovery requires a dedicated external ASM/scanner (such as Tenable, Qualys, Rapid7, or RunZero).";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-defender-endpoint-asset-discovery-and-network-scanning",
    version: RULE_VERSION,
    provider: PROVIDER,
    permissions: &PERMISSIONS,
    check_prefix: "microsoft-defender-endpoint-asset-discovery-and-network-scanning",
    record_addressed: true,
    title: "Automated asset discovery and authenticated network scans run fortnightly",
    statement: "Microsoft Defender for Endpoint must observe active endpoint and unmanaged-device discovery within the configured discovery age window (recommended 14 days per ISM-1807), and configured Authenticated Network Device Scans must be active with intervalInHours at most that window (336 hours at 14 days) and a completed scan within that window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Microsoft Defender for Endpoint tenant machine inventory across onboardingStatus values (Onboarded, CanBeOnboarded, Unsupported, InsufficientInfo), configured Authenticated Network Device Scan definitions and scan history (documented preview API), and optional Microsoft Graph DeviceInfo hunting telemetry. Covers internal subnets observed by onboarded sensors and SNMP scan targets only; external internet-facing attack surface discovery requires a dedicated external ASM/scanner (such as Tenable, Qualys, Rapid7, or RunZero).",
    how_to_fix: "Enable Microsoft Defender for Endpoint Plan 2 Device Discovery (and the Enterprise IoT Security add-on or Microsoft 365 E5 for IoT vulnerability assessment where applicable), ensure onboarded sensors actively observe internal subnets within Maximum discovery age, and configure active Authenticated Network Device Scans with intervalInHours at most 336 (fortnightly) whose runs complete cleanly. If authenticated network device scanning is out of scope for this tenant, set Require authenticated network scans to false in this test's Settings section and confirm unmanaged-device discovery is active. When evidence is insufficient, grant the Entra app registration WindowsDefenderATP application permission Machine.Read.All with admin consent (and optional Microsoft Graph ThreatHunting.Read.All for DeviceInfo hunting), authenticate with scope https://api.securitycenter.microsoft.com/.default, and verify the preview DeviceAuthenticatedScanDefinitions endpoint is available for the tenant.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads tenant machines from GET https://api.security.microsoft.com/api/machines grouped by onboardingStatus (Onboarded, CanBeOnboarded, Unsupported, InsufficientInfo) with newest lastSeen, reads Authenticated Network Device Scan definitions from the documented preview API GET https://api.security.microsoft.com/api/DeviceAuthenticatedScanDefinitions and per-definition history from POST https://api.security.microsoft.com/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId (discarding SNMP credentials at the wire boundary), and optionally incorporates aggregate DeviceInfo hunting telemetry from POST https://graph.microsoft.com/v1.0/security/runHuntingQuery. Caveat: Microsoft states Standard discovery active probing runs typically no more than once every three weeks when network characteristics do not change (while passive observation is continuous). MDE covers internal subnets observed by onboarded sensors and SNMP scan targets only; external internet-facing attack surface discovery requires a dedicated external ASM/scanner (such as Tenable, Qualys, Rapid7, or RunZero).",
        passes_when: "Require authenticated network scans is explicitly set (true or false), at least one recognized device is seen within Maximum discovery age (default 14 days per ISM-1807), zero machines have unrecognized/missing onboardingStatus, and either at least one Authenticated Network Device Scan definition is configured and every configured definition is active with 1 <= intervalInHours <= (days * 24) (336 hours at 14 days) and a completed scan within that window, or Require authenticated network scans is set to false and unmanaged-device discovery is confirmed within that window.",
        fails_when: "Zero recognized devices are seen within Maximum discovery age (with no machines omitting lastSeen or carrying unrecognized/missing onboardingStatus), or Require authenticated network scans is set to true and any configured Authenticated Network Device Scan definition is inactive, has intervalInHours equal to 0 or greater than (days * 24) (336 hours at 14 days), or has no completed scan within Maximum discovery age.",
        insufficient_when: "The app lacks Machine.Read.All or admin consent, the token audience is wrong, /api/machines returns HTTP 404 (no machines in retention) or fails/throttles/stops mid-pagination, any machine carries a missing/unrecognized onboardingStatus, zero devices are fresh while some machines omit or report future lastSeen, Require authenticated network scans is unset, the preview DeviceAuthenticatedScanDefinitions or scan-history endpoint returns HTTP 403/404 or fails/throttles/stops mid-pagination while scans are required, zero Authenticated Network Scan definitions are configured while Require authenticated network scans is true, Require authenticated network scans is false while neither unmanaged-device discovery nor healthy configured scans can be confirmed, or a scan definition omits isActive, intervalInHours, LastScanned (or reports future LastScanned), or a recognized ScanStatus.",
        ..RuleVersion::BASE
    }],
};

/// Longest whole days since a device or completed network scan was seen (recommended 14 days for
/// ISM-1807 fortnightly asset discovery).
pub const MAX_DISCOVERY_AGE_DAYS: Parameter = Parameter {
    key: "max_discovery_age_days",
    label: "Maximum discovery age",
    description: "Longest whole days since an onboarded or discovered device was seen, and longest allowed interval and recency window (days * 24 hours) for Authenticated Network Device Scans.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_MAX_DISCOVERY_AGE_DAYS),
        source: DEFAULT_MAX_DISCOVERY_AGE_SOURCE,
        version: DEFAULT_MAX_DISCOVERY_AGE_URL,
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days (recommended 14 for fortnightly ISM-1807)",
    ignore_case: false,
};

/// Whether configured Authenticated Network Device Scans are required in scope for this tenant.
pub const REQUIRE_AUTHENTICATED_NETWORK_SCANS: Parameter = Parameter {
    key: "require_authenticated_network_scans",
    label: "Require authenticated network scans",
    description: "Whether at least one active Authenticated Network Device Scan definition is required in scope (true or false).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[MAX_DISCOVERY_AGE_DAYS, REQUIRE_AUTHENTICATED_NETWORK_SCANS],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_DISCOVERY_AGE_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(test_settings::MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_asset_discovery,
};

/// Effective settings for one evaluation of the Defender asset discovery and network scanning rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// Longest whole days since a device or completed network scan was seen (1..=65535; default 14).
    pub max_discovery_age_days: u16,
    /// `None` while `require_authenticated_network_scans` is unset; `Some(true)` when network
    /// scans are required in scope; `Some(false)` when explicitly excluded.
    pub require_authenticated_network_scans: Option<bool>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_discovery_age_days: DEFAULT_MAX_DISCOVERY_AGE_DAYS,
            require_authenticated_network_scans: None,
        }
    }
}

impl Settings {
    /// Extracts the typed rule settings from resolved [`TestSettings`].
    /// Returns `None` if a required parameter is missing or carries an invalid value.
    pub fn from_test_settings(settings: &TestSettings) -> Option<Self> {
        if !settings.conforms(PARAMETERS.parameters) {
            return None;
        }
        let max_discovery_age_days = settings
            .days(MAX_DISCOVERY_AGE_DAYS.key)
            .filter(|&days| days >= 1)?;
        let require_setting = settings.get(REQUIRE_AUTHENTICATED_NETWORK_SCANS.key)?;
        let require_authenticated_network_scans = match &require_setting.state {
            SettingState::Unset => None,
            _ => Some(test_settings::parse_bool_setting(
                settings,
                REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
            )?),
        };
        Some(Self {
            max_discovery_age_days,
            require_authenticated_network_scans,
        })
    }
}

/// Full offline inputs captured for one Defender asset discovery and network scanning run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub machines: Vec<Machine>,
    #[serde(default)]
    pub machines_error: Option<SourceError>,
    #[serde(default)]
    pub scan_definitions: Vec<AuthenticatedScanDefinition>,
    #[serde(default)]
    pub scan_definitions_error: Option<SourceError>,
    #[serde(default)]
    pub hunting_device_info: Option<DeviceInfoHuntingSummary>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
}

/// Counts and newest `lastSeen` for one `onboardingStatus` category.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusBucket {
    pub total: u32,
    pub recent: u32,
    pub stale: u32,
    pub unknown_last_seen: u32,
    pub newest_last_seen: Option<DateTime<Utc>>,
}

impl StatusBucket {
    fn record(
        &mut self,
        last_seen: Option<DateTime<Utc>>,
        cutoff: DateTime<Utc>,
        observed_at: DateTime<Utc>,
    ) -> bool {
        let Some(total) = self.total.checked_add(1) else {
            return false;
        };
        self.total = total;
        match last_seen {
            Some(ts) if !is_future_timestamp(ts, observed_at) => {
                self.newest_last_seen = Some(
                    self.newest_last_seen
                        .map_or(ts, |existing| existing.max(ts)),
                );
                if ts >= cutoff {
                    let Some(recent) = self.recent.checked_add(1) else {
                        return false;
                    };
                    self.recent = recent;
                } else {
                    let Some(stale) = self.stale.checked_add(1) else {
                        return false;
                    };
                    self.stale = stale;
                }
            }
            None | Some(_) => {
                let Some(unknown) = self.unknown_last_seen.checked_add(1) else {
                    return false;
                };
                self.unknown_last_seen = unknown;
            }
        }
        true
    }
}

/// Machine counts grouped by Defender `onboardingStatus`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OnboardingCounts {
    pub onboarded: StatusBucket,
    pub can_be_onboarded: StatusBucket,
    pub unsupported: StatusBucket,
    pub insufficient_info: StatusBucket,
    pub other_or_missing: StatusBucket,
}

/// Evaluation standing of one Authenticated Network Device Scan definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanDefinitionStanding {
    /// Active definition with `1 <= intervalInHours <= max_scan_interval_hours` and a completed
    /// scan within `maxDiscoveryAgeDays`.
    Healthy,
    /// `isActive` is `false`.
    Inactive,
    /// `intervalInHours` is `0` (not a valid recurring schedule).
    InvalidInterval,
    /// `intervalInHours` exceeds `maxDiscoveryAgeDays * 24` (e.g. `> 336` at 14 days).
    IntervalTooLong,
    /// No completed scan ran within `maxDiscoveryAgeDays` (empty history, stale completed scan,
    /// or only failed/non-completed runs).
    StaleOrUncompleted,
    /// `isActive` or `intervalInHours` was omitted or unparseable.
    ConfigurationUnknown,
    /// Fetching per-definition scan history returned an API error.
    HistoryError,
    /// Scan history carried an unparseable/missing `LastScanned` or unrecognized `ScanStatus` and
    /// no confirmed completed scan within `maxDiscoveryAgeDays`.
    HistoryUnknown,
}

impl ScanDefinitionStanding {
    fn is_failing(self) -> bool {
        matches!(
            self,
            Self::Inactive
                | Self::InvalidInterval
                | Self::IntervalTooLong
                | Self::StaleOrUncompleted
        )
    }

    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::ConfigurationUnknown | Self::HistoryError | Self::HistoryUnknown
        )
    }
}

/// Evidence recorded for one Authenticated Network Device Scan definition (strictly secret-free).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanDefinitionResult {
    pub id: String,
    pub scan_type: Option<String>,
    pub is_active: Option<bool>,
    pub interval_in_hours: Option<u32>,
    pub target_type: Option<String>,
    pub latest_last_scanned: Option<DateTime<Utc>>,
    pub latest_scan_status: Option<String>,
    pub standing: ScanDefinitionStanding,
    pub reason: String,
}

/// Full assessment produced by [`assess`] and persisted inside the run's receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub total_machines: u32,
    pub recent_machines: u32,
    pub recent_unmanaged_machines: u32,
    pub unknown_onboarding_machines: u32,
    pub unknown_last_seen_machines: u32,
    pub newest_device_last_seen: Option<DateTime<Utc>>,
    pub unmanaged_discovery_confirmed: bool,
    pub onboarding_counts: OnboardingCounts,
    pub total_scan_definitions: u32,
    pub healthy_scan_definitions: u32,
    pub failing_scan_definitions: u32,
    pub undecided_scan_definitions: u32,
    pub scan_definitions: Vec<ScanDefinitionResult>,
    pub hunting_device_info: Option<DeviceInfoHuntingSummary>,
}

/// Constant-size summary recorded in `CheckResult.judged` so portable check exports always fit
/// within 64 KiB and replay deterministically with the recorded settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    /// False on any `/api/machines` read error or arithmetic overflow.
    pub judged: bool,
    pub total_machines: u32,
    pub unknown_onboarding_machines: u32,
    pub unknown_last_seen_machines: u32,
    pub newest_device_last_seen: Option<DateTime<Utc>>,
    pub newest_unmanaged_last_seen: Option<DateTime<Utc>>,
    pub hunting_unmanaged_newest: Option<DateTime<Utc>>,
    pub scan_definitions_error: bool,
    pub total_scan_definitions: u32,
    pub inactive_scan_definitions: u32,
    pub zero_interval_scan_definitions: u32,
    pub max_scan_interval_hours: Option<u32>,
    pub config_unknown_scan_definitions: u32,
    pub history_error_scan_definitions: u32,
    pub never_completed_clean_scans: u32,
    pub completed_clean_scans: u32,
    pub oldest_clean_completed_scan: Option<DateTime<Utc>>,
    pub unknown_only_scans: u32,
    pub completed_with_unknown_scans: u32,
    pub oldest_ambiguous_completed_scan: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnboardingCategory {
    Onboarded,
    CanBeOnboarded,
    Unsupported,
    InsufficientInfo,
    OtherOrMissing,
}

impl OnboardingCategory {
    fn parse(raw: Option<&str>) -> Self {
        let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Self::OtherOrMissing;
        };
        if trimmed.eq_ignore_ascii_case("onboarded") {
            Self::Onboarded
        } else if trimmed.eq_ignore_ascii_case("canbeonboarded") {
            Self::CanBeOnboarded
        } else if trimmed.eq_ignore_ascii_case("unsupported") {
            Self::Unsupported
        } else if trimmed.eq_ignore_ascii_case("insufficientinfo") {
            Self::InsufficientInfo
        } else {
            Self::OtherOrMissing
        }
    }

    fn is_unmanaged_discovered(self) -> bool {
        matches!(
            self,
            Self::CanBeOnboarded | Self::Unsupported | Self::InsufficientInfo
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanRunKind {
    Completed,
    NotCompleted,
    Unknown,
}

fn classify_scan_status(raw: Option<&str>) -> ScanRunKind {
    let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return ScanRunKind::Unknown;
    };
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "completed" | "succeeded" | "success" => ScanRunKind::Completed,
        "fail"
        | "failed"
        | "error"
        | "cancelled"
        | "canceled"
        | "inprogress"
        | "in_progress"
        | "running"
        | "pending"
        | "queued"
        | "scheduled"
        | "timeout"
        | "timedout"
        | "partiallycompleted"
        | "partially completed"
        | "partially_completed"
        | "partial"
        | "partial success"
        | "partial_success"
        | "partialsuccess" => ScanRunKind::NotCompleted,
        _ => ScanRunKind::Unknown,
    }
}

/// Deduplicates records by trimmed ID, keeping the last occurrence in deterministic key order.
fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item).trim(), item);
    }
    latest.into_values().collect()
}

fn valid_interval(definition: &AuthenticatedScanDefinition) -> Option<u32> {
    if definition.interval_in_hours_invalid {
        None
    } else {
        definition.interval_in_hours
    }
}

struct HistorySummary {
    latest_last_scanned: Option<DateTime<Utc>>,
    latest_scan_status: Option<String>,
    newest_completed_at: Option<DateTime<Utc>>,
    has_ambiguous_entry: bool,
}

fn summarize_history(
    entries: &[AuthenticatedScanHistoryEntry],
    observed_at: DateTime<Utc>,
) -> HistorySummary {
    let mut latest_last_scanned: Option<DateTime<Utc>> = None;
    let mut latest_scan_status: Option<String> = None;
    let mut newest_completed_at: Option<DateTime<Utc>> = None;
    let mut has_ambiguous_entry = false;

    for entry in entries {
        let status_clean = entry
            .scan_status
            .as_deref()
            .map(sanitize_text)
            .filter(|value| !value.is_empty());
        let kind = classify_scan_status(status_clean.as_deref());
        let future_ts = entry
            .last_scanned
            .is_some_and(|ts| is_future_timestamp(ts, observed_at));

        if entry.last_scanned_unparseable
            || entry.last_scanned.is_none()
            || future_ts
            || kind == ScanRunKind::Unknown
        {
            has_ambiguous_entry = true;
        }

        if let Some(ts) = entry.last_scanned {
            let is_newer = latest_last_scanned.is_none_or(|existing| ts >= existing);
            if is_newer {
                latest_last_scanned = Some(ts);
                latest_scan_status = status_clean.clone();
            }
            if kind == ScanRunKind::Completed && !entry.last_scanned_unparseable && !future_ts {
                newest_completed_at =
                    Some(newest_completed_at.map_or(ts, |existing| existing.max(ts)));
            }
        } else if latest_last_scanned.is_none() && latest_scan_status.is_none() {
            latest_scan_status = status_clean;
        }
    }

    HistorySummary {
        latest_last_scanned,
        latest_scan_status,
        newest_completed_at,
        has_ambiguous_entry,
    }
}

impl JudgedInputs {
    /// Summarizes one run's raw inputs into setting-independent, constant-size judged inputs.
    pub fn of(inputs: &Inputs) -> Self {
        if inputs.machines_error.is_some() {
            return Self::default();
        }
        let machines = latest_by_id(&inputs.machines, |machine| &machine.id);
        let Ok(total_machines) = u32::try_from(machines.len()) else {
            return Self::default();
        };

        let mut judged = Self {
            judged: true,
            total_machines,
            ..Self::default()
        };

        for machine in machines {
            let category = OnboardingCategory::parse(machine.onboarding_status.as_deref());
            if category == OnboardingCategory::OtherOrMissing {
                let Some(next) = judged.unknown_onboarding_machines.checked_add(1) else {
                    return Self::default();
                };
                judged.unknown_onboarding_machines = next;
                continue;
            }
            match machine.last_seen {
                Some(ts) if !is_future_timestamp(ts, inputs.observed_at) => {
                    judged.newest_device_last_seen = Some(
                        judged
                            .newest_device_last_seen
                            .map_or(ts, |existing| existing.max(ts)),
                    );
                    if category.is_unmanaged_discovered() {
                        judged.newest_unmanaged_last_seen = Some(
                            judged
                                .newest_unmanaged_last_seen
                                .map_or(ts, |existing| existing.max(ts)),
                        );
                    }
                }
                None | Some(_) => {
                    let Some(next) = judged.unknown_last_seen_machines.checked_add(1) else {
                        return Self::default();
                    };
                    judged.unknown_last_seen_machines = next;
                }
            }
        }

        if let Some(hunting) = &inputs.hunting_device_info
            && hunting.unmanaged_devices > 0
            && let Some(ts) = hunting.newest_timestamp
            && !is_future_timestamp(ts, inputs.observed_at)
        {
            judged.hunting_unmanaged_newest = Some(ts);
        }

        if inputs.scan_definitions_error.is_some() {
            judged.scan_definitions_error = true;
            return judged;
        }

        let definitions = latest_by_id(&inputs.scan_definitions, |def| &def.id);
        let Ok(total_scan_definitions) = u32::try_from(definitions.len()) else {
            return Self::default();
        };
        judged.total_scan_definitions = total_scan_definitions;

        for def in definitions {
            if def.is_active == Some(false) {
                let Some(next) = judged.inactive_scan_definitions.checked_add(1) else {
                    return Self::default();
                };
                judged.inactive_scan_definitions = next;
                continue;
            }
            let interval = valid_interval(def);
            if interval == Some(0) {
                let Some(next) = judged.zero_interval_scan_definitions.checked_add(1) else {
                    return Self::default();
                };
                judged.zero_interval_scan_definitions = next;
                continue;
            }
            if let Some(hours) = interval {
                judged.max_scan_interval_hours = Some(
                    judged
                        .max_scan_interval_hours
                        .map_or(hours, |existing| existing.max(hours)),
                );
            }
            if def.is_active != Some(true) || interval.is_none() {
                let Some(next) = judged.config_unknown_scan_definitions.checked_add(1) else {
                    return Self::default();
                };
                judged.config_unknown_scan_definitions = next;
                continue;
            }
            if def.history_error.is_some() {
                let Some(next) = judged.history_error_scan_definitions.checked_add(1) else {
                    return Self::default();
                };
                judged.history_error_scan_definitions = next;
                continue;
            }
            let summary = summarize_history(&def.history, inputs.observed_at);
            match (summary.has_ambiguous_entry, summary.newest_completed_at) {
                (false, None) => {
                    let Some(next) = judged.never_completed_clean_scans.checked_add(1) else {
                        return Self::default();
                    };
                    judged.never_completed_clean_scans = next;
                }
                (false, Some(ts)) => {
                    let Some(next) = judged.completed_clean_scans.checked_add(1) else {
                        return Self::default();
                    };
                    judged.completed_clean_scans = next;
                    judged.oldest_clean_completed_scan = Some(
                        judged
                            .oldest_clean_completed_scan
                            .map_or(ts, |existing| existing.min(ts)),
                    );
                }
                (true, None) => {
                    let Some(next) = judged.unknown_only_scans.checked_add(1) else {
                        return Self::default();
                    };
                    judged.unknown_only_scans = next;
                }
                (true, Some(ts)) => {
                    let Some(next) = judged.completed_with_unknown_scans.checked_add(1) else {
                        return Self::default();
                    };
                    judged.completed_with_unknown_scans = next;
                    judged.oldest_ambiguous_completed_scan = Some(
                        judged
                            .oldest_ambiguous_completed_scan
                            .map_or(ts, |existing| existing.min(ts)),
                    );
                }
            }
        }

        judged
    }

    /// Verifies internal consistency using checked arithmetic (no u32 overflow, timestamp presence
    /// matches counts, all timestamps <= `finished_at`, and unjudged or errored records carry only
    /// zeroes).
    pub fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return *self == Self::default();
        }
        let Some(excluded) = self
            .unknown_onboarding_machines
            .checked_add(self.unknown_last_seen_machines)
        else {
            return false;
        };
        if excluded > self.total_machines {
            return false;
        }
        let known_machines = self.total_machines - excluded;
        if (known_machines > 0) != self.newest_device_last_seen.is_some() {
            return false;
        }
        if [
            self.newest_device_last_seen,
            self.newest_unmanaged_last_seen,
            self.hunting_unmanaged_newest,
            self.oldest_clean_completed_scan,
            self.oldest_ambiguous_completed_scan,
        ]
        .into_iter()
        .flatten()
        .any(|ts| is_future_timestamp(ts, finished_at))
        {
            return false;
        }
        if let Some(unmanaged) = self.newest_unmanaged_last_seen {
            let Some(overall) = self.newest_device_last_seen else {
                return false;
            };
            if unmanaged > overall {
                return false;
            }
        }
        if self.scan_definitions_error {
            return self.total_scan_definitions == 0
                && self.inactive_scan_definitions == 0
                && self.zero_interval_scan_definitions == 0
                && self.max_scan_interval_hours.is_none()
                && self.config_unknown_scan_definitions == 0
                && self.history_error_scan_definitions == 0
                && self.never_completed_clean_scans == 0
                && self.completed_clean_scans == 0
                && self.oldest_clean_completed_scan.is_none()
                && self.unknown_only_scans == 0
                && self.completed_with_unknown_scans == 0
                && self.oldest_ambiguous_completed_scan.is_none();
        }
        let Some(scan_sum) = [
            self.inactive_scan_definitions,
            self.zero_interval_scan_definitions,
            self.config_unknown_scan_definitions,
            self.history_error_scan_definitions,
            self.never_completed_clean_scans,
            self.completed_clean_scans,
            self.unknown_only_scans,
            self.completed_with_unknown_scans,
        ]
        .into_iter()
        .try_fold(0u32, u32::checked_add) else {
            return false;
        };
        if scan_sum != self.total_scan_definitions {
            return false;
        }
        if (self.completed_clean_scans > 0) != self.oldest_clean_completed_scan.is_some() {
            return false;
        }
        if (self.completed_with_unknown_scans > 0) != self.oldest_ambiguous_completed_scan.is_some()
        {
            return false;
        }
        let Some(active_positive_interval_scans) = [
            self.history_error_scan_definitions,
            self.never_completed_clean_scans,
            self.completed_clean_scans,
            self.unknown_only_scans,
            self.completed_with_unknown_scans,
        ]
        .into_iter()
        .try_fold(0u32, u32::checked_add) else {
            return false;
        };
        let Some(interval_eligible_scans) =
            active_positive_interval_scans.checked_add(self.config_unknown_scan_definitions)
        else {
            return false;
        };
        if active_positive_interval_scans > 0 && self.max_scan_interval_hours.is_none() {
            return false;
        }
        if let Some(max_hours) = self.max_scan_interval_hours
            && (max_hours == 0 || interval_eligible_scans == 0)
        {
            return false;
        }
        true
    }

    /// Recomputes the contract outcome from the compact summary and recorded settings using
    /// checked arithmetic.
    pub fn outcome(
        &self,
        settings: &Settings,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if settings.max_discovery_age_days == 0 {
            return None;
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let window = Duration::try_days(i64::from(settings.max_discovery_age_days))?;
        let cutoff = observed_at.checked_sub_signed(window)?;
        let max_scan_interval_hours =
            u32::from(settings.max_discovery_age_days).checked_mul(HOURS_PER_DAY)?;

        let has_recent_device = self
            .newest_device_last_seen
            .is_some_and(|newest| newest >= cutoff);
        if !has_recent_device {
            if self.unknown_last_seen_machines > 0 || self.unknown_onboarding_machines > 0 {
                return Some(ContractOutcome::InsufficientEvidence);
            }
            return Some(ContractOutcome::Failed);
        }

        let unmanaged_discovery_confirmed = self
            .newest_unmanaged_last_seen
            .is_some_and(|newest| newest >= cutoff)
            || self
                .hunting_unmanaged_newest
                .is_some_and(|newest| newest >= cutoff);

        let has_interval_too_long = self
            .max_scan_interval_hours
            .is_some_and(|hours| hours > max_scan_interval_hours);
        let has_stale_clean_scan = self
            .oldest_clean_completed_scan
            .is_some_and(|oldest| oldest < cutoff);
        let has_scan_failure = self.inactive_scan_definitions > 0
            || self.zero_interval_scan_definitions > 0
            || has_interval_too_long
            || self.never_completed_clean_scans > 0
            || has_stale_clean_scan;
        let has_stale_ambiguous_scan = self
            .oldest_ambiguous_completed_scan
            .is_some_and(|oldest| oldest < cutoff);
        let has_scan_undecided = self.config_unknown_scan_definitions > 0
            || self.history_error_scan_definitions > 0
            || self.unknown_only_scans > 0
            || has_stale_ambiguous_scan;
        let scans_healthy = !self.scan_definitions_error
            && self.total_scan_definitions > 0
            && !has_scan_failure
            && !has_scan_undecided;

        match settings.require_authenticated_network_scans {
            Some(true) => {
                if self.scan_definitions_error || self.total_scan_definitions == 0 {
                    return Some(ContractOutcome::InsufficientEvidence);
                }
                if has_scan_failure {
                    return Some(ContractOutcome::Failed);
                }
                if has_scan_undecided || self.unknown_onboarding_machines > 0 {
                    return Some(ContractOutcome::InsufficientEvidence);
                }
                Some(ContractOutcome::Passed)
            }
            Some(false) => {
                if self.unknown_onboarding_machines > 0 {
                    Some(ContractOutcome::InsufficientEvidence)
                } else if unmanaged_discovery_confirmed || scans_healthy {
                    Some(ContractOutcome::Passed)
                } else {
                    Some(ContractOutcome::InsufficientEvidence)
                }
            }
            None => Some(ContractOutcome::InsufficientEvidence),
        }
    }
}

fn judge_asset_discovery(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(judged.finished_at))?;
    let settings = Settings::from_test_settings(&judged.settings)?;
    inputs.outcome(&settings, judged.finished_at)
}

fn evaluate_scan_definition(
    def: &AuthenticatedScanDefinition,
    max_scan_interval_hours: u32,
    max_discovery_age_days: u16,
    cutoff: DateTime<Utc>,
    observed_at: DateTime<Utc>,
) -> ScanDefinitionResult {
    let id = sanitize_text(&def.id);
    let scan_type = def
        .scan_type
        .as_deref()
        .map(sanitize_text)
        .filter(|value| !value.is_empty());
    let target_type = def
        .target_type
        .as_deref()
        .map(sanitize_text)
        .filter(|value| !value.is_empty());
    let interval = valid_interval(def);
    let history = summarize_history(&def.history, observed_at);

    let (standing, reason) = if def.is_active == Some(false) {
        (
            ScanDefinitionStanding::Inactive,
            "Authenticated Network Device Scan definition is inactive (isActive = false)."
                .to_owned(),
        )
    } else if interval == Some(0) {
        (
            ScanDefinitionStanding::InvalidInterval,
            "Authenticated Network Device Scan definition reports intervalInHours = 0, which is not a valid recurring scan schedule."
                .to_owned(),
        )
    } else if let Some(hours) = interval
        && hours > max_scan_interval_hours
    {
        (
            ScanDefinitionStanding::IntervalTooLong,
            format!(
                "Authenticated Network Device Scan intervalInHours is {hours}, exceeding the {max_scan_interval_hours}-hour ({max_discovery_age_days}-day) limit."
            ),
        )
    } else if def.is_active != Some(true) || interval.is_none() {
        (
            ScanDefinitionStanding::ConfigurationUnknown,
            "Authenticated Network Device Scan definition omits or has an unreadable isActive or intervalInHours field."
                .to_owned(),
        )
    } else if let Some(err) = def.history_error {
        (
            ScanDefinitionStanding::HistoryError,
            format!(
                "Scan history could not be read ({}).",
                source_error_short(err)
            ),
        )
    } else if let Some(completed_at) = history.newest_completed_at
        && completed_at >= cutoff
    {
        let hours = interval.unwrap_or(0);
        let extra = if history.latest_last_scanned != Some(completed_at) {
            format!(" (newest completed run {})", when(Some(completed_at)))
        } else {
            String::new()
        };
        (
            ScanDefinitionStanding::Healthy,
            format!(
                "Active Authenticated Network Device Scan (intervalInHours {hours} <= {max_scan_interval_hours}) completed within {max_discovery_age_days} days{extra}."
            ),
        )
    } else if history.has_ambiguous_entry {
        (
            ScanDefinitionStanding::HistoryUnknown,
            "Scan history contains missing, unparseable, or future LastScanned timestamps or an unrecognized ScanStatus, so recency could not be verified."
                .to_owned(),
        )
    } else {
        let detail = match history.newest_completed_at {
            Some(completed_at) => format!(
                "Latest completed scan ({}) is older than {max_discovery_age_days} days.",
                when(Some(completed_at))
            ),
            None if def.history.is_empty() => format!(
                "No scan history entries exist; no completed scan ran within {max_discovery_age_days} days."
            ),
            None => format!(
                "No completed scan ran within {max_discovery_age_days} days (latest status: {}).",
                history.latest_scan_status.as_deref().unwrap_or("none")
            ),
        };
        (ScanDefinitionStanding::StaleOrUncompleted, detail)
    };

    ScanDefinitionResult {
        id,
        scan_type,
        is_active: def.is_active,
        interval_in_hours: interval,
        target_type,
        latest_last_scanned: history.latest_last_scanned,
        latest_scan_status: history.latest_scan_status,
        standing,
        reason,
    }
}

fn empty_insufficient_assessment(
    coverage: Coverage,
    hunting_device_info: Option<DeviceInfoHuntingSummary>,
) -> Assessment {
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        total_machines: 0,
        recent_machines: 0,
        recent_unmanaged_machines: 0,
        unknown_onboarding_machines: 0,
        unknown_last_seen_machines: 0,
        newest_device_last_seen: None,
        unmanaged_discovery_confirmed: false,
        onboarding_counts: OnboardingCounts::default(),
        total_scan_definitions: 0,
        healthy_scan_definitions: 0,
        failing_scan_definitions: 0,
        undecided_scan_definitions: 0,
        scan_definitions: Vec::new(),
        hunting_device_info,
    }
}

/// Evaluates Microsoft Defender for Endpoint automated asset discovery and authenticated network
/// device scanning over `inputs` and `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    if let Some(error) = inputs.machines_error {
        let coverage = Coverage::interrupted(!inputs.machines.is_empty(), coverage_reason(error));
        return empty_insufficient_assessment(coverage, inputs.hunting_device_info.clone());
    }

    let Some(window) = (settings.max_discovery_age_days >= 1)
        .then(|| Duration::try_days(i64::from(settings.max_discovery_age_days)))
        .flatten()
    else {
        return empty_insufficient_assessment(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            inputs.hunting_device_info.clone(),
        );
    };
    let Some(cutoff) = inputs.observed_at.checked_sub_signed(window) else {
        return empty_insufficient_assessment(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            inputs.hunting_device_info.clone(),
        );
    };
    let Some(max_scan_interval_hours) =
        u32::from(settings.max_discovery_age_days).checked_mul(HOURS_PER_DAY)
    else {
        return empty_insufficient_assessment(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            inputs.hunting_device_info.clone(),
        );
    };

    let machines = latest_by_id(&inputs.machines, |machine| &machine.id);
    let Ok(total_machines) = u32::try_from(machines.len()) else {
        return empty_insufficient_assessment(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            inputs.hunting_device_info.clone(),
        );
    };

    let mut onboarding_counts = OnboardingCounts::default();
    let mut recent_machines = 0u32;
    let mut recent_unmanaged_machines = 0u32;
    let mut unknown_onboarding_machines = 0u32;
    let mut unknown_last_seen_machines = 0u32;
    let mut newest_device_last_seen: Option<DateTime<Utc>> = None;

    for machine in machines {
        let category = OnboardingCategory::parse(machine.onboarding_status.as_deref());
        let bucket = match category {
            OnboardingCategory::Onboarded => &mut onboarding_counts.onboarded,
            OnboardingCategory::CanBeOnboarded => &mut onboarding_counts.can_be_onboarded,
            OnboardingCategory::Unsupported => &mut onboarding_counts.unsupported,
            OnboardingCategory::InsufficientInfo => &mut onboarding_counts.insufficient_info,
            OnboardingCategory::OtherOrMissing => &mut onboarding_counts.other_or_missing,
        };
        if !bucket.record(machine.last_seen, cutoff, inputs.observed_at) {
            return empty_insufficient_assessment(
                Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                inputs.hunting_device_info.clone(),
            );
        }
        if category == OnboardingCategory::OtherOrMissing {
            let Some(next) = unknown_onboarding_machines.checked_add(1) else {
                return empty_insufficient_assessment(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    inputs.hunting_device_info.clone(),
                );
            };
            unknown_onboarding_machines = next;
            continue;
        }
        match machine.last_seen {
            Some(ts) if !is_future_timestamp(ts, inputs.observed_at) => {
                newest_device_last_seen =
                    Some(newest_device_last_seen.map_or(ts, |existing| existing.max(ts)));
                if ts >= cutoff {
                    let Some(next) = recent_machines.checked_add(1) else {
                        return empty_insufficient_assessment(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            inputs.hunting_device_info.clone(),
                        );
                    };
                    recent_machines = next;
                    if category.is_unmanaged_discovered() {
                        let Some(next_unmanaged) = recent_unmanaged_machines.checked_add(1) else {
                            return empty_insufficient_assessment(
                                Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                                inputs.hunting_device_info.clone(),
                            );
                        };
                        recent_unmanaged_machines = next_unmanaged;
                    }
                }
            }
            None | Some(_) => {
                let Some(next) = unknown_last_seen_machines.checked_add(1) else {
                    return empty_insufficient_assessment(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        inputs.hunting_device_info.clone(),
                    );
                };
                unknown_last_seen_machines = next;
            }
        }
    }

    let hunting_unmanaged_fresh = inputs.hunting_device_info.as_ref().is_some_and(|hunting| {
        hunting.unmanaged_devices > 0
            && hunting
                .newest_timestamp
                .is_some_and(|ts| !is_future_timestamp(ts, inputs.observed_at) && ts >= cutoff)
    });
    let unmanaged_discovery_confirmed = recent_unmanaged_machines > 0 || hunting_unmanaged_fresh;

    let mut scan_definitions = Vec::new();
    let mut history_error_reasons = BTreeSet::new();
    let mut healthy_scan_definitions = 0u32;
    let mut failing_scan_definitions = 0u32;
    let mut undecided_scan_definitions = 0u32;

    if inputs.scan_definitions_error.is_none() {
        let deduped = latest_by_id(&inputs.scan_definitions, |def| &def.id);
        for def in deduped {
            if let Some(err) = def.history_error {
                history_error_reasons.insert(coverage_reason(err));
            }
            let evaluated = evaluate_scan_definition(
                def,
                max_scan_interval_hours,
                settings.max_discovery_age_days,
                cutoff,
                inputs.observed_at,
            );
            if evaluated.standing == ScanDefinitionStanding::Healthy {
                let Some(next) = healthy_scan_definitions.checked_add(1) else {
                    return empty_insufficient_assessment(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        inputs.hunting_device_info.clone(),
                    );
                };
                healthy_scan_definitions = next;
            } else if evaluated.standing.is_failing() {
                let Some(next) = failing_scan_definitions.checked_add(1) else {
                    return empty_insufficient_assessment(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        inputs.hunting_device_info.clone(),
                    );
                };
                failing_scan_definitions = next;
            } else if evaluated.standing.is_undecided() {
                let Some(next) = undecided_scan_definitions.checked_add(1) else {
                    return empty_insufficient_assessment(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        inputs.hunting_device_info.clone(),
                    );
                };
                undecided_scan_definitions = next;
            }
            scan_definitions.push(evaluated);
        }
    }
    let Ok(total_scan_definitions) = u32::try_from(scan_definitions.len()) else {
        return empty_insufficient_assessment(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            inputs.hunting_device_info.clone(),
        );
    };

    let mut missing_parameters = Vec::new();
    let mut coverage = Coverage::complete();

    let outcome = if recent_machines == 0 {
        if unknown_last_seen_machines > 0 || unknown_onboarding_machines > 0 {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Failed
        }
    } else {
        match settings.require_authenticated_network_scans {
            Some(true) => {
                for reason in history_error_reasons {
                    coverage = coverage.and(true, reason);
                }
                if let Some(err) = inputs.scan_definitions_error {
                    coverage = Coverage::interrupted(true, coverage_reason(err));
                    Outcome::InsufficientEvidence
                } else if total_scan_definitions == 0 {
                    Outcome::InsufficientEvidence
                } else if failing_scan_definitions > 0 {
                    Outcome::Failed
                } else if undecided_scan_definitions > 0 || unknown_onboarding_machines > 0 {
                    Outcome::InsufficientEvidence
                } else {
                    Outcome::Passed
                }
            }
            Some(false) => {
                let scans_healthy = inputs.scan_definitions_error.is_none()
                    && total_scan_definitions > 0
                    && failing_scan_definitions == 0
                    && undecided_scan_definitions == 0;
                if unknown_onboarding_machines > 0 {
                    Outcome::InsufficientEvidence
                } else if unmanaged_discovery_confirmed || scans_healthy {
                    Outcome::Passed
                } else {
                    Outcome::InsufficientEvidence
                }
            }
            None => {
                if let Some(err) = inputs.scan_definitions_error {
                    coverage = coverage.and(true, coverage_reason(err));
                }
                for reason in history_error_reasons {
                    coverage = coverage.and(true, reason);
                }
                missing_parameters
                    .push(REQUIRE_AUTHENTICATED_NETWORK_SCANS_PARAMETER_NAME.to_owned());
                coverage = coverage.and(true, CoverageReason::SettingNotSet);
                Outcome::InsufficientEvidence
            }
        }
    };

    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        total_machines,
        recent_machines,
        recent_unmanaged_machines,
        unknown_onboarding_machines,
        unknown_last_seen_machines,
        newest_device_last_seen,
        unmanaged_discovery_confirmed,
        onboarding_counts,
        total_scan_definitions,
        healthy_scan_definitions,
        failing_scan_definitions,
        undecided_scan_definitions,
        scan_definitions,
        hunting_device_info: inputs.hunting_device_info.clone(),
    }
}

/// The stored receipt of one asset-discovery run, holding full inputs and assessment for offline
/// replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_version: String,
    pub settings: Settings,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: Settings) -> Self {
        let assessment = assess(&inputs, &settings);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            settings,
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline under `settings` without network or database access.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays the receipt offline only when `rule_version` matches a version known to this release.
    pub fn replay_versioned(&self, settings: &Settings) -> Option<Assessment> {
        (self.rule_version == RULE_VERSION).then(|| self.replay(settings))
    }
}

fn source_error_short(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => "authentication failed",
        SourceError::ConsentMissing => "admin consent missing",
        SourceError::Unauthorized => "HTTP 401 unauthorized",
        SourceError::PermissionDenied => "HTTP 403 permission denied",
        SourceError::WrongAudience => "wrong token audience",
        SourceError::NoMachinesInRetention => "HTTP 404 no machines in retention",
        SourceError::OutOfLicence => "missing licence or provisioning",
        SourceError::EndpointNotFound => "HTTP 404 preview endpoint unavailable",
        SourceError::RateLimited => "HTTP 429 rate limited beyond retry budget",
        SourceError::PaginationGap => "truncated pagination or invalid @odata.nextLink",
        SourceError::Unavailable => "API unavailable",
        SourceError::InvalidResponse => "unreadable API response",
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        }
    }
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|parameter| match parameter.as_str() {
            MAX_DISCOVERY_AGE_DAYS_PARAMETER_NAME => Some(MAX_DISCOVERY_AGE_DAYS.key),
            REQUIRE_AUTHENTICATED_NETWORK_SCANS_PARAMETER_NAME => {
                Some(REQUIRE_AUTHENTICATED_NETWORK_SCANS.key)
            }
            _ => None,
        })
        .collect()
}

fn machines_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "Microsoft Defender for Endpoint token acquisition failed because the app registration credentials were unreadable, not an RSA key, or refused by Entra ID."
        }
        SourceError::ConsentMissing => {
            "Microsoft Entra ID refused token issuance because admin consent is missing for WindowsDefenderATP application permission Machine.Read.All."
        }
        SourceError::Unauthorized => {
            "Microsoft Defender for Endpoint rejected the bearer token (HTTP 401 Unauthorized)."
        }
        SourceError::PermissionDenied => {
            "Microsoft Defender for Endpoint refused GET /api/machines (HTTP 403): grant WindowsDefenderATP application permission Machine.Read.All with admin consent."
        }
        SourceError::WrongAudience => {
            "Microsoft Defender for Endpoint rejected the token audience: request client-credentials tokens with scope https://api.securitycenter.microsoft.com/.default and application permission Machine.Read.All."
        }
        SourceError::NoMachinesInRetention => {
            "GET /api/machines returned HTTP 404 (no machines reported within the tenant retention period); treated as insufficient evidence, never a pass."
        }
        SourceError::OutOfLicence => {
            "Microsoft Defender for Endpoint reported the tenant lacks the required MDE Plan 2 licence or provisioning."
        }
        SourceError::EndpointNotFound => {
            "GET /api/machines returned HTTP 404; treated as insufficient evidence."
        }
        SourceError::RateLimited => {
            "Microsoft Defender for Endpoint throttled GET /api/machines (HTTP 429) beyond the retry budget."
        }
        SourceError::PaginationGap => {
            "Microsoft Defender for Endpoint machine listing stopped mid-pagination or returned an invalid @odata.nextLink."
        }
        SourceError::Unavailable => {
            "Microsoft Defender for Endpoint or the Entra token endpoint was unavailable."
        }
        SourceError::InvalidResponse => {
            "Microsoft Defender for Endpoint returned an unreadable /api/machines response."
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

fn scan_definitions_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::PermissionDenied => {
            "Preview endpoint GET /api/DeviceAuthenticatedScanDefinitions returned HTTP 403 (access denied or preview feature unavailable for this app/tenant)."
        }
        SourceError::EndpointNotFound => {
            "Preview endpoint GET /api/DeviceAuthenticatedScanDefinitions returned HTTP 404 (preview endpoint unavailable or not enabled for this tenant)."
        }
        SourceError::RateLimited => {
            "GET /api/DeviceAuthenticatedScanDefinitions throttled requests (HTTP 429) beyond the retry budget."
        }
        SourceError::PaginationGap => {
            "GET /api/DeviceAuthenticatedScanDefinitions stopped mid-pagination or returned an invalid @odata.nextLink."
        }
        SourceError::OutOfLicence => {
            "GET /api/DeviceAuthenticatedScanDefinitions reported missing licence or provisioning."
        }
        SourceError::Authentication
        | SourceError::ConsentMissing
        | SourceError::Unauthorized
        | SourceError::WrongAudience => {
            "Authentication or audience failure while reading GET /api/DeviceAuthenticatedScanDefinitions."
        }
        SourceError::NoMachinesInRetention
        | SourceError::Unavailable
        | SourceError::InvalidResponse => {
            "GET /api/DeviceAuthenticatedScanDefinitions failed or returned an unreadable response."
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

fn summary_detail(inputs: &Inputs, assessment: &Assessment, settings: &Settings) -> String {
    if let Some(error) = inputs.machines_error {
        return machines_error_detail(error).to_owned();
    }
    if assessment.recent_machines == 0 {
        if assessment.unknown_last_seen_machines > 0 || assessment.unknown_onboarding_machines > 0 {
            return format!(
                "0 of {} Defender machines with recognized onboardingStatus reported lastSeen within {} days ({} unrecognized/missing onboardingStatus, {} missing or future lastSeen), so discovery recency is undecided.",
                assessment.total_machines,
                settings.max_discovery_age_days,
                assessment.unknown_onboarding_machines,
                assessment.unknown_last_seen_machines
            );
        }
        return format!(
            "0 of {} Defender machines were seen within {} days (newest lastSeen: {}).",
            assessment.total_machines,
            settings.max_discovery_age_days,
            when(assessment.newest_device_last_seen)
        );
    }
    match settings.require_authenticated_network_scans {
        Some(false) => {
            let scans_healthy = inputs.scan_definitions_error.is_none()
                && assessment.total_scan_definitions > 0
                && assessment.failing_scan_definitions == 0
                && assessment.undecided_scan_definitions == 0;
            if assessment.unknown_onboarding_machines > 0 {
                format!(
                    "{} of {} Defender machines were seen within {} days, but {} machine(s) had missing or unrecognized onboardingStatus, so discovery coverage is undecided.",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days,
                    assessment.unknown_onboarding_machines
                )
            } else if assessment.unmanaged_discovery_confirmed {
                format!(
                    "{} of {} Defender machines were seen within {} days ({} unmanaged discovered); unmanaged-device discovery is confirmed and Require authenticated network scans is set to false.",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days,
                    assessment.recent_unmanaged_machines
                )
            } else if scans_healthy {
                format!(
                    "{} of {} Defender machines were seen within {} days and {} of {} configured Authenticated Network Device Scan definitions are healthy while Require authenticated network scans is set to false.",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days,
                    assessment.healthy_scan_definitions,
                    assessment.total_scan_definitions
                )
            } else {
                format!(
                    "{} of {} Defender machines were seen within {} days, but 0 unmanaged devices were discovered, no recent DeviceInfo hunting telemetry confirmed unmanaged-device discovery, and no healthy configured Authenticated Network Device Scans were verified while Require authenticated network scans is set to false.",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days
                )
            }
        }
        Some(true) => {
            if let Some(error) = inputs.scan_definitions_error {
                return format!(
                    "{} of {} Defender machines were seen within {} days, but {}",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days,
                    scan_definitions_error_detail(error)
                );
            }
            if assessment.total_scan_definitions == 0 {
                return format!(
                    "{} of {} Defender machines were seen within {} days ({} unmanaged discovered), but 0 Authenticated Network Device Scan definitions are configured while Require authenticated network scans is true.",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days,
                    assessment.recent_unmanaged_machines
                );
            }
            format!(
                "{} of {} Defender machines seen within {} days ({} unmanaged discovered, {} unknown onboardingStatus); {} of {} Authenticated Network Device Scan definitions healthy ({} failing, {} undecided).",
                assessment.recent_machines,
                assessment.total_machines,
                settings.max_discovery_age_days,
                assessment.recent_unmanaged_machines,
                assessment.unknown_onboarding_machines,
                assessment.healthy_scan_definitions,
                assessment.total_scan_definitions,
                assessment.failing_scan_definitions,
                assessment.undecided_scan_definitions
            )
        }
        None => {
            if let Some(error) = inputs.scan_definitions_error {
                return format!(
                    "{} of {} Defender machines were seen within {} days, but {}; set Require authenticated network scans on this test's Settings page.",
                    assessment.recent_machines,
                    assessment.total_machines,
                    settings.max_discovery_age_days,
                    scan_definitions_error_detail(error)
                );
            }
            format!(
                "{} of {} Defender machines were seen within {} days ({} unmanaged discovered) and {} Authenticated Network Device Scan definition(s) were inspected; set Require authenticated network scans to true or false on this test's Settings page.",
                assessment.recent_machines,
                assessment.total_machines,
                settings.max_discovery_age_days,
                assessment.recent_unmanaged_machines,
                assessment.total_scan_definitions
            )
        }
    }
}

fn format_bucket(label: &str, bucket: &StatusBucket) -> String {
    format!(
        "{label}: {} total ({} recent, {} stale, {} unknown lastSeen; newest lastSeen {})",
        bucket.total,
        bucket.recent,
        bucket.stale,
        bucket.unknown_last_seen,
        when(bucket.newest_last_seen)
    )
}

fn onboarding_counts_detail(assessment: &Assessment, max_days: u16) -> String {
    let counts = &assessment.onboarding_counts;
    let mut parts = vec![
        format_bucket("Onboarded", &counts.onboarded),
        format_bucket("CanBeOnboarded", &counts.can_be_onboarded),
        format_bucket("Unsupported", &counts.unsupported),
        format_bucket("InsufficientInfo", &counts.insufficient_info),
    ];
    if counts.other_or_missing.total > 0 {
        parts.push(format_bucket("OtherOrMissing", &counts.other_or_missing));
    }
    let mut line = format!("Discovery window: {max_days} days. {}.", parts.join("; "));
    if let Some(hunting) = &assessment.hunting_device_info {
        line.push_str(&format!(
            " Optional DeviceInfo hunting: {} total devices, {} unmanaged, newest timestamp {}.",
            hunting.total_devices,
            hunting.unmanaged_devices,
            when(hunting.newest_timestamp)
        ));
    }
    line
}

fn scan_definition_observation(
    def: &ScanDefinitionResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let id = if def.id.is_empty() {
        "unnamed"
    } else {
        def.id.as_str()
    };
    let is_active = def
        .is_active
        .map_or("unknown", |active| if active { "true" } else { "false" });
    let interval = def
        .interval_in_hours
        .map_or_else(|| "unknown".to_owned(), |hours| hours.to_string());
    Observation {
        key: format!("scan-definition-{id}"),
        label: format!("Authenticated network scan {id}"),
        detail: format!(
            "id {id}; scanType {}; isActive {is_active}; intervalInHours {interval}; targetType {}; latest LastScanned {}; ScanStatus {}. {}",
            def.scan_type.as_deref().unwrap_or("unknown"),
            def.target_type.as_deref().unwrap_or("unknown"),
            when(def.latest_last_scanned),
            def.latest_scan_status.as_deref().unwrap_or("none"),
            def.reason
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, and `.with_blocking_settings(...)` on EVERY run and trimming
/// per-definition observations via binary search so the portable export stays within
/// `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    tenant_id: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    test_settings: &TestSettings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let started_at = started_at.min(finished_at);
    let effective_settings = Settings::from_test_settings(test_settings).unwrap_or_default();

    let mut facts = vec![
        Observation {
            key: "summary".to_owned(),
            label: "Defender asset discovery and network scanning".to_owned(),
            detail: summary_detail(inputs, assessment, &effective_settings),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "discovery-caveat".to_owned(),
            label: "Discovery scope and cadence caveat".to_owned(),
            detail: DISCOVERY_SCOPE_CAVEAT.to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];

    if inputs.machines_error.is_none() {
        facts.push(Observation {
            key: "onboarding-status-counts".to_owned(),
            label: "Machines by onboardingStatus".to_owned(),
            detail: onboarding_counts_detail(assessment, effective_settings.max_discovery_age_days),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let unique_permissions: BTreeSet<&str> = inputs
        .missing_permissions
        .iter()
        .map(String::as_str)
        .filter(|permission| !permission.is_empty())
        .collect();
    for permission in unique_permissions {
        let detail = if inputs.machines_error == Some(SourceError::WrongAudience)
            || inputs.scan_definitions_error == Some(SourceError::WrongAudience)
        {
            format!(
                "Token audience mismatch: request tokens for scope https://api.securitycenter.microsoft.com/.default with WindowsDefenderATP application permission {permission} and admin consent."
            )
        } else {
            format!(
                "Grant the Entra app registration WindowsDefenderATP application permission {permission} with admin consent."
            )
        };
        facts.push(Observation {
            key: format!("permission-{permission}"),
            label: "Permission missing".to_owned(),
            detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for parameter in &assessment.missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{parameter}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {parameter} is not set on this test's Settings page. Set Require authenticated network scans to true or false."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let judged = serde_json::to_value(JudgedInputs::of(inputs)).unwrap_or_default();
    let standing_rank = |standing: ScanDefinitionStanding| {
        if standing.is_failing() {
            0u8
        } else if standing.is_undecided() {
            1u8
        } else {
            2u8
        }
    };
    let mut listed: Vec<&ScanDefinitionResult> = assessment.scan_definitions.iter().collect();
    listed.sort_by(|a, b| {
        (standing_rank(a.standing), a.id.as_str()).cmp(&(standing_rank(b.standing), b.id.as_str()))
    });

    let target = Target {
        id: tenant_id.to_owned(),
        name: format!("Microsoft Defender for Endpoint ({tenant_id})"),
    };
    let description = format!(
        "Microsoft Defender for Endpoint asset discovery across {} machines ({} seen within {} days) and {} Authenticated Network Device Scan definition(s).",
        assessment.total_machines,
        assessment.recent_machines,
        effective_settings.max_discovery_age_days,
        assessment.total_scan_definitions
    );

    let mut requested_scope = vec![
        "machines".to_owned(),
        "device_authenticated_scan_definitions".to_owned(),
        "device_authenticated_scan_history".to_owned(),
    ];
    if inputs.hunting_device_info.is_some() {
        requested_scope.push("device_info_hunting".to_owned());
    }

    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);
    let coverage = rebuilt_coverage_parts(assessment.coverage, &assessment.coverage_reasons);

    let result = fit_check_result(workspace, listed.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|def| scan_definition_observation(def, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "scan-definitions-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more Authenticated Network Device Scan definition(s) are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: requested_scope.clone(),
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
        .with_settings(test_settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    });
    super::rules::name_failures(
        workspace,
        result,
        assessment.missing_parameters.is_empty()
            && assessment.recent_machines > 0
            && assessment.unknown_onboarding_machines == 0
            && assessment.unknown_last_seen_machines == 0
            && assessment.undecided_scan_definitions == 0
            && inputs
                .scan_definitions
                .iter()
                .all(|s| s.id == sanitize_text(&s.id)),
        assessment
            .scan_definitions
            .iter()
            .filter(|s| s.standing.is_failing())
            .map(|s| (("network-scan", s.id.as_str()), None)),
    )
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::connector_contract::portable;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap()
    }

    fn machine(
        id: &str,
        onboarding_status: Option<&str>,
        last_seen: Option<DateTime<Utc>>,
    ) -> Machine {
        Machine {
            id: id.to_owned(),
            computer_dns_name: Some(format!("{id}.corp.example")),
            aad_device_id: Some(format!("00000000-0000-0000-0000-{id:0>12}")),
            os_platform: Some("Windows11".to_owned()),
            version: Some("23H2".to_owned()),
            onboarding_status: onboarding_status.map(str::to_owned),
            health_status: Some("Active".to_owned()),
            last_seen,
            exposure_level: None,
            device_value: None,
            machine_tags: Vec::new(),
        }
    }

    fn scan_definition(
        id: &str,
        is_active: Option<bool>,
        interval_in_hours: Option<u32>,
        history: Vec<AuthenticatedScanHistoryEntry>,
    ) -> AuthenticatedScanDefinition {
        AuthenticatedScanDefinition {
            id: id.to_owned(),
            scan_type: Some("Network".to_owned()),
            is_active,
            interval_in_hours,
            interval_in_hours_invalid: false,
            target_type: Some("IP Address".to_owned()),
            history,
            history_error: None,
        }
    }

    fn history_entry(
        last_scanned: Option<DateTime<Utc>>,
        scan_status: Option<&str>,
    ) -> AuthenticatedScanHistoryEntry {
        AuthenticatedScanHistoryEntry {
            last_scanned,
            last_scanned_unparseable: false,
            scan_status: scan_status.map(str::to_owned),
        }
    }

    fn default_test_settings() -> TestSettings {
        TestSettings::defaults(PARAMETERS.parameters)
    }

    fn passing_inputs() -> Inputs {
        let observed = now();
        Inputs {
            observed_at: observed,
            machines: vec![
                machine("m1", Some("Onboarded"), Some(observed - Duration::hours(6))),
                machine(
                    "m2",
                    Some("CanBeOnboarded"),
                    Some(observed - Duration::days(3)),
                ),
                machine(
                    "m3",
                    Some("Unsupported"),
                    Some(observed - Duration::days(10)),
                ),
                machine(
                    "m4",
                    Some("InsufficientInfo"),
                    Some(observed - Duration::days(14)),
                ),
            ],
            machines_error: None,
            scan_definitions: vec![scan_definition(
                "scan-net-1",
                Some(true),
                Some(336),
                vec![history_entry(
                    Some(observed - Duration::days(14)),
                    Some("Completed"),
                )],
            )],
            scan_definitions_error: None,
            hunting_device_info: None,
            missing_permissions: Vec::new(),
        }
    }

    #[test]
    fn receipts_and_checks_reject_snmp_secrets_and_fit_portable_limit() {
        // Unknown SNMP secret fields must be rejected on sanitized receipt DTOs.
        let with_snmp_secret = serde_json::json!({
            "id": "scan-1",
            "scanType": "Network",
            "isActive": true,
            "intervalInHours": 168,
            "targetType": "IP Address",
            "scanAuthenticationParams": {
                "communityString": "super-secret-snmp-community",
                "authPassword": "snmpv3-password"
            }
        });
        assert!(serde_json::from_value::<AuthenticatedScanDefinition>(with_snmp_secret).is_err());

        // Portable check trims hundreds of definitions cleanly within 64 KiB and leaks no secrets.
        let observed = now();
        let mut many = passing_inputs();
        many.scan_definitions = (0..400)
            .map(|index| {
                scan_definition(
                    &format!("scan-def-{index:04}"),
                    Some(true),
                    Some(168),
                    vec![history_entry(
                        Some(observed - Duration::days(1)),
                        Some("Completed"),
                    )],
                )
            })
            .collect();
        let receipt = Receipt::new(many.clone(), Settings::default());
        let check = result(
            "ws-test",
            "11111111-1111-1111-1111-111111111111",
            &many,
            &receipt.assessment,
            &default_test_settings(),
            observed,
        );
        assert!(portable::fits("ws-test", &check));
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "scan-definitions-not-listed")
        );
        let serialized_check = serde_json::to_string(&check).unwrap();
        assert!(!serialized_check.contains("scanAuthenticationParams"));
        assert!(!serialized_check.contains("communityString"));

        // Control characters in external scan metadata are sanitized before persisting observations.
        let mut dirty = passing_inputs();
        dirty.scan_definitions[0].id = "scan-\nnet\t1".to_owned();
        dirty.scan_definitions[0].scan_type = Some("Network\r\nSNMP".to_owned());
        dirty.scan_definitions[0].target_type = Some("IP\tAddress".to_owned());
        let dirty_assessment = assess(&dirty, &Settings::default());
        assert_eq!(dirty_assessment.scan_definitions[0].id, "scan- net 1");
        assert_eq!(
            dirty_assessment.scan_definitions[0].scan_type.as_deref(),
            Some("Network SNMP")
        );
        assert_eq!(
            dirty_assessment.scan_definitions[0].target_type.as_deref(),
            Some("IP Address")
        );
    }
}
