//! Pure evaluation rules, catalog metadata, test settings, portable replay judge, and offline
//! receipt for Microsoft Defender for Endpoint telemetry and EDR coverage
//! (`microsoft-defender-endpoint-telemetry-and-edr-coverage@1`, IAN-521).
//!
//! Evaluates tenant machines from `GET https://api.security.microsoft.com/api/machines`
//! (`Machine.Read.All`), optionally joined with the workspace's recorded device roster
//! (`Intune`, `Jamf Pro`, `Kandji (Iru)`, `JumpCloud`, `Rippling`) by Microsoft Entra device ID
//! (`aadDeviceId`) or exact normalized hostname (`computerDnsName`). Groups evaluated machines
//! into workstations (`ISM-0109`) and servers (`ISM-1906` internet-facing / `ISM-1907`
//! non-internet-facing when exposure tags are configured) and verifies `onboardingStatus ==
//! "Onboarded"`, `healthStatus == "Active"`, fresh `lastSeen` within the operator's staleness
//! limit, and explicit operator confirmation of MDE Plan 2 / Defender for Servers EDR licensing.
//!
//! Sources:
//! - <https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines>
//! - <https://learn.microsoft.com/en-us/defender-endpoint/api/machine>
//! - <https://learn.microsoft.com/en-us/defender-endpoint/defender-endpoint-plan-1>
//! - <https://learn.microsoft.com/en-us/defender-endpoint/overview-endpoint-detection-response>
//! - <https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/v2026.09.4/ISM_catalog.json>

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, MACHINE_READ_ALL_PERMISSION, Machine, MatchedBy, Outcome, PROVIDER, SOURCE,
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
    device_roster::{Device, Platform, Recorded, normalize_entra_device_id, normalize_hostname},
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings as TestSettings, State as SettingState,
    },
};

/// Every WindowsDefenderATP application permission this rule requires (strictly read-only).
pub const PERMISSIONS: [&str; 1] = [MACHINE_READ_ALL_PERMISSION];
/// Current rule version recorded on checks and receipts.
pub const RULE_VERSION: &str = "microsoft-defender-endpoint-telemetry-and-edr-coverage@1";

/// Research/observation parameter names recorded in `missing_parameters`.
pub const MAX_LAST_SEEN_STALENESS_HOURS_PARAMETER_NAME: &str = "maxLastSeenStalenessHours";
pub const CONFIRM_EDR_LICENSING_PARAMETER_NAME: &str = "confirmEdrLicensing";
pub const INTERNET_FACING_SERVER_TAGS_PARAMETER_NAME: &str = "internetFacingServerTags";
pub const NON_INTERNET_FACING_SERVER_TAGS_PARAMETER_NAME: &str = "nonInternetFacingServerTags";

/// Microsoft's telemetry scope and plan caveat surfaced in catalog text and check observations.
const TELEMETRY_CAVEAT: &str = "Requires Microsoft Defender for Endpoint Plan 2 (workstations) and Microsoft Defender for Servers Plan 1 or 2 (servers); GET /api/machines does not expose licence tier directly, so operators must confirm EDR licensing explicitly. Full device reports occur roughly every 24 hours. Microsoft warns MDE is not intended to be a complete auditing or logging solution that records every operation because repeat events are throttled, so this check provides partial automated evidence for ISM-0109, ISM-1906, and ISM-1907 alongside central event log forwarding.";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-defender-endpoint-telemetry-and-edr-coverage",
    version: RULE_VERSION,
    provider: PROVIDER,
    permissions: &PERMISSIONS,
    check_prefix: "microsoft-defender-endpoint-telemetry-and-edr-coverage",
    record_addressed: true,
    title: "Managed workstations and servers report active Defender for Endpoint telemetry",
    statement: "Every managed workstation (ISM-0109) and in-scope server (ISM-1906, ISM-1907) must match an onboarded Microsoft Defender for Endpoint machine with Active sensor health and lastSeen within the operator's staleness window, with MDE Plan 2 / Defender for Servers EDR licensing explicitly confirmed.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Microsoft Defender for Endpoint machines of one tenant (GET /api/machines), grouped into workstations (ISM-0109) and servers (ISM-1906 internet-facing / ISM-1907 non-internet-facing via configured machineTags) and joined with the workspace's composed device roster when recorded.",
    how_to_fix: "Onboard missing or un-onboarded workstations and servers to Microsoft Defender for Endpoint, remediate sensors reporting Inactive, ImpairedCommunication, NoSensorData, or NoSensorDataImpairedCommunication, and restore reporting within the configured lastSeen staleness window. When evidence is insufficient, grant the Entra app registration WindowsDefenderATP application permission Machine.Read.All with admin consent, ensure any active device roster completed without gaps, set Maximum lastSeen staleness hours (noting Microsoft's ~24-hour full device report interval), and confirm MDE Plan 2 / Defender for Servers EDR licensing on this test's Settings page.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads tenant machines from GET https://api.security.microsoft.com/api/machines (Machine.Read.All), optionally joins managed computers from the workspace's recorded device roster by Microsoft Entra device ID (aadDeviceId) or exact hostname (computerDnsName), groups evaluated machines into workstations (ISM-0109) and servers (ISM-1906 internet-facing / ISM-1907 non-internet-facing when exposure tags are configured), and verifies onboardingStatus Onboarded, healthStatus Active, and lastSeen within the staleness limit. Requires Microsoft Defender for Endpoint Plan 2 (workstations) and Microsoft Defender for Servers Plan 1 or 2 (servers); because GET /api/machines does not expose licence tier directly, operators must confirm EDR licensing explicitly. Microsoft warns MDE is not intended to be a complete auditing or logging solution that records every operation (repeat events are throttled), so this provides partial automated evidence alongside central event log analysis.",
        passes_when: "Maximum lastSeen staleness hours is set, MDE Plan 2 / Defender for Servers EDR licensing is confirmed (true), at least one in-scope workstation or server is evaluated, and every in-scope machine matches a unique Defender record with onboardingStatus Onboarded, healthStatus Active, and lastSeen within the staleness window.",
        fails_when: "With EDR licensing confirmed (true), any in-scope workstation or server is missing from Defender, reports onboardingStatus CanBeOnboarded or Unsupported, or reports healthStatus Inactive, ImpairedCommunication, NoSensorData, or NoSensorDataImpairedCommunication (even while Maximum lastSeen staleness hours is unset); or, with Maximum lastSeen staleness hours set, has lastSeen older than the staleness limit.",
        insufficient_when: "Machine.Read.All or admin consent is missing (HTTP 403), the token audience is wrong, HTTP 429 persists beyond the retry budget, pagination stops mid-listing, page 1 returns HTTP 404 (no machines in retention), any connected device roster is incomplete, MDE Plan 2 / Defender for Servers EDR licensing is unset or unconfirmed (false), Maximum lastSeen staleness hours is unset with no proven onboarding/health/roster failure, zero in-scope machines exist, or any in-scope machine has ambiguous matching, no match key, unknown platform, InsufficientInfo/missing onboardingStatus, unknown healthStatus without staleness, or missing/future lastSeen.",
    }],
};

/// Maximum whole hours since `lastSeen` for telemetry to count as fresh.
/// Unset by default because ISM-0109, ISM-1906, and ISM-1907 state no fixed number.
pub const MAX_LAST_SEEN_STALENESS_HOURS: Parameter = Parameter {
    key: "max_last_seen_staleness_hours",
    label: "Maximum lastSeen staleness hours",
    description: "Maximum whole hours since a Defender machine's lastSeen report for it to count as streaming fresh telemetry (Microsoft Defender for Endpoint sends full device reports roughly every 24 hours).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 24 or 48)",
    ignore_case: false,
};

/// Explicit operator confirmation of MDE Plan 2 / Defender for Servers EDR licensing.
/// Unset by default because `GET /api/machines` does not expose licence tier directly.
pub const CONFIRM_EDR_LICENSING: Parameter = Parameter {
    key: "confirm_edr_licensing",
    label: "Confirm MDE Plan 2 / Defender for Servers EDR licensing",
    description: "Explicit confirmation that in-scope workstations carry Microsoft Defender for Endpoint Plan 2 and in-scope servers carry Microsoft Defender for Servers Plan 1 or 2, because GET /api/machines does not expose licence tier.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

/// Optional MDE `machineTags` identifying internet-facing servers (`ISM-1906`).
pub const INTERNET_FACING_SERVER_TAGS: Parameter = Parameter {
    key: "internet_facing_server_tags",
    label: "Internet-facing server tags",
    description: "Optional Defender machineTags identifying internet-facing servers for ISM-1906.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "internet-facing or external",
    ignore_case: true,
};

/// Optional MDE `machineTags` identifying non-internet-facing servers (`ISM-1907`).
pub const NON_INTERNET_FACING_SERVER_TAGS: Parameter = Parameter {
    key: "non_internet_facing_server_tags",
    label: "Non-internet-facing server tags",
    description: "Optional Defender machineTags identifying non-internet-facing servers for ISM-1907.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "internal or non-internet-facing",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_LAST_SEEN_STALENESS_HOURS,
        CONFIRM_EDR_LICENSING,
        INTERNET_FACING_SERVER_TAGS,
        NON_INTERNET_FACING_SERVER_TAGS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_LAST_SEEN_STALENESS_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: CONFIRM_EDR_LICENSING.key,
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
    judge: judge_edr_telemetry,
};

/// Effective operator settings for one evaluation of the Defender telemetry and EDR coverage rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// Maximum whole hours since `lastSeen` (`None` while unset -> `insufficient_evidence`).
    #[serde(default)]
    pub max_last_seen_staleness_hours: Option<u32>,
    /// Explicit confirmation of MDE Plan 2 / Defender for Servers EDR licensing (`None` or
    /// `Some(false)` -> `insufficient_evidence`).
    #[serde(default)]
    pub confirm_edr_licensing: Option<bool>,
    /// Optional Defender `machineTags` marking internet-facing servers (`ISM-1906`).
    #[serde(default)]
    pub internet_facing_server_tags: Option<Vec<String>>,
    /// Optional Defender `machineTags` marking non-internet-facing servers (`ISM-1907`).
    #[serde(default)]
    pub non_internet_facing_server_tags: Option<Vec<String>>,
}

impl Settings {
    /// Extracts typed settings from resolved [`TestSettings`], returning `None` if `settings`
    /// does not conform to [`PARAMETERS`] or holds an invalid value.
    pub fn from_test_settings(settings: &TestSettings) -> Option<Self> {
        if !settings.conforms(PARAMETERS.parameters) {
            return None;
        }
        let max_last_seen_staleness_hours =
            match &settings.get(MAX_LAST_SEEN_STALENESS_HOURS.key)?.state {
                SettingState::Unset => None,
                _ => Some(test_settings::parse_hours_setting(
                    settings,
                    MAX_LAST_SEEN_STALENESS_HOURS.key,
                )?),
            };
        let confirm_edr_licensing = match &settings.get(CONFIRM_EDR_LICENSING.key)?.state {
            SettingState::Unset => None,
            _ => Some(test_settings::parse_bool_setting(
                settings,
                CONFIRM_EDR_LICENSING.key,
            )?),
        };
        let internet_facing_server_tags = settings.names(INTERNET_FACING_SERVER_TAGS.key);
        let non_internet_facing_server_tags = settings.names(NON_INTERNET_FACING_SERVER_TAGS.key);
        Some(Self {
            max_last_seen_staleness_hours,
            confirm_edr_licensing,
            internet_facing_server_tags,
            non_internet_facing_server_tags,
        })
    }

    fn effective_staleness_hours(&self) -> Option<u32> {
        self.max_last_seen_staleness_hours
            .filter(|&hours| hours >= 1)
    }

    fn licensing_confirmed(&self) -> bool {
        self.confirm_edr_licensing == Some(true)
    }
}

/// Full offline inputs captured for one Defender telemetry and EDR coverage run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub roster: Option<Recorded>,
    pub machines: Vec<Machine>,
    #[serde(default)]
    pub machines_error: Option<SourceError>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
}

/// Workstation / server segmentation bucket aligned with `ISM-0109`, `ISM-1906`, and `ISM-1907`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineGroup {
    /// Workstation (`Windows10`, `Windows11`, `macOS`, etc.) -> `ISM-0109`.
    Workstation,
    /// Server carrying a configured internet-facing `machineTag` -> `ISM-1906`.
    ServerInternetFacing,
    /// Server classified as non-internet-facing via configured `machineTags` -> `ISM-1907`.
    ServerNonInternetFacing,
    /// Server (`WindowsServer*`, `Linux`, etc.) without exposure tag segmentation.
    ServerUnsegmented,
    /// Non-workstation / non-server mobile, browser-OS, or network appliance out of scope.
    OutOfScope,
    /// Unmapped or missing operating system platform -> undecided (`insufficient_evidence`).
    PlatformUnknown,
}

impl MachineGroup {
    fn label(self) -> &'static str {
        match self {
            Self::Workstation => "workstation (ISM-0109)",
            Self::ServerInternetFacing => "internet-facing server (ISM-1906)",
            Self::ServerNonInternetFacing => "non-internet-facing server (ISM-1907)",
            Self::ServerUnsegmented => "server (unsegmented ISM-1906/ISM-1907)",
            Self::OutOfScope => "out of scope",
            Self::PlatformUnknown => "unknown platform",
        }
    }
}

/// Per-machine evaluation standing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// `onboardingStatus = Onboarded`, `healthStatus = Active`, and `lastSeen` within window.
    Healthy,
    /// Defender machine reports `onboardingStatus = CanBeOnboarded` or `Unsupported`.
    NotOnboarded,
    /// Onboarded machine reports `Inactive`, `ImpairedCommunication`, `NoSensorData`, or
    /// `NoSensorDataImpairedCommunication`.
    UnhealthySensor,
    /// Onboarded machine whose `lastSeen` exceeds `max_last_seen_staleness_hours`.
    Stale,
    /// Managed device on the workspace roster with no matching Defender machine.
    Unmatched,
    /// Defender machine reports `InsufficientInfo`, missing, or unrecognized `onboardingStatus`.
    OnboardingUnknown,
    /// Onboarded machine omits `healthStatus` or reports `Unknown`/unrecognized health without
    /// proven staleness.
    HealthUnknown,
    /// Onboarded machine with `healthStatus = Active` omits `lastSeen`.
    LastSeenUnknown,
    /// Roster device matched multiple Defender machines or collided with another roster device.
    Ambiguous,
    /// Roster device carried neither an Entra device ID nor a hostname.
    NoMatchKey,
    /// Device platform is missing or unrecognized, so scope is undecided.
    PlatformUnknown,
    /// Onboarded with `Active` sensor health and `lastSeen` present, awaiting staleness window.
    AwaitingSettings,
    /// Non-workstation / non-server platform out of scope.
    OutOfScope,
}

impl Standing {
    fn is_failing(self) -> bool {
        matches!(
            self,
            Self::NotOnboarded | Self::UnhealthySensor | Self::Stale | Self::Unmatched
        )
    }

    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::OnboardingUnknown
                | Self::HealthUnknown
                | Self::LastSeenUnknown
                | Self::Ambiguous
                | Self::NoMatchKey
                | Self::PlatformUnknown
                | Self::AwaitingSettings
        )
    }
}

/// Evidence recorded for one evaluated workstation or server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineResult {
    /// Stable unique record key (`roster:<device_id>` or `machine:<machine_id>`).
    pub record_key: String,
    #[serde(default)]
    pub roster_device_id: Option<String>,
    #[serde(default)]
    pub roster_name: Option<String>,
    #[serde(default)]
    pub roster_serial_number: Option<String>,
    #[serde(default)]
    pub roster_platform: Option<Platform>,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub matched_by: Option<MatchedBy>,
    #[serde(default)]
    pub computer_dns_name: Option<String>,
    #[serde(default)]
    pub aad_device_id: Option<String>,
    #[serde(default)]
    pub os_platform: Option<String>,
    /// Populated from MDE `Machine.version`.
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub onboarding_status: Option<String>,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exposure_level: Option<String>,
    #[serde(default)]
    pub device_value: Option<String>,
    #[serde(default)]
    pub machine_tags: Vec<String>,
    pub group: MachineGroup,
    pub standing: Standing,
    pub reason: String,
}

/// A managed device on the workspace device roster with no matching Defender machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnmatchedDevice {
    pub device_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub serial_number: Option<String>,
    #[serde(default)]
    pub entra_device_id: Option<String>,
    pub platform: Platform,
    pub group: MachineGroup,
}

/// A non-server Defender machine not uniquely matched to any managed device on the device roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnmatchedMachine {
    pub machine_id: String,
    #[serde(default)]
    pub computer_dns_name: Option<String>,
    #[serde(default)]
    pub aad_device_id: Option<String>,
    #[serde(default)]
    pub os_platform: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub onboarding_status: Option<String>,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exposure_level: Option<String>,
    #[serde(default)]
    pub device_value: Option<String>,
    #[serde(default)]
    pub machine_tags: Vec<String>,
}

/// Aggregated counts for one machine group (`ISM-0109`, `ISM-1906`, `ISM-1907`, or unsegmented).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupSummary {
    pub in_scope: u32,
    pub healthy: u32,
    pub failing: u32,
    pub undecided: u32,
}

/// Full assessment produced by [`assess`] and persisted inside the run's receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub roster_source: Option<String>,
    #[serde(default)]
    pub roster_as_of: Option<DateTime<Utc>>,
    pub roster_joined: bool,
    pub licensing_confirmed: bool,
    pub server_tags_configured: bool,
    pub in_scope: u32,
    pub healthy: u32,
    pub not_onboarded: u32,
    pub unhealthy_sensor: u32,
    pub stale: u32,
    pub unmatched: u32,
    pub undecided: u32,
    pub workstations: GroupSummary,
    pub servers_internet_facing: GroupSummary,
    pub servers_non_internet_facing: GroupSummary,
    pub servers_unsegmented: GroupSummary,
    pub machines: Vec<MachineResult>,
    pub unmatched_devices: Vec<UnmatchedDevice>,
    pub unmatched_machines: Vec<UnmatchedMachine>,
}

/// Constant-size summary recorded in `CheckResult.judged` so portable check exports always fit
/// within 64 KiB and replay deterministically with the recorded settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    /// False on any API error (including HTTP 404/403/429/pagination gap) or incomplete roster.
    pub judged: bool,
    pub in_scope_total: u32,
    pub active_with_last_seen: u32,
    #[serde(default)]
    pub oldest_active_last_seen: Option<DateTime<Utc>>,
    pub health_unknown_with_last_seen: u32,
    #[serde(default)]
    pub oldest_health_unknown_last_seen: Option<DateTime<Utc>>,
    pub failing_non_staleness: u32,
    pub undecided_non_staleness: u32,
    pub workstations: u32,
    pub servers_internet_facing: u32,
    pub servers_non_internet_facing: u32,
    pub servers_unsegmented: u32,
    pub platform_unknown: u32,
}

impl JudgedInputs {
    /// Summarizes one evaluated run into constant-size judged inputs.
    pub fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        let roster_incomplete = inputs
            .roster
            .as_ref()
            .is_some_and(|recorded| !recorded.roster.complete);
        if inputs.machines_error.is_some() || roster_incomplete {
            return Self::default();
        }
        let mut judged = Self {
            judged: true,
            ..Self::default()
        };
        for record in &assessment.machines {
            if record.standing == Standing::OutOfScope {
                continue;
            }
            match record.group {
                MachineGroup::Workstation => {
                    judged.workstations = judged.workstations.saturating_add(1);
                }
                MachineGroup::ServerInternetFacing => {
                    judged.servers_internet_facing =
                        judged.servers_internet_facing.saturating_add(1);
                }
                MachineGroup::ServerNonInternetFacing => {
                    judged.servers_non_internet_facing =
                        judged.servers_non_internet_facing.saturating_add(1);
                }
                MachineGroup::ServerUnsegmented => {
                    judged.servers_unsegmented = judged.servers_unsegmented.saturating_add(1);
                }
                MachineGroup::PlatformUnknown => {
                    judged.platform_unknown = judged.platform_unknown.saturating_add(1);
                }
                MachineGroup::OutOfScope => continue,
            }
            match record.standing {
                Standing::OutOfScope => {}
                Standing::NotOnboarded | Standing::UnhealthySensor | Standing::Unmatched => {
                    judged.failing_non_staleness = judged.failing_non_staleness.saturating_add(1);
                }
                Standing::Healthy | Standing::AwaitingSettings => {
                    if let Some(last_seen) = record
                        .last_seen
                        .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at))
                    {
                        judged.active_with_last_seen =
                            judged.active_with_last_seen.saturating_add(1);
                        judged.oldest_active_last_seen = Some(
                            judged
                                .oldest_active_last_seen
                                .map_or(last_seen, |oldest| oldest.min(last_seen)),
                        );
                    } else {
                        judged.undecided_non_staleness =
                            judged.undecided_non_staleness.saturating_add(1);
                    }
                }
                Standing::Stale => match record
                    .last_seen
                    .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at))
                {
                    Some(last_seen) if is_active_health(record.health_status.as_deref()) => {
                        judged.active_with_last_seen =
                            judged.active_with_last_seen.saturating_add(1);
                        judged.oldest_active_last_seen = Some(
                            judged
                                .oldest_active_last_seen
                                .map_or(last_seen, |oldest| oldest.min(last_seen)),
                        );
                    }
                    Some(last_seen) => {
                        judged.health_unknown_with_last_seen =
                            judged.health_unknown_with_last_seen.saturating_add(1);
                        judged.oldest_health_unknown_last_seen = Some(
                            judged
                                .oldest_health_unknown_last_seen
                                .map_or(last_seen, |oldest| oldest.min(last_seen)),
                        );
                    }
                    None => {
                        judged.undecided_non_staleness =
                            judged.undecided_non_staleness.saturating_add(1);
                    }
                },
                Standing::HealthUnknown => {
                    if let Some(last_seen) = record
                        .last_seen
                        .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at))
                    {
                        judged.health_unknown_with_last_seen =
                            judged.health_unknown_with_last_seen.saturating_add(1);
                        judged.oldest_health_unknown_last_seen = Some(
                            judged
                                .oldest_health_unknown_last_seen
                                .map_or(last_seen, |oldest| oldest.min(last_seen)),
                        );
                    } else {
                        judged.undecided_non_staleness =
                            judged.undecided_non_staleness.saturating_add(1);
                    }
                }
                Standing::OnboardingUnknown
                | Standing::LastSeenUnknown
                | Standing::Ambiguous
                | Standing::NoMatchKey
                | Standing::PlatformUnknown => {
                    judged.undecided_non_staleness =
                        judged.undecided_non_staleness.saturating_add(1);
                }
            }
        }
        judged.in_scope_total = judged
            .active_with_last_seen
            .saturating_add(judged.health_unknown_with_last_seen)
            .saturating_add(judged.failing_non_staleness)
            .saturating_add(judged.undecided_non_staleness);
        judged
    }

    /// Verifies internal consistency using checked arithmetic (no `u32` overflow, timestamp
    /// presence matches counts, timestamps <= `finished_at`, `platform_unknown <=
    /// undecided_non_staleness`, group totals match standing totals, and unjudged records hold
    /// only zeroes).
    pub fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return self.in_scope_total == 0
                && self.active_with_last_seen == 0
                && self.oldest_active_last_seen.is_none()
                && self.health_unknown_with_last_seen == 0
                && self.oldest_health_unknown_last_seen.is_none()
                && self.failing_non_staleness == 0
                && self.undecided_non_staleness == 0
                && self.workstations == 0
                && self.servers_internet_facing == 0
                && self.servers_non_internet_facing == 0
                && self.servers_unsegmented == 0
                && self.platform_unknown == 0;
        }
        if (self.active_with_last_seen > 0) != self.oldest_active_last_seen.is_some()
            || (self.health_unknown_with_last_seen > 0)
                != self.oldest_health_unknown_last_seen.is_some()
        {
            return false;
        }
        if self.platform_unknown > self.undecided_non_staleness {
            return false;
        }
        if self
            .oldest_active_last_seen
            .is_some_and(|ts| is_future_timestamp(ts, finished_at))
            || self
                .oldest_health_unknown_last_seen
                .is_some_and(|ts| is_future_timestamp(ts, finished_at))
        {
            return false;
        }
        let standing_sum = [
            self.active_with_last_seen,
            self.health_unknown_with_last_seen,
            self.failing_non_staleness,
            self.undecided_non_staleness,
        ]
        .into_iter()
        .try_fold(0u32, u32::checked_add);
        if standing_sum != Some(self.in_scope_total) {
            return false;
        }
        let group_sum = [
            self.workstations,
            self.servers_internet_facing,
            self.servers_non_internet_facing,
            self.servers_unsegmented,
            self.platform_unknown,
        ]
        .into_iter()
        .try_fold(0u32, u32::checked_add);
        group_sum == Some(self.in_scope_total)
    }

    /// Recomputes the contract outcome from the compact summary and recorded settings.
    pub fn outcome(
        &self,
        settings: &Settings,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !settings.licensing_confirmed() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.failing_non_staleness > 0 {
            return Some(ContractOutcome::Failed);
        }
        let Some(max_hours) = settings.effective_staleness_hours() else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let stale_active = match self.oldest_active_last_seen {
            Some(oldest) => is_stale(observed_at, oldest, max_hours)?,
            None => false,
        };
        let stale_health_unknown = match self.oldest_health_unknown_last_seen {
            Some(oldest) => is_stale(observed_at, oldest, max_hours)?,
            None => false,
        };
        if stale_active || stale_health_unknown {
            return Some(ContractOutcome::Failed);
        }
        if self.undecided_non_staleness > 0
            || self.health_unknown_with_last_seen > 0
            || self.platform_unknown > 0
            || self.in_scope_total == 0
        {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

fn judge_edr_telemetry(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let settings = Settings::from_test_settings(&judged.settings)?;
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(judged.finished_at))?;
    let policy = ServerTagPolicy::from_settings(&settings);
    let has_if_set = settings.internet_facing_server_tags.is_some();
    let has_if_tags = policy
        .internet_facing
        .as_ref()
        .is_some_and(|set| !set.is_empty());
    let has_nif_set = settings.non_internet_facing_server_tags.is_some();
    let has_nif_tags = policy
        .non_internet_facing
        .as_ref()
        .is_some_and(|set| !set.is_empty());
    let default_is_nif = has_if_set && !has_nif_set;
    if inputs.servers_internet_facing > 0 && !has_if_tags {
        return None;
    }
    if inputs.servers_non_internet_facing > 0 && !has_nif_tags && !default_is_nif {
        return None;
    }
    if inputs.servers_unsegmented > 0 && default_is_nif {
        return None;
    }
    inputs.outcome(&settings, judged.finished_at)
}

fn is_stale(observed_at: DateTime<Utc>, last_seen: DateTime<Utc>, max_hours: u32) -> Option<bool> {
    if max_hours == 0 {
        return None;
    }
    let window = Duration::try_hours(i64::from(max_hours))?;
    Some(observed_at.signed_duration_since(last_seen) > window)
}

fn is_active_health(status: Option<&str>) -> bool {
    status.is_some_and(|value| {
        !value.chars().any(char::is_control) && value.trim().eq_ignore_ascii_case("active")
    })
}

/// Sanitizes external enum status labels (`onboardingStatus`, `healthStatus`) by replacing any
/// control character with `'?'` so contaminated inputs (such as `"Active\u{0000}"`) never turn
/// into a valid enum string or leak raw control characters into observations.
fn sanitize_enum_status(value: Option<&str>) -> Option<String> {
    let raw = value?;
    let replaced: String = raw
        .chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .collect();
    let trimmed = replaced.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn is_unhealthy_sensor_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("inactive")
        || status.eq_ignore_ascii_case("impairedcommunication")
        || status.eq_ignore_ascii_case("nosensordata")
        || status.eq_ignore_ascii_case("nosensordataimpairedcommunication")
}

/// Deduplicates records by ID, keeping the last occurrence (matching cursor pagination updates).
fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
}

fn sanitize_optional(value: Option<&str>) -> Option<String> {
    value.map(sanitize_text).filter(|text| !text.is_empty())
}

fn clean_machine_tags(tags: &[String]) -> Vec<String> {
    tags.iter()
        .map(|tag| sanitize_text(tag))
        .filter(|tag| !tag.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalize_tag_set(tags: &Option<Vec<String>>) -> Option<BTreeSet<String>> {
    tags.as_ref().map(|list| {
        list.iter()
            .map(|tag| tag.trim().to_ascii_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect()
    })
}

struct ServerTagPolicy {
    internet_facing: Option<BTreeSet<String>>,
    non_internet_facing: Option<BTreeSet<String>>,
}

impl ServerTagPolicy {
    fn from_settings(settings: &Settings) -> Self {
        Self {
            internet_facing: normalize_tag_set(&settings.internet_facing_server_tags),
            non_internet_facing: normalize_tag_set(&settings.non_internet_facing_server_tags),
        }
    }

    fn configured(&self) -> bool {
        self.internet_facing.is_some() || self.non_internet_facing.is_some()
    }

    fn match_tags(&self, machine_tags: &[String]) -> (bool, bool) {
        let mut is_if = false;
        let mut is_nif = false;
        for raw in machine_tags {
            let norm = raw.trim().to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }
            if self
                .internet_facing
                .as_ref()
                .is_some_and(|set| set.contains(&norm))
            {
                is_if = true;
            }
            if self
                .non_internet_facing
                .as_ref()
                .is_some_and(|set| set.contains(&norm))
            {
                is_nif = true;
            }
        }
        (is_if, is_nif)
    }

    fn default_server_group(&self) -> MachineGroup {
        if self.internet_facing.is_some() && self.non_internet_facing.is_none() {
            MachineGroup::ServerNonInternetFacing
        } else {
            MachineGroup::ServerUnsegmented
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MdePlatformKind {
    Workstation,
    Server,
    OutOfScope,
    Unknown,
}

/// Classifies an MDE `osPlatform` label (from Microsoft's `Machine` resource schema) into
/// workstation (`ISM-0109`), server (`ISM-1906`/`ISM-1907`), out-of-scope mobile/network device,
/// or unknown.
fn classify_mde_platform(os_platform: Option<&str>) -> MdePlatformKind {
    let Some(raw) = os_platform else {
        return MdePlatformKind::Unknown;
    };
    let compact: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|ch| !matches!(ch, ' ' | '-' | '_' | '.' | '/'))
        .collect();
    if compact.is_empty() || compact == "unknown" {
        return MdePlatformKind::Unknown;
    }
    if compact.starts_with("windowsserver")
        || compact.starts_with("winserver")
        || compact == "linux"
        || compact.starts_with("linux")
        || compact.starts_with("ubuntu")
        || compact.starts_with("rhel")
        || compact.starts_with("redhat")
        || compact.starts_with("debian")
        || compact.starts_with("centos")
        || compact.starts_with("suse")
        || compact.starts_with("sles")
        || compact.starts_with("opensuse")
        || compact.starts_with("almalinux")
        || compact.starts_with("rocky")
        || compact.starts_with("oraclelinux")
        || compact.starts_with("amazonlinux")
        || compact.starts_with("fedora")
        || compact.starts_with("mariner")
        || compact.starts_with("cblmariner")
        || compact.starts_with("azurelinux")
    {
        return MdePlatformKind::Server;
    }
    if compact.starts_with("windows")
        || compact.starts_with("macos")
        || compact == "osx"
        || compact == "darwin"
    {
        return MdePlatformKind::Workstation;
    }
    if compact.starts_with("ios")
        || compact.starts_with("ipados")
        || compact.starts_with("iphone")
        || compact.starts_with("ipad")
        || compact.starts_with("android")
        || compact.starts_with("chromeos")
        || compact.starts_with("networkdevice")
        || compact.starts_with("network")
        || compact == "firmware"
        || compact == "tvos"
        || compact == "watchos"
    {
        return MdePlatformKind::OutOfScope;
    }
    MdePlatformKind::Unknown
}

fn classify_server_exposure(machine_tags: &[String], policy: &ServerTagPolicy) -> MachineGroup {
    let (is_if, is_nif) = policy.match_tags(machine_tags);
    if is_if {
        MachineGroup::ServerInternetFacing
    } else if is_nif {
        MachineGroup::ServerNonInternetFacing
    } else {
        policy.default_server_group()
    }
}

fn classify_mde_machine_group(machine: &Machine, policy: &ServerTagPolicy) -> MachineGroup {
    match classify_mde_platform(machine.os_platform.as_deref()) {
        MdePlatformKind::Workstation => MachineGroup::Workstation,
        MdePlatformKind::Server => classify_server_exposure(&machine.machine_tags, policy),
        MdePlatformKind::OutOfScope => MachineGroup::OutOfScope,
        MdePlatformKind::Unknown => MachineGroup::PlatformUnknown,
    }
}

fn is_unmatched_mde_server(machine: &Machine) -> bool {
    classify_mde_platform(machine.os_platform.as_deref()) == MdePlatformKind::Server
}

fn classify_roster_device_group(device: &Device, policy: &ServerTagPolicy) -> MachineGroup {
    match classify_mde_platform(device.source_platform.as_deref()) {
        MdePlatformKind::Server => return policy.default_server_group(),
        MdePlatformKind::Workstation => return MachineGroup::Workstation,
        MdePlatformKind::OutOfScope | MdePlatformKind::Unknown => {}
    }
    match device.platform {
        Platform::Windows | Platform::Macos => MachineGroup::Workstation,
        Platform::Linux => policy.default_server_group(),
        Platform::Ios | Platform::Ipados | Platform::Android | Platform::Chromeos => {
            MachineGroup::OutOfScope
        }
        Platform::Other => MachineGroup::PlatformUnknown,
    }
}

fn classify_matched_roster_group(
    device: &Device,
    machine: &Machine,
    policy: &ServerTagPolicy,
) -> MachineGroup {
    match classify_mde_platform(machine.os_platform.as_deref()) {
        MdePlatformKind::Workstation => MachineGroup::Workstation,
        MdePlatformKind::Server => classify_server_exposure(&machine.machine_tags, policy),
        MdePlatformKind::OutOfScope => MachineGroup::OutOfScope,
        MdePlatformKind::Unknown => match classify_roster_device_group(device, policy) {
            MachineGroup::ServerInternetFacing
            | MachineGroup::ServerNonInternetFacing
            | MachineGroup::ServerUnsegmented => {
                classify_server_exposure(&machine.machine_tags, policy)
            }
            other => other,
        },
    }
}

enum Preliminary<'a> {
    Matched(&'a Machine, MatchedBy),
    Ambiguous {
        machine_id: Option<String>,
        candidate_ids: Vec<&'a str>,
        reason: String,
    },
    NoMatchKey,
    Unmatched,
}

fn evaluate_mde_standing(
    machine: &Machine,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> (Standing, String) {
    let onboarding_clean = sanitize_enum_status(machine.onboarding_status.as_deref());

    match onboarding_clean.as_deref() {
        Some(status) if status.eq_ignore_ascii_case("onboarded") => {}
        Some(status)
            if status.eq_ignore_ascii_case("canbeonboarded")
                || status.eq_ignore_ascii_case("unsupported") =>
        {
            return (
                Standing::NotOnboarded,
                format!("Defender machine reports onboardingStatus {status} instead of Onboarded."),
            );
        }
        Some(status) => {
            return (
                Standing::OnboardingUnknown,
                format!(
                    "Defender machine reports onboardingStatus {status}, which cannot decide onboarding."
                ),
            );
        }
        None => {
            return (
                Standing::OnboardingUnknown,
                "Defender machine omits onboardingStatus, so onboarding is undecided.".to_owned(),
            );
        }
    }

    let health_clean = sanitize_enum_status(machine.health_status.as_deref());

    match health_clean.as_deref() {
        Some(health) if is_unhealthy_sensor_status(health) => (
            Standing::UnhealthySensor,
            format!(
                "Defender machine is Onboarded but reports unhealthy sensor healthStatus {health} instead of Active."
            ),
        ),
        Some(health) if health.eq_ignore_ascii_case("active") => match machine.last_seen {
            None => (
                Standing::LastSeenUnknown,
                "Defender machine is Onboarded with Active sensor health, but lastSeen is missing or unreadable."
                    .to_owned(),
            ),
            Some(last_seen) if is_future_timestamp(last_seen, observed_at) => (
                Standing::LastSeenUnknown,
                "Defender machine is Onboarded with Active sensor health, but lastSeen is in the future after observation time."
                    .to_owned(),
            ),
            Some(last_seen) => match settings.effective_staleness_hours() {
                None => (
                    Standing::AwaitingSettings,
                    "Onboarded with Active sensor health; awaiting Maximum lastSeen staleness hours setting to judge telemetry freshness."
                        .to_owned(),
                ),
                Some(max_hours) => match is_stale(observed_at, last_seen, max_hours) {
                    Some(false) => (
                        Standing::Healthy,
                        format!(
                            "Onboarded with Active sensor health and reported within {max_hours} hours."
                        ),
                    ),
                    Some(true) => (
                        Standing::Stale,
                        format!(
                            "Onboarded with Active sensor health, but lastSeen exceeds the {max_hours}-hour staleness limit."
                        ),
                    ),
                    None => (
                        Standing::AwaitingSettings,
                        "Staleness window could not be computed cleanly; telemetry freshness is undecided."
                            .to_owned(),
                    ),
                },
            },
        },
        other => {
            let health_note = match other {
                Some(value) => format!("unrecognized healthStatus {value}"),
                None => "missing healthStatus".to_owned(),
            };
            if let (Some(last_seen), Some(max_hours)) =
                (machine.last_seen, settings.effective_staleness_hours())
                && !is_future_timestamp(last_seen, observed_at)
                && is_stale(observed_at, last_seen, max_hours) == Some(true)
            {
                return (
                    Standing::Stale,
                    format!(
                        "Defender machine is Onboarded with {health_note}, and lastSeen exceeds the {max_hours}-hour staleness limit."
                    ),
                );
            }
            (
                Standing::HealthUnknown,
                format!(
                    "Defender machine is Onboarded but reports {health_note}, so active sensor health is undecided."
                ),
            )
        }
    }
}

fn machine_result_from_mde(
    record_key: String,
    device: Option<&Device>,
    machine: &Machine,
    matched_by: Option<MatchedBy>,
    group: MachineGroup,
    standing: Standing,
    reason: String,
) -> MachineResult {
    MachineResult {
        record_key,
        roster_device_id: device.map(|d| d.id.clone()),
        roster_name: device.and_then(|d| sanitize_optional(d.hostname.as_deref())),
        roster_serial_number: device.and_then(|d| sanitize_optional(d.serial_number.as_deref())),
        roster_platform: device.map(|d| d.platform),
        machine_id: Some(machine.id.clone()),
        matched_by,
        computer_dns_name: sanitize_optional(machine.computer_dns_name.as_deref()),
        aad_device_id: sanitize_optional(machine.aad_device_id.as_deref())
            .or_else(|| device.and_then(|d| sanitize_optional(d.entra_device_id.as_deref()))),
        os_platform: sanitize_optional(machine.os_platform.as_deref()),
        os_version: sanitize_optional(machine.version.as_deref()),
        onboarding_status: sanitize_enum_status(machine.onboarding_status.as_deref()),
        health_status: sanitize_enum_status(machine.health_status.as_deref()),
        last_seen: machine.last_seen,
        exposure_level: sanitize_optional(machine.exposure_level.as_deref()),
        device_value: sanitize_optional(machine.device_value.as_deref()),
        machine_tags: clean_machine_tags(&machine.machine_tags),
        group,
        standing,
        reason,
    }
}

fn roster_only_result(
    device: &Device,
    matched_machine_id: Option<String>,
    group: MachineGroup,
    standing: Standing,
    reason: String,
) -> MachineResult {
    MachineResult {
        record_key: format!("roster:{}", device.id),
        roster_device_id: Some(device.id.clone()),
        roster_name: sanitize_optional(device.hostname.as_deref()),
        roster_serial_number: sanitize_optional(device.serial_number.as_deref()),
        roster_platform: Some(device.platform),
        machine_id: matched_machine_id,
        matched_by: None,
        computer_dns_name: sanitize_optional(device.hostname.as_deref()),
        aad_device_id: sanitize_optional(device.entra_device_id.as_deref()),
        os_platform: sanitize_optional(device.source_platform.as_deref()),
        os_version: None,
        onboarding_status: None,
        health_status: None,
        last_seen: None,
        exposure_level: None,
        device_value: None,
        machine_tags: Vec::new(),
        group,
        standing,
        reason,
    }
}

fn summarize_group(machines: &[MachineResult], target: MachineGroup) -> GroupSummary {
    let mut summary = GroupSummary::default();
    for machine in machines {
        if machine.group != target || machine.standing == Standing::OutOfScope {
            continue;
        }
        summary.in_scope = summary.in_scope.saturating_add(1);
        if machine.standing == Standing::Healthy {
            summary.healthy = summary.healthy.saturating_add(1);
        } else if machine.standing.is_failing() {
            summary.failing = summary.failing.saturating_add(1);
        } else if machine.standing.is_undecided() {
            summary.undecided = summary.undecided.saturating_add(1);
        }
    }
    summary
}

fn empty_assessment(
    inputs: &Inputs,
    settings: &Settings,
    coverage: Coverage,
    roster_source: Option<String>,
    roster_as_of: Option<DateTime<Utc>>,
) -> Assessment {
    let policy = ServerTagPolicy::from_settings(settings);
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        observed_at: inputs.observed_at,
        roster_source,
        roster_as_of,
        roster_joined: false,
        licensing_confirmed: settings.licensing_confirmed(),
        server_tags_configured: policy.configured(),
        in_scope: 0,
        healthy: 0,
        not_onboarded: 0,
        unhealthy_sensor: 0,
        stale: 0,
        unmatched: 0,
        undecided: 0,
        workstations: GroupSummary::default(),
        servers_internet_facing: GroupSummary::default(),
        servers_non_internet_facing: GroupSummary::default(),
        servers_unsegmented: GroupSummary::default(),
        machines: Vec::new(),
        unmatched_devices: Vec::new(),
        unmatched_machines: Vec::new(),
    }
}

/// Evaluates Microsoft Defender for Endpoint telemetry and EDR coverage over `inputs` and
/// `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let roster_source = inputs.roster.as_ref().map(|recorded| {
        if recorded.roster.complete {
            recorded.source_label()
        } else {
            recorded
                .incomplete_source_label()
                .unwrap_or_else(|| recorded.source_label())
        }
    });
    let roster_as_of = inputs.roster.as_ref().map(|recorded| recorded.roster.as_of);

    if let Some(error) = inputs.machines_error {
        let coverage = Coverage::interrupted(!inputs.machines.is_empty(), coverage_reason(error));
        return empty_assessment(inputs, settings, coverage, roster_source, roster_as_of);
    }

    if let Some(recorded) = &inputs.roster
        && !recorded.roster.complete
    {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return empty_assessment(inputs, settings, coverage, roster_source, roster_as_of);
    }

    let policy = ServerTagPolicy::from_settings(settings);
    let machines = latest_by_id(&inputs.machines, |machine| &machine.id);
    let mut results = Vec::new();
    let mut unmatched_devices = Vec::new();
    let mut unmatched_machines = Vec::new();
    let roster_joined = inputs.roster.is_some();

    if let Some(recorded) = &inputs.roster {
        let roster_devices = latest_by_id(&recorded.roster.devices, |device| &device.id);
        // Reserve every Entra device ID appearing anywhere on the roster (including non-computer
        // and unknown-platform devices) so Pass 2 hostname fallback can never steal a Defender
        // machine belonging to another roster device.
        let roster_aads: BTreeSet<String> = roster_devices
            .iter()
            .filter_map(|device| {
                device
                    .entra_device_id
                    .as_deref()
                    .and_then(normalize_entra_device_id)
            })
            .collect();

        let mut active_computers: Vec<&Device> = Vec::new();
        for device in roster_devices {
            if device.platform.is_non_computer() {
                results.push(roster_only_result(
                    device,
                    None,
                    MachineGroup::OutOfScope,
                    Standing::OutOfScope,
                    "Mobile or browser-OS device out of scope for workstation/server EDR telemetry."
                        .to_owned(),
                ));
                continue;
            }
            if !device.platform.is_computer() {
                results.push(roster_only_result(
                    device,
                    None,
                    MachineGroup::PlatformUnknown,
                    Standing::PlatformUnknown,
                    "Device platform is unmapped or missing, so workstation/server scope is undecided."
                        .to_owned(),
                ));
                continue;
            }
            active_computers.push(device);
        }

        let mut by_aad: BTreeMap<String, Vec<&Machine>> = BTreeMap::new();
        let mut by_host: BTreeMap<String, Vec<&Machine>> = BTreeMap::new();
        for machine in &machines {
            if let Some(aad) = machine
                .aad_device_id
                .as_deref()
                .and_then(normalize_entra_device_id)
            {
                by_aad.entry(aad).or_default().push(machine);
            }
            if let Some(host) = machine
                .computer_dns_name
                .as_deref()
                .and_then(normalize_hostname)
            {
                by_host.entry(host).or_default().push(machine);
            }
        }

        let mut claimed_by_aad: BTreeSet<&str> = BTreeSet::new();
        for aad in &roster_aads {
            if let Some(candidates) = by_aad.get(aad) {
                for machine in candidates {
                    claimed_by_aad.insert(machine.id.as_str());
                }
            }
        }

        // Pass 1: primary exact match on normalized Microsoft Entra device ID (`aadDeviceId`).
        let mut preliminary: Vec<Option<Preliminary<'_>>> =
            Vec::with_capacity(active_computers.len());
        for device in &active_computers {
            let matched = device
                .entra_device_id
                .as_deref()
                .and_then(normalize_entra_device_id)
                .and_then(|aad| {
                    by_aad.get(&aad).map(|candidates| {
                        if candidates.len() == 1 {
                            Preliminary::Matched(candidates[0], MatchedBy::EntraDeviceId)
                        } else {
                            Preliminary::Ambiguous {
                                machine_id: None,
                                candidate_ids: candidates.iter().map(|m| m.id.as_str()).collect(),
                                reason: format!(
                                    "Multiple Defender machines ({}) share the same Entra device ID.",
                                    candidates.len()
                                ),
                            }
                        }
                    })
                });
            preliminary.push(matched);
        }

        // Pass 2: exact fallback match on normalized hostname (`computerDnsName`) without fuzzy
        // short-name matching, refusing machines with a conflicting Entra device ID or reserved by
        // any roster device's Entra device ID.
        for (index, device) in active_computers.iter().enumerate() {
            if preliminary[index].is_some() {
                continue;
            }
            let device_aad = device
                .entra_device_id
                .as_deref()
                .and_then(normalize_entra_device_id);
            let device_host = device.hostname.as_deref().and_then(normalize_hostname);
            let resolved = match device_host {
                Some(host) => {
                    let candidates: Vec<&Machine> = by_host
                        .get(&host)
                        .into_iter()
                        .flat_map(|list| list.iter().copied())
                        .filter(|machine| {
                            if claimed_by_aad.contains(machine.id.as_str()) {
                                return false;
                            }
                            if let Some(device_aad) = &device_aad
                                && let Some(machine_aad) = machine
                                    .aad_device_id
                                    .as_deref()
                                    .and_then(normalize_entra_device_id)
                                && machine_aad != *device_aad
                            {
                                return false;
                            }
                            true
                        })
                        .collect();
                    match candidates.len() {
                        0 => Preliminary::Unmatched,
                        1 => Preliminary::Matched(candidates[0], MatchedBy::Hostname),
                        count => Preliminary::Ambiguous {
                            machine_id: None,
                            candidate_ids: candidates.iter().map(|m| m.id.as_str()).collect(),
                            reason: format!(
                                "Multiple Defender machines ({count}) share hostname {}.",
                                sanitize_text(&host)
                            ),
                        },
                    }
                }
                None if device_aad.is_none() => Preliminary::NoMatchKey,
                None => Preliminary::Unmatched,
            };
            preliminary[index] = Some(resolved);
        }

        // Pass 3: cross-computer collision detection. Two roster computers resolving to the same
        // Defender machine ID are both marked ambiguous rather than guessing.
        let mut claims_per_machine: BTreeMap<&str, usize> = BTreeMap::new();
        for item in preliminary.iter().flatten() {
            if let Preliminary::Matched(machine, _) = item {
                *claims_per_machine.entry(machine.id.as_str()).or_default() += 1;
            }
        }
        for slot in &mut preliminary {
            if let Some(Preliminary::Matched(machine, _)) = slot
                && claims_per_machine
                    .get(machine.id.as_str())
                    .copied()
                    .unwrap_or(0)
                    > 1
            {
                let matched = *machine;
                let machine_id = matched.id.clone();
                *slot = Some(Preliminary::Ambiguous {
                    machine_id: Some(machine_id.clone()),
                    candidate_ids: vec![matched.id.as_str()],
                    reason: format!(
                        "Multiple roster devices matched the same Defender machine {}.",
                        sanitize_text(&machine_id)
                    ),
                });
            }
        }

        let mut matched_machine_ids: BTreeSet<&str> = BTreeSet::new();
        for (device, resolved) in active_computers.into_iter().zip(preliminary) {
            let resolved = resolved.unwrap_or(Preliminary::Unmatched);
            match resolved {
                Preliminary::Matched(machine, matched_by) => {
                    matched_machine_ids.insert(machine.id.as_str());
                    let group = classify_matched_roster_group(device, machine, &policy);
                    let (standing, reason) = match group {
                        MachineGroup::OutOfScope => (
                            Standing::OutOfScope,
                            "Mobile, browser-OS, or network appliance platform out of scope for workstation/server EDR telemetry."
                                .to_owned(),
                        ),
                        MachineGroup::PlatformUnknown => (
                            Standing::PlatformUnknown,
                            "Device platform is unmapped or missing, so workstation/server scope is undecided."
                                .to_owned(),
                        ),
                        MachineGroup::Workstation
                        | MachineGroup::ServerInternetFacing
                        | MachineGroup::ServerNonInternetFacing
                        | MachineGroup::ServerUnsegmented => {
                            evaluate_mde_standing(machine, settings, inputs.observed_at)
                        }
                    };
                    results.push(machine_result_from_mde(
                        format!("roster:{}", device.id),
                        Some(device),
                        machine,
                        Some(matched_by),
                        group,
                        standing,
                        reason,
                    ));
                }
                Preliminary::Ambiguous {
                    machine_id,
                    candidate_ids,
                    reason,
                } => {
                    for candidate_id in candidate_ids {
                        matched_machine_ids.insert(candidate_id);
                    }
                    let group = classify_roster_device_group(device, &policy);
                    results.push(roster_only_result(
                        device,
                        machine_id,
                        group,
                        Standing::Ambiguous,
                        reason,
                    ));
                }
                Preliminary::NoMatchKey => {
                    let group = classify_roster_device_group(device, &policy);
                    results.push(roster_only_result(
                        device,
                        None,
                        group,
                        Standing::NoMatchKey,
                        "Device roster entry carries neither an Entra device ID nor a hostname, so Defender cannot match it."
                            .to_owned(),
                    ));
                }
                Preliminary::Unmatched => {
                    let group = classify_roster_device_group(device, &policy);
                    unmatched_devices.push(UnmatchedDevice {
                        device_id: device.id.clone(),
                        name: sanitize_optional(device.hostname.as_deref()),
                        serial_number: sanitize_optional(device.serial_number.as_deref()),
                        entra_device_id: sanitize_optional(device.entra_device_id.as_deref()),
                        platform: device.platform,
                        group,
                    });
                    results.push(roster_only_result(
                        device,
                        None,
                        group,
                        Standing::Unmatched,
                        "Managed device on the workspace roster has no matching machine in Microsoft Defender for Endpoint."
                            .to_owned(),
                    ));
                }
            }
        }

        // Unmatched MDE servers (by server osPlatform) are evaluated directly alongside
        // roster-joined workstations because servers often live outside desktop MDMs.
        for machine in machines {
            if matched_machine_ids.contains(machine.id.as_str()) {
                continue;
            }
            if is_unmatched_mde_server(machine) {
                let group = classify_mde_machine_group(machine, &policy);
                let (standing, reason) =
                    evaluate_mde_standing(machine, settings, inputs.observed_at);
                results.push(machine_result_from_mde(
                    format!("machine:{}", machine.id),
                    None,
                    machine,
                    None,
                    group,
                    standing,
                    reason,
                ));
            } else {
                unmatched_machines.push(UnmatchedMachine {
                    machine_id: machine.id.clone(),
                    computer_dns_name: sanitize_optional(machine.computer_dns_name.as_deref()),
                    aad_device_id: sanitize_optional(machine.aad_device_id.as_deref()),
                    os_platform: sanitize_optional(machine.os_platform.as_deref()),
                    os_version: sanitize_optional(machine.version.as_deref()),
                    onboarding_status: sanitize_enum_status(machine.onboarding_status.as_deref()),
                    health_status: sanitize_enum_status(machine.health_status.as_deref()),
                    last_seen: machine.last_seen,
                    exposure_level: sanitize_optional(machine.exposure_level.as_deref()),
                    device_value: sanitize_optional(machine.device_value.as_deref()),
                    machine_tags: clean_machine_tags(&machine.machine_tags),
                });
            }
        }
    } else {
        // Optional roster join: no device roster is recorded on the workspace, so evaluate all
        // in-scope Defender workstations and servers directly.
        for machine in machines {
            let group = classify_mde_machine_group(machine, &policy);
            let (standing, reason) = match group {
                MachineGroup::OutOfScope => (
                    Standing::OutOfScope,
                    "Mobile, browser-OS, or network appliance platform out of scope for workstation/server EDR telemetry."
                        .to_owned(),
                ),
                MachineGroup::PlatformUnknown => (
                    Standing::PlatformUnknown,
                    "Defender machine omits or reports an unknown osPlatform, so scope is undecided."
                        .to_owned(),
                ),
                MachineGroup::Workstation
                | MachineGroup::ServerInternetFacing
                | MachineGroup::ServerNonInternetFacing
                | MachineGroup::ServerUnsegmented => {
                    evaluate_mde_standing(machine, settings, inputs.observed_at)
                }
            };
            results.push(machine_result_from_mde(
                format!("machine:{}", machine.id),
                None,
                machine,
                None,
                group,
                standing,
                reason,
            ));
        }
    }

    results.sort_by(|a, b| {
        (&a.computer_dns_name, &a.roster_name, &a.record_key).cmp(&(
            &b.computer_dns_name,
            &b.roster_name,
            &b.record_key,
        ))
    });
    unmatched_devices.sort_by(|a, b| {
        (&a.name, &a.serial_number, &a.device_id).cmp(&(&b.name, &b.serial_number, &b.device_id))
    });
    unmatched_machines.sort_by(|a, b| {
        (&a.computer_dns_name, &a.machine_id).cmp(&(&b.computer_dns_name, &b.machine_id))
    });

    let count = |pred: fn(Standing) -> bool| -> u32 {
        results
            .iter()
            .filter(|machine| pred(machine.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let healthy = count(|standing| standing == Standing::Healthy);
    let not_onboarded = count(|standing| standing == Standing::NotOnboarded);
    let unhealthy_sensor = count(|standing| standing == Standing::UnhealthySensor);
    let stale = count(|standing| standing == Standing::Stale);
    let unmatched = count(|standing| standing == Standing::Unmatched);
    let undecided = count(Standing::is_undecided);
    let in_scope = healthy
        .saturating_add(not_onboarded)
        .saturating_add(unhealthy_sensor)
        .saturating_add(stale)
        .saturating_add(unmatched)
        .saturating_add(undecided);

    let workstations = summarize_group(&results, MachineGroup::Workstation);
    let servers_internet_facing = summarize_group(&results, MachineGroup::ServerInternetFacing);
    let servers_non_internet_facing =
        summarize_group(&results, MachineGroup::ServerNonInternetFacing);
    let servers_unsegmented = summarize_group(&results, MachineGroup::ServerUnsegmented);

    let licensing_confirmed = settings.licensing_confirmed();
    let has_non_staleness_failure = not_onboarded > 0 || unhealthy_sensor > 0 || unmatched > 0;
    let mut missing_parameters = Vec::new();
    let outcome = if !licensing_confirmed {
        if settings.effective_staleness_hours().is_none() {
            missing_parameters.push(MAX_LAST_SEEN_STALENESS_HOURS_PARAMETER_NAME.to_owned());
        }
        if settings.confirm_edr_licensing.is_none() {
            missing_parameters.push(CONFIRM_EDR_LICENSING_PARAMETER_NAME.to_owned());
        }
        Outcome::InsufficientEvidence
    } else if has_non_staleness_failure {
        Outcome::Failed
    } else if settings.effective_staleness_hours().is_none() {
        missing_parameters.push(MAX_LAST_SEEN_STALENESS_HOURS_PARAMETER_NAME.to_owned());
        Outcome::InsufficientEvidence
    } else if stale > 0 {
        Outcome::Failed
    } else if undecided > 0 || in_scope == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let mut coverage = Coverage::complete();
    if outcome == Outcome::InsufficientEvidence && !missing_parameters.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }

    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        observed_at: inputs.observed_at,
        roster_source,
        roster_as_of,
        roster_joined,
        licensing_confirmed,
        server_tags_configured: policy.configured(),
        in_scope,
        healthy,
        not_onboarded,
        unhealthy_sensor,
        stale,
        unmatched,
        undecided,
        workstations,
        servers_internet_facing,
        servers_non_internet_facing,
        servers_unsegmented,
        machines: results,
        unmatched_devices,
        unmatched_machines,
    }
}

/// Stored receipt of one Defender telemetry and EDR coverage run, holding full inputs and
/// assessment for deterministic offline replay.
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

    /// Replays the receipt offline only when `rule_version` matches a version known to this
    /// release.
    pub fn replay_versioned(&self, settings: &Settings) -> Option<Assessment> {
        (self.rule_version == RULE_VERSION).then(|| self.replay(settings))
    }
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|parameter| match parameter.as_str() {
            MAX_LAST_SEEN_STALENESS_HOURS_PARAMETER_NAME => Some(MAX_LAST_SEEN_STALENESS_HOURS.key),
            CONFIRM_EDR_LICENSING_PARAMETER_NAME => Some(CONFIRM_EDR_LICENSING.key),
            INTERNET_FACING_SERVER_TAGS_PARAMETER_NAME => Some(INTERNET_FACING_SERVER_TAGS.key),
            NON_INTERNET_FACING_SERVER_TAGS_PARAMETER_NAME => {
                Some(NON_INTERNET_FACING_SERVER_TAGS.key)
            }
            _ => None,
        })
        .collect()
}

fn summary_detail(inputs: &Inputs, assessment: &Assessment) -> String {
    if let Some(error) = inputs.machines_error {
        let message = match error {
            SourceError::Authentication => {
                "Microsoft Defender for Endpoint token acquisition failed because the app registration credentials were unreadable, not an RSA key, or refused by Entra ID."
            }
            SourceError::ConsentMissing => {
                "Microsoft Entra ID refused token issuance because admin consent is missing for application permission Machine.Read.All."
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
                "GET /api/machines returned HTTP 404 (no machines reported within the tenant retention period); treated as an empty listing and insufficient evidence, never a pass."
            }
            SourceError::OutOfLicence => {
                "Microsoft Defender for Endpoint reported missing licensing for the tenant; telemetry and EDR coverage is undecided."
            }
            SourceError::EndpointNotFound => {
                "Microsoft Defender for Endpoint machines endpoint returned HTTP 404; telemetry and EDR coverage is undecided."
            }
            SourceError::RateLimited => {
                "Microsoft Defender for Endpoint throttled requests (HTTP 429) beyond the retry budget."
            }
            SourceError::PaginationGap => {
                "Microsoft Defender for Endpoint machine listing stopped mid-pagination or returned an invalid @odata.nextLink."
            }
            SourceError::Unavailable => {
                "Microsoft Defender for Endpoint or the Entra token endpoint was unavailable."
            }
            SourceError::InvalidResponse => {
                "Microsoft Defender for Endpoint returned an unreadable machines response."
            }
            SourceError::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
            }
        };
        return message.to_owned();
    }
    if let Some(recorded) = &inputs.roster
        && !recorded.roster.complete
    {
        let all = recorded.source_label();
        return match recorded.incomplete_source_label() {
            Some(incomplete) if incomplete != all => format!(
                "The latest device roster from {incomplete} is incomplete (active device connectors: {all}), so workstation and server EDR telemetry coverage is undecided."
            ),
            Some(incomplete) => format!(
                "The latest device roster from {incomplete} is incomplete, so workstation and server EDR telemetry coverage is undecided."
            ),
            None => format!(
                "The latest device roster from {all} is incomplete, so workstation and server EDR telemetry coverage is undecided."
            ),
        };
    }
    format!(
        "{} of {} in-scope machines are Onboarded with Active sensor health and fresh lastSeen (workstations ISM-0109: {}/{}; internet-facing servers ISM-1906: {}/{}; non-internet-facing servers ISM-1907: {}/{}; unsegmented servers: {}/{}); {} not onboarded, {} unhealthy sensor, {} stale, {} unmatched, {} undecided.",
        assessment.healthy,
        assessment.in_scope,
        assessment.workstations.healthy,
        assessment.workstations.in_scope,
        assessment.servers_internet_facing.healthy,
        assessment.servers_internet_facing.in_scope,
        assessment.servers_non_internet_facing.healthy,
        assessment.servers_non_internet_facing.in_scope,
        assessment.servers_unsegmented.healthy,
        assessment.servers_unsegmented.in_scope,
        assessment.not_onboarded,
        assessment.unhealthy_sensor,
        assessment.stale,
        assessment.unmatched,
        assessment.undecided,
    )
}

fn machine_observation(machine: &MachineResult, observed_at: DateTime<Utc>) -> Observation {
    let label = machine
        .computer_dns_name
        .as_deref()
        .or(machine.roster_name.as_deref())
        .or(machine.machine_id.as_deref())
        .or(machine.roster_device_id.as_deref())
        .filter(|value| !value.is_empty())
        .unwrap_or("Unnamed machine");
    let matched_by = match machine.matched_by {
        Some(MatchedBy::EntraDeviceId) => "aadDeviceId",
        Some(MatchedBy::Hostname) => "computerDnsName",
        None if machine.roster_device_id.is_some() => "none",
        None => "mde_direct",
    };
    let tags = if machine.machine_tags.is_empty() {
        "none".to_owned()
    } else {
        machine.machine_tags.join(", ")
    };
    Observation {
        key: format!("machine-{}", machine.record_key),
        label: format!("Machine {label}"),
        detail: format!(
            "Group {}; id {}; computerDnsName {}; aadDeviceId {}; osPlatform {}; osVersion {}; onboardingStatus {}; healthStatus {}; lastSeen {}; exposureLevel {}; deviceValue {}; machineTags [{}]; matchedBy {matched_by}. {}",
            machine.group.label(),
            machine.machine_id.as_deref().unwrap_or("none"),
            machine.computer_dns_name.as_deref().unwrap_or("none"),
            machine.aad_device_id.as_deref().unwrap_or("none"),
            machine.os_platform.as_deref().unwrap_or("unknown"),
            machine.os_version.as_deref().unwrap_or("unknown"),
            machine.onboarding_status.as_deref().unwrap_or("unknown"),
            machine.health_status.as_deref().unwrap_or("unknown"),
            when(machine.last_seen),
            machine.exposure_level.as_deref().unwrap_or("unknown"),
            machine.device_value.as_deref().unwrap_or("unknown"),
            tags,
            machine.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, and `.with_blocking_settings(...)` on EVERY run and trimming
/// per-machine observations via binary search so the portable export stays within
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
    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Defender telemetry and EDR coverage".to_owned(),
        detail: summary_detail(inputs, assessment),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let roster_note = if let Some(source) = &assessment.roster_source {
        if assessment.roster_joined {
            format!(
                "Joined managed computers from workspace device roster ({source}, as of {}) alongside Defender server records.",
                when(assessment.roster_as_of)
            )
        } else {
            format!("Workspace device roster ({source}) was incomplete.")
        }
    } else {
        "No device connector has recorded a device roster for this workspace; evaluated Defender for Endpoint workstations and servers directly (unmanaged endpoints absent from Defender cannot be detected without a connected device roster)."
            .to_owned()
    };
    let server_tag_note = if assessment.server_tags_configured {
        "Server exposure tags are configured to segment servers into internet-facing (ISM-1906) and non-internet-facing (ISM-1907)."
    } else {
        "No server exposure machineTags are configured; servers are evaluated in the unsegmented group rather than split between ISM-1906 and ISM-1907."
    };
    facts.push(Observation {
        key: "scope-and-caveats".to_owned(),
        label: "Scope and licensing caveats".to_owned(),
        detail: format!("{roster_note} {server_tag_note} {TELEMETRY_CAVEAT}"),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    });

    let unique_permissions: BTreeSet<&str> = inputs
        .missing_permissions
        .iter()
        .map(String::as_str)
        .filter(|permission| !permission.is_empty())
        .collect();
    for permission in unique_permissions {
        let detail = if inputs.machines_error == Some(SourceError::WrongAudience) {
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
        let detail = match parameter.as_str() {
            MAX_LAST_SEEN_STALENESS_HOURS_PARAMETER_NAME => format!(
                "{} Microsoft Defender for Endpoint sends full device reports roughly every 24 hours; ISM-0109, ISM-1906, and ISM-1907 state no fixed number.",
                test_settings::missing_setting_detail(&MAX_LAST_SEEN_STALENESS_HOURS)
            ),
            CONFIRM_EDR_LICENSING_PARAMETER_NAME => format!(
                "{} Confirm true once MDE Plan 2 (workstations) and Defender for Servers Plan 1 or 2 (servers) licensing is active.",
                test_settings::missing_setting_detail(&CONFIRM_EDR_LICENSING)
            ),
            _ => format!(
                "The operator parameter {parameter} is not set on this test's Settings page."
            ),
        };
        facts.push(Observation {
            key: format!("parameter-{parameter}"),
            label: "Parameter not set".to_owned(),
            detail,
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let roster_incomplete = inputs
        .roster
        .as_ref()
        .is_some_and(|recorded| !recorded.roster.complete);
    let licensing_explicitly_false =
        test_settings::parse_bool_setting(test_settings, CONFIRM_EDR_LICENSING.key) == Some(false);
    if inputs.machines_error.is_none()
        && !roster_incomplete
        && !assessment.licensing_confirmed
        && (licensing_explicitly_false
            || !assessment
                .missing_parameters
                .iter()
                .any(|param| param == CONFIRM_EDR_LICENSING_PARAMETER_NAME))
    {
        facts.push(Observation {
            key: "licensing-unconfirmed".to_owned(),
            label: "EDR licensing unconfirmed".to_owned(),
            detail: "Confirm MDE Plan 2 / Defender for Servers EDR licensing (confirm_edr_licensing) is set to false. Telemetry and automated behavioural detection coverage cannot pass until MDE Plan 2 (workstations) and Defender for Servers Plan 1 or 2 (servers) licensing is confirmed."
                .to_owned(),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    if inputs.machines_error.is_none()
        && assessment.roster_joined
        && !assessment.unmatched_machines.is_empty()
    {
        facts.push(Observation {
            key: "unmatched-machines".to_owned(),
            label: "Unmatched non-server Defender machines".to_owned(),
            detail: format!(
                "{} non-server Defender machine(s) did not uniquely match a managed device on the device roster; the run's receipt lists each of them.",
                assessment.unmatched_machines.len()
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let judged = serde_json::to_value(JudgedInputs::of(inputs, assessment)).unwrap_or_default();
    let mut listed: Vec<&MachineResult> = assessment
        .machines
        .iter()
        .filter(|machine| machine.standing != Standing::OutOfScope)
        .collect();
    listed.sort_by_key(|machine| match machine.standing {
        Standing::Unmatched
        | Standing::NotOnboarded
        | Standing::UnhealthySensor
        | Standing::Stale => 0,
        Standing::OnboardingUnknown
        | Standing::HealthUnknown
        | Standing::LastSeenUnknown
        | Standing::Ambiguous
        | Standing::NoMatchKey
        | Standing::PlatformUnknown
        | Standing::AwaitingSettings => 1,
        Standing::Healthy => 2,
        Standing::OutOfScope => 3,
    });

    let target = Target {
        id: tenant_id.to_owned(),
        name: format!("Microsoft Defender for Endpoint ({tenant_id})"),
    };
    let description = format!(
        "Microsoft Defender for Endpoint telemetry and active EDR sensor coverage across {} in-scope workstations and servers.",
        assessment.in_scope
    );
    let requested_scope = if inputs.roster.is_some() {
        vec!["device_roster".to_owned(), "machines".to_owned()]
    } else {
        vec!["machines".to_owned()]
    };
    let coverage = rebuilt_coverage_parts(assessment.coverage, &assessment.coverage_reasons);
    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);

    fit_check_result(workspace, listed.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|machine| machine_observation(machine, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "machines-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more machines are counted above and not listed here; the run's receipt holds each of them.",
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
    })
}

#[cfg(test)]
mod tests {
    use chrono::{Duration as ChronoDuration, TimeZone};
    use open_compliance_google_workspace::portable::{MAX_BYTES, digest};

    use super::*;
    use crate::{
        connector_contract::{Provider, portable},
        device_roster::Roster,
        test_settings::TestParameterValue,
    };

    const WORKSPACE: &str = "northwind";
    const TENANT_ID: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap()
    }

    fn active_machine(id: &str, dns: &str, os_platform: &str, hours_ago: i64) -> Machine {
        Machine {
            id: id.to_owned(),
            computer_dns_name: Some(dns.to_owned()),
            aad_device_id: None,
            os_platform: Some(os_platform.to_owned()),
            version: Some("24H2".to_owned()),
            onboarding_status: Some("Onboarded".to_owned()),
            health_status: Some("Active".to_owned()),
            last_seen: Some(now() - ChronoDuration::hours(hours_ago)),
            exposure_level: Some("Low".to_owned()),
            device_value: Some("Normal".to_owned()),
            machine_tags: Vec::new(),
        }
    }

    fn roster_device(
        id: &str,
        hostname: Option<&str>,
        serial: Option<&str>,
        entra_id: Option<&str>,
        platform: Platform,
        source_platform: Option<&str>,
    ) -> Device {
        Device {
            id: id.to_owned(),
            serial_number: serial.map(str::to_owned),
            hostname: hostname.map(str::to_owned),
            entra_device_id: entra_id.map(str::to_owned),
            platform,
            source_platform: source_platform.map(str::to_owned),
        }
    }

    fn complete_roster(devices: Vec<Device>) -> Recorded {
        Recorded::single(
            Provider::Intune,
            Roster {
                as_of: now() - ChronoDuration::hours(1),
                complete: true,
                devices,
            },
        )
    }

    fn configured_test_settings(
        staleness_hours: Option<u32>,
        confirm_licensing: Option<bool>,
        internet_facing_tags: Option<&[&str]>,
        non_internet_facing_tags: Option<&[&str]>,
    ) -> TestSettings {
        let mut ts = TestSettings::defaults(PARAMETERS.parameters);
        if let Some(hours) = staleness_hours {
            ts = ts.with_for(
                PARAMETERS.parameters,
                MAX_LAST_SEEN_STALENESS_HOURS.key,
                TestParameterValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        if let Some(confirm) = confirm_licensing {
            ts = ts.with_for(
                PARAMETERS.parameters,
                CONFIRM_EDR_LICENSING.key,
                TestParameterValue::Label {
                    label: if confirm { "true" } else { "false" }.to_owned(),
                },
            );
        }
        if let Some(tags) = internet_facing_tags {
            ts = ts.with_for(
                PARAMETERS.parameters,
                INTERNET_FACING_SERVER_TAGS.key,
                TestParameterValue::Names {
                    names: tags.iter().map(|t| (*t).to_owned()).collect(),
                },
            );
        }
        if let Some(tags) = non_internet_facing_tags {
            ts = ts.with_for(
                PARAMETERS.parameters,
                NON_INTERNET_FACING_SERVER_TAGS.key,
                TestParameterValue::Names {
                    names: tags.iter().map(|t| (*t).to_owned()).collect(),
                },
            );
        }
        ts
    }

    fn verify_portable(check: &CheckResult) -> portable::Verification {
        let bundle = portable::export(WORKSPACE, check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(
            bytes.len() <= MAX_BYTES,
            "portable export {} bytes exceeded 64 KiB",
            bytes.len()
        );
        let expected = digest(&bytes);
        portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap()
    }

    #[test]
    fn server_tags_never_promote_workstations_or_out_of_scope_devices() {
        let observed = now();
        let test_settings = configured_test_settings(
            Some(24),
            Some(true),
            Some(&["internet-facing"]),
            Some(&["internal"]),
        );
        let settings = Settings::from_test_settings(&test_settings).unwrap();

        // 1. No-roster mode: tagged Windows11 workstation stays Workstation (ISM-0109), tagged
        //    iOS/NetworkDevice stays OutOfScope (never falsely failing on Unsupported), and tagged
        //    server classifies as ServerNonInternetFacing.
        let mut ws = active_machine("mde-ws-tagged", "ws-tagged.corp.example", "Windows11", 2);
        ws.machine_tags = vec!["internal".to_owned()];

        let mut ios = active_machine("mde-ios-tagged", "ios-01.corp.example", "iOS", 2);
        ios.onboarding_status = Some("Unsupported".to_owned());
        ios.machine_tags = vec!["internal".to_owned()];

        let mut switch = active_machine("mde-net-tagged", "sw-01.corp.example", "NetworkDevice", 2);
        switch.onboarding_status = Some("CanBeOnboarded".to_owned());
        switch.machine_tags = vec!["internet-facing".to_owned()];

        let mut srv = active_machine(
            "mde-srv-tagged",
            "srv-01.corp.example",
            "WindowsServer2022",
            2,
        );
        srv.machine_tags = vec!["internal".to_owned()];

        let no_roster_inputs = Inputs {
            observed_at: observed,
            roster: None,
            machines: vec![ws.clone(), ios.clone(), switch.clone(), srv.clone()],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let no_roster_assessment = assess(&no_roster_inputs, &settings);
        assert_eq!(no_roster_assessment.outcome, Outcome::Passed);
        assert_eq!(no_roster_assessment.in_scope, 2);
        assert_eq!(no_roster_assessment.workstations.healthy, 1);
        assert_eq!(no_roster_assessment.servers_non_internet_facing.healthy, 1);
        assert_eq!(no_roster_assessment.servers_internet_facing.in_scope, 0);
        let no_roster_check = result(
            WORKSPACE,
            TENANT_ID,
            &no_roster_inputs,
            &no_roster_assessment,
            &test_settings,
            observed,
        );
        assert_eq!(
            verify_portable(&no_roster_check).outcome,
            ContractOutcome::Passed
        );

        // Unknown osPlatform with server tag stays PlatformUnknown -> InsufficientEvidence.
        let mut unknown_os = active_machine("mde-unk-tagged", "unk-01.corp.example", "Unknown", 2);
        unknown_os.machine_tags = vec!["internet-facing".to_owned()];
        let unknown_inputs = Inputs {
            observed_at: observed,
            roster: None,
            machines: vec![unknown_os],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let unknown_assessment = assess(&unknown_inputs, &settings);
        assert_eq!(unknown_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            unknown_assessment.machines[0].group,
            MachineGroup::PlatformUnknown
        );
        assert_eq!(
            unknown_assessment.machines[0].standing,
            Standing::PlatformUnknown
        );

        // 2. Roster mode: matched workstation tagged "internal" stays Workstation; unmatched
        //    tagged NetworkDevice and retired tagged Windows11 go to unmatched_machines rather
        //    than falsely failing as unmatched MDE servers.
        let mut retired_ws = active_machine(
            "mde-retired-ws",
            "retired-ws.corp.example",
            "Windows11",
            100,
        );
        retired_ws.onboarding_status = Some("CanBeOnboarded".to_owned());
        retired_ws.machine_tags = vec!["internal".to_owned()];

        let roster_inputs = Inputs {
            observed_at: observed,
            roster: Some(complete_roster(vec![roster_device(
                "dev-ws-tagged",
                Some("ws-tagged.corp.example"),
                Some("SN-WS-1"),
                None,
                Platform::Windows,
                Some("Windows11"),
            )])),
            machines: vec![ws, ios, switch, retired_ws, srv],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let roster_assessment = assess(&roster_inputs, &settings);
        assert_eq!(roster_assessment.outcome, Outcome::Passed);
        assert_eq!(roster_assessment.in_scope, 2);
        assert_eq!(roster_assessment.workstations.healthy, 1);
        assert_eq!(roster_assessment.servers_non_internet_facing.healthy, 1);
        assert_eq!(roster_assessment.unmatched_machines.len(), 3);
        let roster_check = result(
            WORKSPACE,
            TENANT_ID,
            &roster_inputs,
            &roster_assessment,
            &test_settings,
            observed,
        );
        assert_eq!(
            verify_portable(&roster_check).outcome,
            ContractOutcome::Passed
        );
    }

    #[test]
    fn control_char_health_status_never_sanitizes_to_active() {
        let observed = now();
        let configured = configured_test_settings(Some(24), Some(true), None, None);
        let settings = Settings::from_test_settings(&configured).unwrap();

        // 1. Fresh machine with "Active\u{0000}" evaluates as HealthUnknown and preserves '?'
        //    contamination in MachineResult (never sanitizing to "Active").
        let mut dirty_fresh = active_machine("mde-nul-1", "ws-nul-1.corp.example", "Windows11", 2);
        dirty_fresh.health_status = Some("Active\u{0000}".to_owned());
        let fresh_inputs = Inputs {
            observed_at: observed,
            roster: None,
            machines: vec![dirty_fresh],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let fresh_assessment = assess(&fresh_inputs, &settings);
        assert_eq!(fresh_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            fresh_assessment.machines[0].standing,
            Standing::HealthUnknown
        );
        assert_eq!(
            fresh_assessment.machines[0].health_status.as_deref(),
            Some("Active?")
        );
        let fresh_judged = JudgedInputs::of(&fresh_inputs, &fresh_assessment);
        assert_eq!(fresh_judged.active_with_last_seen, 0);
        assert_eq!(fresh_judged.health_unknown_with_last_seen, 1);
        let fresh_check = result(
            WORKSPACE,
            TENANT_ID,
            &fresh_inputs,
            &fresh_assessment,
            &configured,
            observed,
        );
        assert_eq!(
            verify_portable(&fresh_check).outcome,
            ContractOutcome::InsufficientEvidence
        );

        // 2. Stale machine with "Active\u{0000}" buckets under health_unknown_with_last_seen
        //    (never active_with_last_seen), so widening the staleness window replays to
        //    InsufficientEvidence instead of falsely passing.
        let mut dirty_stale = active_machine("mde-nul-2", "ws-nul-2.corp.example", "Windows11", 48);
        dirty_stale.health_status = Some("Active\u{0000}".to_owned());
        let stale_inputs = Inputs {
            observed_at: observed,
            roster: None,
            machines: vec![dirty_stale],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let stale_assessment = assess(&stale_inputs, &settings);
        assert_eq!(stale_assessment.outcome, Outcome::Failed);
        assert_eq!(stale_assessment.machines[0].standing, Standing::Stale);
        assert_eq!(
            stale_assessment.machines[0].health_status.as_deref(),
            Some("Active?")
        );
        let stale_judged = JudgedInputs::of(&stale_inputs, &stale_assessment);
        assert_eq!(stale_judged.active_with_last_seen, 0);
        assert_eq!(stale_judged.health_unknown_with_last_seen, 1);
        let wider = Settings {
            max_last_seen_staleness_hours: Some(72),
            ..settings.clone()
        };
        assert_eq!(
            stale_judged.outcome(&wider, observed),
            Some(ContractOutcome::InsufficientEvidence)
        );

        // 3. Control-char-contaminated onboardingStatus ("Onboarded\u{0000}") fails closed too.
        let mut dirty_onb = active_machine("mde-nul-3", "ws-nul-3.corp.example", "Windows11", 2);
        dirty_onb.onboarding_status = Some("Onboarded\u{0000}".to_owned());
        let onb_inputs = Inputs {
            observed_at: observed,
            roster: None,
            machines: vec![dirty_onb],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let onb_assessment = assess(&onb_inputs, &settings);
        assert_eq!(onb_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            onb_assessment.machines[0].standing,
            Standing::OnboardingUnknown
        );
        assert_eq!(
            onb_assessment.machines[0].onboarding_status.as_deref(),
            Some("Onboarded?")
        );
    }
}
