//! Pure evaluation rules, catalog metadata, test settings, portable replay judge, and offline
//! receipt for Microsoft Defender for Endpoint vulnerability scanning and database freshness
//! (`microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness@1`, IAN-522).
//!
//! Verifies both active endpoint vulnerability scanning across onboarded MDE machines
//! (`GET https://api.security.microsoft.com/api/machines` and
//! `GET https://api.security.microsoft.com/api/machines/SoftwareVulnerabilitiesByMachine`) and
//! Microsoft Defender Vulnerability Management (MDVM) vulnerability database currency
//! (`GET https://api.security.microsoft.com/api/vulnerabilities?$filter=updatedOn ge <cutoff>&$top=10`,
//! plus optional Microsoft Graph `runHuntingQuery` on `DeviceTvmSoftwareVulnerabilitiesKB`
//! `LastModifiedTime`), providing partial automated evidence for Australian ISM `ISM-1808`
//! (ML1–ML3), SOC 2 `CC7.1`, ISO/IEC 27001 `A.8.8`, NIS2 `CIR-6.10.1`, and DORA
//! `RTS-1774-ART-10` / `RTS-1774-ART-34`.
//!
//! Sources (read 2026-12-07):
//! - Australian ISM catalog (`ISM-1808`, `ISM-1698`, `ISM-1700`, `ISM-1701`, `ISM-1702`):
//!   <https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/v2026.09.4/ISM_catalog.json>
//! - List vulnerabilities (`GET /api/vulnerabilities`, max `$top` 8,000, `$filter` on `updatedOn`,
//!   `$orderby` not documented):
//!   <https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities>
//! - Vulnerability resource (`id`, `publishedOn`, `updatedOn`):
//!   <https://learn.microsoft.com/en-us/defender-endpoint/api/vulnerability>
//! - Export software vulnerabilities assessment per device (`SoftwareVulnerabilitiesByMachine`,
//!   `pageSize` default 50,000 / max 200,000, `@odata.nextLink`, do not set `$top`, 30/min &
//!   1,000/hr):
//!   <https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities>
//! - Advanced Hunting `DeviceTvmSoftwareVulnerabilitiesKB` (`LastModifiedTime`):
//!   <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilitieskb-table>
//! - Microsoft Defender Vulnerability Management capabilities and licensing:
//!   <https://learn.microsoft.com/en-us/defender-vulnerability-management/defender-vulnerability-management-capabilities>
//! - Internet-facing device automatic `"internet-facing"` tag:
//!   <https://learn.microsoft.com/en-us/defender-endpoint/internet-facing-devices>

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, MACHINE_READ_ALL_PERMISSION, Machine, Outcome, PROVIDER, SOURCE,
    SoftwareVulnerabilitiesSummary, SourceError, THREAT_HUNTING_READ_ALL_PERMISSION,
    VULNERABILITY_READ_ALL_PERMISSION, VulnerabilityEntry, coverage_reason, fit_check_result,
    is_future_timestamp, rebuilt_coverage_parts, sanitize_text, when,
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
        RuleParameters, Settings as TestSettings, Sourced,
    },
};

/// Narrowest WindowsDefenderATP application permissions required by this check (strictly read-only).
pub const PERMISSIONS: [&str; 2] = [
    MACHINE_READ_ALL_PERMISSION,
    VULNERABILITY_READ_ALL_PERMISSION,
];

/// Current rule version recorded on checks and receipts.
pub const RULE_VERSION: &str =
    "microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness@1";

/// Australian ISM OSCAL catalog reference cited for sourced scan cadence defaults.
pub const ISM_CATALOG_URL: &str = "https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/v2026.09.4/ISM_catalog.json";
/// Source label for the daily (24-hour) internet-facing vulnerability scanning cadence.
pub const ISM_DAILY_SCAN_SOURCE: &str =
    "Australian Signals Directorate Information Security Manual (ISM-1698, ISM-1701)";
/// Source label for the fortnightly (14-day) internal vulnerability scanning cadence.
pub const ISM_FORTNIGHTLY_SCAN_SOURCE: &str =
    "Australian Signals Directorate Information Security Manual (ISM-1700, ISM-1702)";

/// Default maximum scan age in whole hours for internet-facing onboarded machines (ISM-1698 /
/// ISM-1701 daily scanning cadence; matches `DAILY_SCAN_INTERVAL_HOURS = 24` on main).
pub const DEFAULT_INTERNET_FACING_MAX_SCAN_HOURS: u32 = 24;
/// Default maximum scan age in whole days for internal onboarded machines (ISM-1700 / ISM-1702
/// fortnightly scanning cadence; matches `FORTNIGHTLY_SCAN_INTERVAL_DAYS = 14` on main).
pub const DEFAULT_INTERNAL_MAX_SCAN_DAYS: u16 = 14;
/// Maximum number of recently updated CVE entries recorded as evidence (matching `$top=10` on
/// `GET /api/vulnerabilities?$filter=updatedOn ge <cutoff>&$top=10`).
pub const MAX_RECORDED_VULNERABILITIES: usize = 10;

/// Research parameter names reported in observations and `missing_parameters`.
pub const MAX_DB_AGE_DAYS_PARAMETER_NAME: &str = "maxDbAgeDays";
pub const INTERNET_FACING_MAX_SCAN_HOURS_PARAMETER_NAME: &str = "internetFacingMaxScanHours";
pub const INTERNAL_MAX_SCAN_DAYS_PARAMETER_NAME: &str = "internalMaxScanDays";

const SECONDS_PER_HOUR: u128 = 3_600;
const SECONDS_PER_DAY: u128 = 86_400;
const INTERNET_FACING_TAG: &str = "internet-facing";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness",
    version: RULE_VERSION,
    provider: PROVIDER,
    permissions: &PERMISSIONS,
    check_prefix: "microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness",
    record_addressed: true,
    title: "Defender vulnerability scanning is active and its vulnerability database is up to date",
    statement: "Onboarded Microsoft Defender for Endpoint machines must report Active sensor health within the configured internet-facing and internal scanning cadences, per-machine software vulnerability assessment export must succeed, and the Microsoft Defender Vulnerability Management vulnerability database must record updates within the configured freshness window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Onboarded Microsoft Defender for Endpoint machines, per-machine software vulnerability assessment export, and the Microsoft Defender Vulnerability Management vulnerability database for one tenant. Partial coverage: covers MDE-onboarded endpoints (and configured authenticated SNMP targets); non-MDE servers, network devices, and external perimeter scans require a dedicated scanner (Tenable, Qualys, Rapid7, or Greenbone/OpenVAS).",
    how_to_fix: "Repair or re-onboard any stale or unhealthy Defender machines (Inactive, ImpairedCommunication, NoSensorData, or NoSensorDataImpairedCommunication), confirm Microsoft Defender for Endpoint Plan 2 or Microsoft Defender Vulnerability Management (Standalone or Add-on) licensing, and verify vulnerability database updates in Microsoft Defender Vulnerability Management. When evidence is insufficient, grant the Entra app registration only the read-only WindowsDefenderATP application permissions Machine.Read.All and Vulnerability.Read.All (plus optional Microsoft Graph ThreatHunting.Read.All for DeviceTvmSoftwareVulnerabilitiesKB LastModifiedTime) with admin consent, authenticate Defender reads with scope https://api.securitycenter.microsoft.com/.default, ensure at least one endpoint is onboarded, and configure Vulnerability database freshness window (max_db_age_days) in this test's Settings section. Write permissions are never requested.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads onboarded machines from GET https://api.security.microsoft.com/api/machines, verifies per-machine vulnerability assessment export via GET https://api.security.microsoft.com/api/machines/SoftwareVulnerabilitiesByMachine (paged with pageSize up to 200,000 and @odata.nextLink without $top), and checks MDVM vulnerability database currency via GET https://api.security.microsoft.com/api/vulnerabilities?$filter=updatedOn ge <cutoff>&$top=10 (plus optional Microsoft Graph runHuntingQuery on DeviceTvmSoftwareVulnerabilitiesKB LastModifiedTime). Requires MDE Plan 2 or Microsoft Defender Vulnerability Management (Standalone or Add-on). Partial coverage: covers MDE-onboarded endpoints (and configured authenticated SNMP targets); non-MDE servers, network devices, and external perimeter scans require a dedicated scanner (Tenable, Qualys, Rapid7, or Greenbone/OpenVAS).",
        passes_when: "At least one onboarded machine is present, zero machines carry missing/unrecognized/InsufficientInfo onboardingStatus, every onboarded machine reports healthStatus Active with non-future lastSeen within internetFacingMaxScanHours (for internet-facing tagged machines) or internalMaxScanDays (for internal machines), SoftwareVulnerabilitiesByMachine completes without truncation, maxDbAgeDays is configured, and at least one CVE entry (or optional DeviceTvmSoftwareVulnerabilitiesKB LastModifiedTime) reports a non-future update timestamp within maxDbAgeDays.",
        fails_when: "Any onboarded machine reports an unhealthy healthStatus (Inactive, ImpairedCommunication, NoSensorData, or NoSensorDataImpairedCommunication) or lastSeen older than its configured scan cadence, or GET /api/vulnerabilities?$filter=updatedOn ge <cutoff>&$top=10 returns zero entries within maxDbAgeDays (with no fresher DeviceTvmSoftwareVulnerabilitiesKB LastModifiedTime).",
        insufficient_when: "Machine.Read.All or Vulnerability.Read.All (or admin consent) is missing, the tenant lacks MDE Plan 2 or MDVM licensing, any required API fails, throttles (HTTP 429) beyond the retry budget, or stops mid-pagination (truncated @odata.nextLink), zero machines are onboarded, any machine reports missing/unrecognized/InsufficientInfo onboardingStatus, an onboarded machine has unknown healthStatus or missing/future lastSeen, any returned /api/vulnerabilities entry omits or has an unparseable/future updatedOn (or future KB LastModifiedTime) with no failing machine, or maxDbAgeDays is unset (or a replayed query window is narrower than maxDbAgeDays).",
    }],
};

/// Maximum whole days since the newest MDVM CVE database update (`updatedOn` / `LastModifiedTime`).
/// Unset by default because `ISM-1808` requires an up-to-date vulnerability database without
/// fixing a single universal day count.
pub const MAX_DB_AGE_DAYS: Parameter = Parameter {
    key: "max_db_age_days",
    label: "Vulnerability database freshness window (days)",
    description: "Maximum whole days since the newest Microsoft Defender Vulnerability Management vulnerability database update (updatedOn or DeviceTvmSoftwareVulnerabilitiesKB LastModifiedTime).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "Positive whole number of days (for example 7 or 14)",
    ignore_case: false,
};

/// Maximum whole hours since `lastSeen` for an internet-facing onboarded Defender machine.
pub const INTERNET_FACING_MAX_SCAN_HOURS: Parameter = Parameter {
    key: "internet_facing_max_scan_hours",
    label: "Internet-facing scan window (hours)",
    description: "Maximum whole hours since lastSeen for an internet-facing onboarded Defender machine to count as actively scanned.",
    kind: Kind::Label,
    default: Some(Sourced {
        value: Fixed::Hours(DEFAULT_INTERNET_FACING_MAX_SCAN_HOURS),
        source: ISM_DAILY_SCAN_SOURCE,
        version: ISM_CATALOG_URL,
    }),
    valid_name: test_settings::valid_positive_hours,
    name_hint: "Positive whole number of hours (default 24)",
    ignore_case: false,
};

/// Maximum whole days since `lastSeen` for an internal onboarded Defender machine.
pub const INTERNAL_MAX_SCAN_DAYS: Parameter = Parameter {
    key: "internal_max_scan_days",
    label: "Internal endpoint scan window (days)",
    description: "Maximum whole days since lastSeen for an internal onboarded Defender machine to count as actively scanned.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_INTERNAL_MAX_SCAN_DAYS),
        source: ISM_FORTNIGHTLY_SCAN_SOURCE,
        version: ISM_CATALOG_URL,
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "Positive whole number of days (default 14)",
    ignore_case: false,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_DB_AGE_DAYS,
        INTERNET_FACING_MAX_SCAN_HOURS,
        INTERNAL_MAX_SCAN_DAYS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_DB_AGE_DAYS.key,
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
        key: INTERNET_FACING_MAX_SCAN_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: INTERNAL_MAX_SCAN_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(test_settings::MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_vuln_freshness,
};

/// Effective settings for one evaluation of vulnerability scanner and DB freshness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// Maximum whole days since the newest vulnerability DB update (`None` while unset).
    pub max_db_age_days: Option<u16>,
    /// Maximum whole hours since `lastSeen` for internet-facing onboarded machines.
    pub internet_facing_max_scan_hours: u32,
    /// Maximum whole days since `lastSeen` for internal onboarded machines.
    pub internal_max_scan_days: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_db_age_days: None,
            internet_facing_max_scan_hours: DEFAULT_INTERNET_FACING_MAX_SCAN_HOURS,
            internal_max_scan_days: DEFAULT_INTERNAL_MAX_SCAN_DAYS,
        }
    }
}

impl Settings {
    /// Extracts typed rule settings from resolved [`TestSettings`], returning `None` when settings
    /// do not conform to [`PARAMETERS`] (including wrong labels or invalid/unnormalized values).
    pub fn from_test_settings(settings: &TestSettings) -> Option<Self> {
        if !settings.conforms(PARAMETERS.parameters) {
            return None;
        }
        let max_db_age_days = settings.days(MAX_DB_AGE_DAYS.key);
        let internet_facing_max_scan_hours =
            test_settings::parse_hours_setting(settings, INTERNET_FACING_MAX_SCAN_HOURS.key)?;
        let internal_max_scan_days = settings.days(INTERNAL_MAX_SCAN_DAYS.key)?;
        if internet_facing_max_scan_hours == 0
            || internal_max_scan_days == 0
            || max_db_age_days == Some(0)
        {
            return None;
        }
        Some(Self {
            max_db_age_days,
            internet_facing_max_scan_hours,
            internal_max_scan_days,
        })
    }

    fn valid(&self) -> bool {
        self.internet_facing_max_scan_hours >= 1
            && self.internal_max_scan_days >= 1
            && self.max_db_age_days != Some(0)
    }
}

/// Returns the configured vulnerability database freshness window in days for the collector, or
/// `None` while unset or non-conforming (in which case the collector skips the filtered
/// `GET /api/vulnerabilities` query rather than inventing a cutoff).
pub fn max_db_age_days(settings: &TestSettings) -> Option<u16> {
    Settings::from_test_settings(settings)?.max_db_age_days
}

/// Full offline inputs captured for one vulnerability scanner and database freshness run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub machines: Vec<Machine>,
    #[serde(default)]
    pub machines_error: Option<SourceError>,
    #[serde(default)]
    pub software_vulnerabilities: Option<SoftwareVulnerabilitiesSummary>,
    #[serde(default)]
    pub software_vulnerabilities_error: Option<SourceError>,
    #[serde(default)]
    pub vulnerabilities_queried_since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub vulnerabilities: Vec<VulnerabilityEntry>,
    #[serde(default)]
    pub vulnerabilities_error: Option<SourceError>,
    #[serde(default)]
    pub kb_last_modified: Option<DateTime<Utc>>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
}

/// Exposure tier determining the scan cadence window for an onboarded machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureTier {
    InternetFacing,
    Internal,
}

/// Per-machine vulnerability scanning standing for one onboarded Defender machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineStanding {
    /// `healthStatus == Active` and `lastSeen` within the machine's exposure-tier scan cadence.
    Active,
    /// `healthStatus == Active` but `lastSeen` is older than the machine's scan cadence.
    Stale,
    /// `healthStatus` is `Inactive`, `ImpairedCommunication`, `NoSensorData`, or
    /// `NoSensorDataImpairedCommunication`.
    Unhealthy,
    /// `healthStatus` is absent, `Unknown`, or unrecognized.
    HealthUnknown,
    /// `healthStatus == Active` but `lastSeen` is absent or unparseable.
    LastSeenUnknown,
}

impl MachineStanding {
    fn is_failing(self) -> bool {
        matches!(self, Self::Stale | Self::Unhealthy)
    }

    fn is_undecided(self) -> bool {
        matches!(self, Self::HealthUnknown | Self::LastSeenUnknown)
    }
}

/// Evidence recorded for one onboarded Defender machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineResult {
    pub machine_id: String,
    pub computer_dns_name: Option<String>,
    pub os_platform: Option<String>,
    pub health_status: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub exposure_tier: ExposureTier,
    pub standing: MachineStanding,
    pub reason: String,
}

/// Recently updated CVE entry recorded as MDVM vulnerability database freshness evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VulnerabilityRecord {
    pub id: String,
    pub published_on: Option<DateTime<Utc>>,
    pub updated_on: Option<DateTime<Utc>>,
}

/// Evaluated state of the MDVM vulnerability database freshness check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseFreshness {
    /// At least one CVE `updatedOn` (or optional KB `LastModifiedTime`) falls within `maxDbAgeDays`.
    Fresh,
    /// Query covered `maxDbAgeDays` and returned zero CVEs updated within the freshness window.
    Stale,
    /// One or more `/api/vulnerabilities` entries omitted or returned an unparseable `updatedOn`
    /// (or empty CVE ID).
    InvalidTimestamp,
    /// `max_db_age_days` is unset, so database currency cannot be decided.
    SettingUnset,
    /// Recorded query window is absent or narrower than `max_db_age_days` with no fresh CVE.
    QueryWindowInsufficient,
    /// A required API failed or could not be read cleanly.
    Unavailable,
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
    pub onboarded_machines: u32,
    pub non_onboarded_machines: u32,
    pub unknown_onboarding_machines: u32,
    pub internet_facing_onboarded: u32,
    pub internal_onboarded: u32,
    pub active_machines: u32,
    pub stale_machines: u32,
    pub unhealthy_machines: u32,
    pub undecided_machines: u32,
    pub software_vulnerabilities_read: bool,
    pub software_vulnerabilities: Option<SoftwareVulnerabilitiesSummary>,
    pub database_freshness: DatabaseFreshness,
    pub vulnerabilities_queried_since: Option<DateTime<Utc>>,
    pub newest_db_updated_on: Option<DateTime<Utc>>,
    pub kb_last_modified: Option<DateTime<Utc>>,
    pub invalid_updated_on: u32,
    pub recent_vulnerabilities: Vec<VulnerabilityRecord>,
    pub machines: Vec<MachineResult>,
}

/// Constant-size summary recorded in `CheckResult.judged` so portable check exports always fit
/// within 64 KiB and replay deterministically with the recorded settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    /// False on any API error (machines, `SoftwareVulnerabilitiesByMachine`, or `/api/vulnerabilities`)
    /// or absent `SoftwareVulnerabilitiesByMachine` read summary.
    pub judged: bool,
    pub onboarded_machines: u32,
    pub unknown_onboarding_machines: u32,
    pub internet_facing_active: u32,
    pub oldest_internet_facing_last_seen: Option<DateTime<Utc>>,
    pub internal_active: u32,
    pub oldest_internal_last_seen: Option<DateTime<Utc>>,
    pub unhealthy_machines: u32,
    pub undecided_machines: u32,
    pub invalid_updated_on: u32,
    pub vulnerabilities_queried_since: Option<DateTime<Utc>>,
    pub newest_db_updated_on: Option<DateTime<Utc>>,
}

impl JudgedInputs {
    /// Summarizes one evaluated run into constant-size judged inputs.
    pub fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        if has_required_api_gap(inputs) {
            return Self::default();
        }
        let mut judged = Self {
            judged: true,
            onboarded_machines: assessment.onboarded_machines,
            unknown_onboarding_machines: assessment.unknown_onboarding_machines,
            invalid_updated_on: assessment.invalid_updated_on,
            vulnerabilities_queried_since: assessment
                .vulnerabilities_queried_since
                .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at)),
            newest_db_updated_on: assessment
                .newest_db_updated_on
                .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at)),
            ..Self::default()
        };
        for machine in &assessment.machines {
            match machine.standing {
                MachineStanding::Active | MachineStanding::Stale => {
                    if let Some(last_seen) = machine
                        .last_seen
                        .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at))
                    {
                        match machine.exposure_tier {
                            ExposureTier::InternetFacing => {
                                judged.internet_facing_active =
                                    judged.internet_facing_active.saturating_add(1);
                                judged.oldest_internet_facing_last_seen = Some(
                                    judged
                                        .oldest_internet_facing_last_seen
                                        .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                );
                            }
                            ExposureTier::Internal => {
                                judged.internal_active = judged.internal_active.saturating_add(1);
                                judged.oldest_internal_last_seen = Some(
                                    judged
                                        .oldest_internal_last_seen
                                        .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                );
                            }
                        }
                    } else {
                        judged.undecided_machines = judged.undecided_machines.saturating_add(1);
                    }
                }
                MachineStanding::Unhealthy => {
                    judged.unhealthy_machines = judged.unhealthy_machines.saturating_add(1);
                }
                MachineStanding::HealthUnknown | MachineStanding::LastSeenUnknown => {
                    judged.undecided_machines = judged.undecided_machines.saturating_add(1);
                }
            }
        }
        judged
    }

    /// Verifies internal consistency using checked arithmetic (no `u32` overflow, timestamp
    /// presence matches active counts, all timestamps <= `finished_at`, bucket sum matches
    /// `onboarded_machines`, and unjudged records carry only zeroes and `None`).
    pub fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return self.onboarded_machines == 0
                && self.unknown_onboarding_machines == 0
                && self.internet_facing_active == 0
                && self.oldest_internet_facing_last_seen.is_none()
                && self.internal_active == 0
                && self.oldest_internal_last_seen.is_none()
                && self.unhealthy_machines == 0
                && self.undecided_machines == 0
                && self.invalid_updated_on == 0
                && self.vulnerabilities_queried_since.is_none()
                && self.newest_db_updated_on.is_none();
        }
        if (self.internet_facing_active > 0) != self.oldest_internet_facing_last_seen.is_some()
            || (self.internal_active > 0) != self.oldest_internal_last_seen.is_some()
        {
            return false;
        }
        if [
            self.oldest_internet_facing_last_seen,
            self.oldest_internal_last_seen,
            self.vulnerabilities_queried_since,
            self.newest_db_updated_on,
        ]
        .into_iter()
        .flatten()
        .any(|ts| is_future_timestamp(ts, finished_at))
        {
            return false;
        }
        let Some(sum) = [
            self.internet_facing_active,
            self.internal_active,
            self.unhealthy_machines,
            self.undecided_machines,
        ]
        .into_iter()
        .try_fold(0u32, u32::checked_add) else {
            return false;
        };
        sum == self.onboarded_machines
            && self
                .onboarded_machines
                .checked_add(self.unknown_onboarding_machines)
                .is_some()
    }

    /// Recomputes the contract outcome from the compact summary and recorded settings.
    pub fn outcome(
        &self,
        settings: &Settings,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !settings.valid() {
            return None;
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.onboarded_machines == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let internet_facing_stale = match self.oldest_internet_facing_last_seen {
            Some(oldest) => {
                exceeds_hours(observed_at, oldest, settings.internet_facing_max_scan_hours)?
            }
            None => false,
        };
        let internal_stale = match self.oldest_internal_last_seen {
            Some(oldest) => exceeds_days(observed_at, oldest, settings.internal_max_scan_days)?,
            None => false,
        };
        let db_freshness = classify_database_freshness(
            observed_at,
            settings.max_db_age_days,
            self.invalid_updated_on,
            self.vulnerabilities_queried_since,
            self.newest_db_updated_on,
        )?;
        let has_failing_machine =
            self.unhealthy_machines > 0 || internet_facing_stale || internal_stale;
        let has_failing_db = db_freshness == DatabaseFreshness::Stale;
        if has_failing_machine || has_failing_db {
            return Some(ContractOutcome::Failed);
        }
        if self.undecided_machines > 0
            || self.unknown_onboarding_machines > 0
            || self.invalid_updated_on > 0
            || db_freshness != DatabaseFreshness::Fresh
        {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

fn judge_vuln_freshness(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(judged.finished_at))?;
    let settings = Settings::from_test_settings(&judged.settings)?;
    inputs.outcome(&settings, judged.finished_at)
}

fn has_required_api_gap(inputs: &Inputs) -> bool {
    inputs.machines_error.is_some()
        || inputs.software_vulnerabilities_error.is_some()
        || inputs.software_vulnerabilities.is_none()
        || inputs.vulnerabilities_error.is_some()
}

/// Returns `Some(true)` iff `observed_at - timestamp > max_hours`, using checked `u128` seconds
/// and sub-second nanoseconds so no timestamp difference or large hour count can overflow.
fn exceeds_hours(
    observed_at: DateTime<Utc>,
    timestamp: DateTime<Utc>,
    max_hours: u32,
) -> Option<bool> {
    let limit_secs = u128::from(max_hours).checked_mul(SECONDS_PER_HOUR)?;
    exceeds_seconds(observed_at, timestamp, limit_secs)
}

/// Returns `Some(true)` iff `observed_at - timestamp > max_days`, using checked `u128` seconds
/// and sub-second nanoseconds.
fn exceeds_days(
    observed_at: DateTime<Utc>,
    timestamp: DateTime<Utc>,
    max_days: u16,
) -> Option<bool> {
    let limit_secs = u128::from(max_days).checked_mul(SECONDS_PER_DAY)?;
    exceeds_seconds(observed_at, timestamp, limit_secs)
}

fn exceeds_seconds(
    observed_at: DateTime<Utc>,
    timestamp: DateTime<Utc>,
    limit_secs: u128,
) -> Option<bool> {
    if observed_at <= timestamp {
        return Some(false);
    }
    let elapsed = observed_at.signed_duration_since(timestamp);
    let secs = u128::try_from(elapsed.num_seconds()).ok()?;
    let nanos = elapsed.subsec_nanos();
    Some(secs > limit_secs || (secs == limit_secs && nanos > 0))
}

/// Returns `Some(true)` iff `queried_since <= observed_at - max_days` (meaning the recorded
/// `$filter=updatedOn ge <queried_since>` covered at least the full `max_days` lookback window).
fn covers_days(
    observed_at: DateTime<Utc>,
    queried_since: DateTime<Utc>,
    max_days: u16,
) -> Option<bool> {
    let required_secs = u128::from(max_days).checked_mul(SECONDS_PER_DAY)?;
    if observed_at < queried_since {
        return Some(false);
    }
    let elapsed = observed_at.signed_duration_since(queried_since);
    let secs = u128::try_from(elapsed.num_seconds()).ok()?;
    Some(secs >= required_secs)
}

fn classify_database_freshness(
    observed_at: DateTime<Utc>,
    max_db_age_days: Option<u16>,
    invalid_updated_on: u32,
    vulnerabilities_queried_since: Option<DateTime<Utc>>,
    newest_db_updated_on: Option<DateTime<Utc>>,
) -> Option<DatabaseFreshness> {
    if invalid_updated_on > 0 {
        return Some(DatabaseFreshness::InvalidTimestamp);
    }
    let Some(max_days) = max_db_age_days else {
        return Some(DatabaseFreshness::SettingUnset);
    };
    if max_days == 0 {
        return None;
    }
    if let Some(newest) = newest_db_updated_on
        && !exceeds_days(observed_at, newest, max_days)?
    {
        return Some(DatabaseFreshness::Fresh);
    }
    if let Some(queried_since) = vulnerabilities_queried_since
        && covers_days(observed_at, queried_since, max_days)?
    {
        return Some(DatabaseFreshness::Stale);
    }
    Some(DatabaseFreshness::QueryWindowInsufficient)
}

fn is_internet_facing(machine: &Machine) -> bool {
    machine
        .machine_tags
        .iter()
        .any(|tag| tag.trim().eq_ignore_ascii_case(INTERNET_FACING_TAG))
}

enum MachineOnboarding {
    Onboarded,
    KnownNonOnboarded,
    Unknown,
}

fn classify_onboarding_status(raw: Option<&str>) -> MachineOnboarding {
    let Some(trimmed) = raw
        .filter(|value| !value.chars().any(char::is_control))
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return MachineOnboarding::Unknown;
    };
    if trimmed.eq_ignore_ascii_case("onboarded") {
        MachineOnboarding::Onboarded
    } else if trimmed.eq_ignore_ascii_case("canbeonboarded")
        || trimmed.eq_ignore_ascii_case("unsupported")
    {
        MachineOnboarding::KnownNonOnboarded
    } else {
        MachineOnboarding::Unknown
    }
}

fn is_unhealthy_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("inactive")
        || status.eq_ignore_ascii_case("impairedcommunication")
        || status.eq_ignore_ascii_case("nosensordata")
        || status.eq_ignore_ascii_case("nosensordataimpairedcommunication")
}

fn evaluate_onboarded_machine(
    machine: &Machine,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> MachineResult {
    let exposure_tier = if is_internet_facing(machine) {
        ExposureTier::InternetFacing
    } else {
        ExposureTier::Internal
    };
    let status_trimmed = machine
        .health_status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let (standing, reason) = match status_trimmed {
        Some(status) if is_unhealthy_status(status) => (
            MachineStanding::Unhealthy,
            format!(
                "Onboarded machine reports unhealthy sensor healthStatus {} instead of Active.",
                sanitize_text(status)
            ),
        ),
        Some(status) if status.eq_ignore_ascii_case("active") => match machine.last_seen {
            None => (
                MachineStanding::LastSeenUnknown,
                "Onboarded machine reports healthStatus Active, but lastSeen is missing or unreadable."
                    .to_owned(),
            ),
            Some(last_seen) if is_future_timestamp(last_seen, observed_at) => (
                MachineStanding::LastSeenUnknown,
                "Onboarded machine reports healthStatus Active, but lastSeen is in the future after observation time."
                    .to_owned(),
            ),
            Some(last_seen) => match exposure_tier {
                ExposureTier::InternetFacing => {
                    match exceeds_hours(
                        observed_at,
                        last_seen,
                        settings.internet_facing_max_scan_hours,
                    ) {
                        Some(false) => (
                            MachineStanding::Active,
                            format!(
                                "Internet-facing onboarded machine reports healthStatus Active and lastSeen within {} hours.",
                                settings.internet_facing_max_scan_hours
                            ),
                        ),
                        Some(true) => (
                            MachineStanding::Stale,
                            format!(
                                "Internet-facing onboarded machine lastSeen exceeds the {}-hour scan cadence.",
                                settings.internet_facing_max_scan_hours
                            ),
                        ),
                        None => (
                            MachineStanding::LastSeenUnknown,
                            "Internet-facing scan window overflowed timestamp arithmetic."
                                .to_owned(),
                        ),
                    }
                }
                ExposureTier::Internal => {
                    match exceeds_days(observed_at, last_seen, settings.internal_max_scan_days) {
                        Some(false) => (
                            MachineStanding::Active,
                            format!(
                                "Internal onboarded machine reports healthStatus Active and lastSeen within {} days.",
                                settings.internal_max_scan_days
                            ),
                        ),
                        Some(true) => (
                            MachineStanding::Stale,
                            format!(
                                "Internal onboarded machine lastSeen exceeds the {}-day scan cadence.",
                                settings.internal_max_scan_days
                            ),
                        ),
                        None => (
                            MachineStanding::LastSeenUnknown,
                            "Internal scan window overflowed timestamp arithmetic.".to_owned(),
                        ),
                    }
                }
            },
        },
        Some(status) => (
            MachineStanding::HealthUnknown,
            format!(
                "Onboarded machine reports healthStatus {}, which cannot confirm active vulnerability scanning.",
                sanitize_text(status)
            ),
        ),
        None => (
            MachineStanding::HealthUnknown,
            "Onboarded machine omits healthStatus, so active vulnerability scanning is undecided."
                .to_owned(),
        ),
    };

    MachineResult {
        machine_id: sanitize_text(&machine.id),
        computer_dns_name: machine
            .computer_dns_name
            .as_deref()
            .map(sanitize_text)
            .filter(|value| !value.is_empty()),
        os_platform: machine
            .os_platform
            .as_deref()
            .map(sanitize_text)
            .filter(|value| !value.is_empty()),
        health_status: status_trimmed.map(sanitize_text),
        last_seen: machine.last_seen,
        exposure_tier,
        standing,
        reason,
    }
}

/// Evaluates Microsoft Defender for Endpoint vulnerability scanner activity and MDVM
/// vulnerability database freshness over `inputs` and `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let software_vulnerabilities_read = inputs.software_vulnerabilities.is_some()
        && inputs.software_vulnerabilities_error.is_none();

    if has_required_api_gap(inputs) {
        let observed_any = !inputs.machines.is_empty()
            || inputs.software_vulnerabilities.is_some()
            || !inputs.vulnerabilities.is_empty()
            || inputs.kb_last_modified.is_some();
        let mut coverage = Coverage::complete();
        for error in [
            inputs.machines_error,
            inputs.software_vulnerabilities_error,
            inputs.vulnerabilities_error,
        ]
        .into_iter()
        .flatten()
        {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if inputs.software_vulnerabilities_error.is_none()
            && inputs.software_vulnerabilities.is_none()
        {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
        }
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            total_machines: 0,
            onboarded_machines: 0,
            non_onboarded_machines: 0,
            unknown_onboarding_machines: 0,
            internet_facing_onboarded: 0,
            internal_onboarded: 0,
            active_machines: 0,
            stale_machines: 0,
            unhealthy_machines: 0,
            undecided_machines: 0,
            software_vulnerabilities_read,
            software_vulnerabilities: inputs.software_vulnerabilities.clone(),
            database_freshness: DatabaseFreshness::Unavailable,
            vulnerabilities_queried_since: inputs.vulnerabilities_queried_since,
            newest_db_updated_on: None,
            kb_last_modified: inputs.kb_last_modified,
            invalid_updated_on: 0,
            recent_vulnerabilities: Vec::new(),
            machines: Vec::new(),
        };
    }

    if !settings.valid() {
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: CoverageState::Complete,
            coverage_reasons: Vec::new(),
            missing_parameters: Vec::new(),
            total_machines: 0,
            onboarded_machines: 0,
            non_onboarded_machines: 0,
            unknown_onboarding_machines: 0,
            internet_facing_onboarded: 0,
            internal_onboarded: 0,
            active_machines: 0,
            stale_machines: 0,
            unhealthy_machines: 0,
            undecided_machines: 0,
            software_vulnerabilities_read,
            software_vulnerabilities: inputs.software_vulnerabilities.clone(),
            database_freshness: DatabaseFreshness::Unavailable,
            vulnerabilities_queried_since: inputs.vulnerabilities_queried_since,
            newest_db_updated_on: None,
            kb_last_modified: inputs.kb_last_modified,
            invalid_updated_on: 0,
            recent_vulnerabilities: Vec::new(),
            machines: Vec::new(),
        };
    }

    // Deduplicate machines by trimmed ID, keeping the latest occurrence (cursor-pagination update
    // semantics). Blank machine IDs are retained under distinct synthetic slots so they fail closed
    // rather than collapsing.
    let mut latest_machines: BTreeMap<String, &Machine> = BTreeMap::new();
    let mut blank_id_machines: Vec<&Machine> = Vec::new();
    for machine in &inputs.machines {
        let key = sanitize_text(&machine.id);
        if key.is_empty() {
            blank_id_machines.push(machine);
        } else {
            latest_machines.insert(key, machine);
        }
    }

    let mut total_machines = 0u32;
    let mut non_onboarded_machines = 0u32;
    let mut unknown_onboarding_machines = 0u32;
    let mut machines = Vec::new();

    for machine in latest_machines.into_values().chain(blank_id_machines) {
        total_machines = total_machines.saturating_add(1);
        match classify_onboarding_status(machine.onboarding_status.as_deref()) {
            MachineOnboarding::Onboarded => {
                machines.push(evaluate_onboarded_machine(
                    machine,
                    settings,
                    inputs.observed_at,
                ));
            }
            MachineOnboarding::KnownNonOnboarded => {
                non_onboarded_machines = non_onboarded_machines.saturating_add(1);
            }
            MachineOnboarding::Unknown => {
                unknown_onboarding_machines = unknown_onboarding_machines.saturating_add(1);
            }
        }
    }

    machines.sort_by(|a, b| {
        (&a.computer_dns_name, &a.machine_id).cmp(&(&b.computer_dns_name, &b.machine_id))
    });

    let mut internet_facing_onboarded = 0u32;
    let mut internal_onboarded = 0u32;
    let mut active_machines = 0u32;
    let mut stale_machines = 0u32;
    let mut unhealthy_machines = 0u32;
    let mut undecided_machines = 0u32;

    for machine in &machines {
        match machine.exposure_tier {
            ExposureTier::InternetFacing => {
                internet_facing_onboarded = internet_facing_onboarded.saturating_add(1);
            }
            ExposureTier::Internal => {
                internal_onboarded = internal_onboarded.saturating_add(1);
            }
        }
        match machine.standing {
            MachineStanding::Active => active_machines = active_machines.saturating_add(1),
            MachineStanding::Stale => stale_machines = stale_machines.saturating_add(1),
            MachineStanding::Unhealthy => unhealthy_machines = unhealthy_machines.saturating_add(1),
            MachineStanding::HealthUnknown | MachineStanding::LastSeenUnknown => {
                undecided_machines = undecided_machines.saturating_add(1);
            }
        }
    }
    let onboarded_machines = u32::try_from(machines.len()).unwrap_or(u32::MAX);

    // Inspect all returned `/api/vulnerabilities` entries before deduplicating so any omitted,
    // unparseable, or future `updatedOn` (or blank CVE ID) is never masked by a later duplicate.
    let mut invalid_updated_on = 0u32;
    let mut newest_cve_updated_on: Option<DateTime<Utc>> = None;
    let mut deduped_cves: BTreeMap<String, VulnerabilityRecord> = BTreeMap::new();
    for entry in &inputs.vulnerabilities {
        let id = sanitize_text(&entry.id);
        let Some(updated_on) = entry.updated_on else {
            invalid_updated_on = invalid_updated_on.saturating_add(1);
            continue;
        };
        if id.is_empty()
            || entry.updated_on_invalid
            || is_future_timestamp(updated_on, inputs.observed_at)
        {
            invalid_updated_on = invalid_updated_on.saturating_add(1);
            continue;
        }
        newest_cve_updated_on =
            Some(newest_cve_updated_on.map_or(updated_on, |current| current.max(updated_on)));
        let normalized_key = id.to_ascii_uppercase();
        deduped_cves.insert(
            normalized_key,
            VulnerabilityRecord {
                id,
                published_on: entry.published_on,
                updated_on: Some(updated_on),
            },
        );
    }

    let mut recent_vulnerabilities: Vec<VulnerabilityRecord> = deduped_cves.into_values().collect();
    recent_vulnerabilities.sort_by(|a, b| b.updated_on.cmp(&a.updated_on).then(a.id.cmp(&b.id)));
    recent_vulnerabilities.truncate(MAX_RECORDED_VULNERABILITIES);

    let valid_kb_last_modified = match inputs.kb_last_modified {
        Some(kb) if is_future_timestamp(kb, inputs.observed_at) => {
            invalid_updated_on = invalid_updated_on.saturating_add(1);
            None
        }
        other => other,
    };
    let newest_db_updated_on = match (newest_cve_updated_on, valid_kb_last_modified) {
        (Some(cve), Some(kb)) => Some(cve.max(kb)),
        (Some(cve), None) => Some(cve),
        (None, Some(kb)) => Some(kb),
        (None, None) => None,
    };

    let vulnerabilities_queried_since = inputs
        .vulnerabilities_queried_since
        .filter(|ts| !is_future_timestamp(*ts, inputs.observed_at));

    let database_freshness = classify_database_freshness(
        inputs.observed_at,
        settings.max_db_age_days,
        invalid_updated_on,
        vulnerabilities_queried_since,
        newest_db_updated_on,
    )
    .unwrap_or(DatabaseFreshness::Unavailable);

    let has_failing_machine = machines.iter().any(|machine| machine.standing.is_failing());
    let has_undecided_machine = machines
        .iter()
        .any(|machine| machine.standing.is_undecided());
    let has_failing_db = database_freshness == DatabaseFreshness::Stale;

    let mut missing_parameters = Vec::new();
    let outcome = if onboarded_machines == 0 {
        Outcome::InsufficientEvidence
    } else if has_failing_machine || has_failing_db {
        Outcome::Failed
    } else if has_undecided_machine
        || unknown_onboarding_machines > 0
        || invalid_updated_on > 0
        || database_freshness != DatabaseFreshness::Fresh
    {
        if database_freshness == DatabaseFreshness::SettingUnset {
            missing_parameters.push(MAX_DB_AGE_DAYS_PARAMETER_NAME.to_owned());
        }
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
        total_machines,
        onboarded_machines,
        non_onboarded_machines,
        unknown_onboarding_machines,
        internet_facing_onboarded,
        internal_onboarded,
        active_machines,
        stale_machines,
        unhealthy_machines,
        undecided_machines,
        software_vulnerabilities_read,
        software_vulnerabilities: inputs.software_vulnerabilities.clone(),
        database_freshness,
        vulnerabilities_queried_since,
        newest_db_updated_on,
        kb_last_modified: inputs.kb_last_modified,
        invalid_updated_on,
        recent_vulnerabilities,
        machines,
    }
}

/// The stored receipt of one vulnerability scanner and database freshness run for offline replay.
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

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|parameter| match parameter.as_str() {
            MAX_DB_AGE_DAYS_PARAMETER_NAME => Some(MAX_DB_AGE_DAYS.key),
            INTERNET_FACING_MAX_SCAN_HOURS_PARAMETER_NAME => {
                Some(INTERNET_FACING_MAX_SCAN_HOURS.key)
            }
            INTERNAL_MAX_SCAN_DAYS_PARAMETER_NAME => Some(INTERNAL_MAX_SCAN_DAYS.key),
            _ => None,
        })
        .collect()
}

fn describe_source_error(endpoint: &str, permission: &str, error: SourceError) -> String {
    match error {
        SourceError::Authentication => format!(
            "Microsoft Defender for Endpoint token acquisition failed before reading {endpoint} because app registration credentials were unreadable, not an RSA key, or refused by Entra ID."
        ),
        SourceError::ConsentMissing => format!(
            "Microsoft Entra ID refused token issuance before reading {endpoint} because admin consent is missing for WindowsDefenderATP application permission {permission}."
        ),
        SourceError::Unauthorized => format!(
            "Microsoft Defender for Endpoint rejected the bearer token (HTTP 401 Unauthorized) while reading {endpoint}."
        ),
        SourceError::PermissionDenied => format!(
            "Microsoft Defender for Endpoint refused {endpoint} (HTTP 403): grant WindowsDefenderATP application permission {permission} with admin consent."
        ),
        SourceError::WrongAudience => format!(
            "Microsoft Defender for Endpoint rejected the token audience while reading {endpoint}: request tokens for scope https://api.securitycenter.microsoft.com/.default with application permission {permission}."
        ),
        SourceError::NoMachinesInRetention => format!(
            "{endpoint} returned HTTP 404 (no machines reported within the tenant retention period); treated as insufficient evidence, never a pass."
        ),
        SourceError::OutOfLicence => format!(
            "Microsoft Defender for Endpoint reported missing licensing or provisioning while reading {endpoint} (requires MDE Plan 2 or Microsoft Defender Vulnerability Management)."
        ),
        SourceError::EndpointNotFound => {
            format!("Microsoft Defender for Endpoint returned HTTP 404 for {endpoint}.")
        }
        SourceError::RateLimited => format!(
            "Microsoft Defender for Endpoint throttled requests (HTTP 429) on {endpoint} beyond the retry budget."
        ),
        SourceError::PaginationGap => format!(
            "Pagination of {endpoint} stopped mid-listing or returned an invalid @odata.nextLink."
        ),
        SourceError::Unavailable => format!(
            "Microsoft Defender for Endpoint or the Entra token endpoint was unavailable while reading {endpoint}."
        ),
        SourceError::InvalidResponse => format!(
            "Microsoft Defender for Endpoint returned an unreadable response for {endpoint}."
        ),
        SourceError::ResponseTooLarge => format!(
            "Microsoft Defender for Endpoint returned a response for {endpoint}, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

fn summary_detail(inputs: &Inputs, assessment: &Assessment) -> String {
    if let Some(error) = inputs.machines_error {
        return describe_source_error("GET /api/machines", MACHINE_READ_ALL_PERMISSION, error);
    }
    if let Some(error) = inputs.software_vulnerabilities_error {
        return describe_source_error(
            "GET /api/machines/SoftwareVulnerabilitiesByMachine",
            VULNERABILITY_READ_ALL_PERMISSION,
            error,
        );
    }
    if inputs.software_vulnerabilities.is_none() {
        return "Per-machine software vulnerability assessment export (GET /api/machines/SoftwareVulnerabilitiesByMachine) was not read; treated as insufficient evidence, never a pass."
            .to_owned();
    }
    if let Some(error) = inputs.vulnerabilities_error {
        return describe_source_error(
            "GET /api/vulnerabilities",
            VULNERABILITY_READ_ALL_PERMISSION,
            error,
        );
    }
    if assessment.onboarded_machines == 0 {
        return format!(
            "Zero onboarded Defender for Endpoint machines found ({} total machine record(s), {} non-onboarded, {} unknown onboardingStatus); cannot verify active endpoint vulnerability scanning.",
            assessment.total_machines,
            assessment.non_onboarded_machines,
            assessment.unknown_onboarding_machines
        );
    }
    let db_summary = match assessment.database_freshness {
        DatabaseFreshness::Fresh => format!(
            "MDVM vulnerability database is fresh (newest update {}; {} recent CVE(s) recorded).",
            when(assessment.newest_db_updated_on),
            assessment.recent_vulnerabilities.len()
        ),
        DatabaseFreshness::Stale => format!(
            "MDVM vulnerability database is stale: no CVE database update observed within maxDbAgeDays (queried since {}; newest observed update {}).",
            when(assessment.vulnerabilities_queried_since),
            when(assessment.newest_db_updated_on),
        ),
        DatabaseFreshness::InvalidTimestamp => format!(
            "MDVM vulnerability database freshness is undecided: {} /api/vulnerabilities or KB entry(ies) had omitted, unparseable, or future timestamps.",
            assessment.invalid_updated_on
        ),
        DatabaseFreshness::SettingUnset => {
            "MDVM vulnerability database freshness is undecided because maxDbAgeDays is unset."
                .to_owned()
        }
        DatabaseFreshness::QueryWindowInsufficient => {
            "MDVM vulnerability database freshness is undecided because the recorded query window does not cover the configured maxDbAgeDays."
                .to_owned()
        }
        DatabaseFreshness::Unavailable => {
            "MDVM vulnerability database freshness could not be determined.".to_owned()
        }
    };
    format!(
        "{} of {} onboarded machines ({} internet-facing, {} internal) are active within scan cadence; {} stale, {} unhealthy, {} undecided ({} non-onboarded excluded, {} unknown onboardingStatus). SoftwareVulnerabilitiesByMachine read succeeded. {db_summary} Partial coverage: covers MDE-onboarded endpoints (and configured authenticated SNMP targets); non-MDE servers, network devices, and external perimeter scans require a dedicated scanner (Tenable, Qualys, Rapid7, or Greenbone/OpenVAS).",
        assessment.active_machines,
        assessment.onboarded_machines,
        assessment.internet_facing_onboarded,
        assessment.internal_onboarded,
        assessment.stale_machines,
        assessment.unhealthy_machines,
        assessment.undecided_machines,
        assessment.non_onboarded_machines,
        assessment.unknown_onboarding_machines,
    )
}

fn export_observation(
    inputs: &Inputs,
    assessment: &Assessment,
    observed_at: DateTime<Utc>,
) -> Observation {
    let detail = if let Some(error) = inputs.software_vulnerabilities_error {
        describe_source_error(
            "GET /api/machines/SoftwareVulnerabilitiesByMachine",
            VULNERABILITY_READ_ALL_PERMISSION,
            error,
        )
    } else if let Some(summary) = &assessment.software_vulnerabilities {
        format!(
            "GET /api/machines/SoftwareVulnerabilitiesByMachine completed cleanly: {} page(s), {} vulnerability record(s) across {} distinct device(s); latest assessment timestamp {}.",
            summary.pages_read,
            summary.record_count,
            summary.distinct_device_count,
            when(summary.latest_seen_at),
        )
    } else {
        "GET /api/machines/SoftwareVulnerabilitiesByMachine was not completed.".to_owned()
    };
    Observation {
        key: "software-vulnerabilities-export".to_owned(),
        label: "SoftwareVulnerabilitiesByMachine read status".to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at,
    }
}

fn database_observation(
    inputs: &Inputs,
    assessment: &Assessment,
    observed_at: DateTime<Utc>,
) -> Observation {
    let detail = if let Some(error) = inputs.vulnerabilities_error {
        describe_source_error(
            "GET /api/vulnerabilities",
            VULNERABILITY_READ_ALL_PERMISSION,
            error,
        )
    } else {
        let kb_note = match assessment.kb_last_modified {
            Some(kb) => format!(
                " DeviceTvmSoftwareVulnerabilitiesKB LastModifiedTime {}.",
                when(Some(kb))
            ),
            None => String::new(),
        };
        match assessment.database_freshness {
            DatabaseFreshness::Fresh => format!(
                "MDVM vulnerability database verified up to date (queried since {}; newest update {}; {} recent CVE(s) captured).{kb_note}",
                when(assessment.vulnerabilities_queried_since),
                when(assessment.newest_db_updated_on),
                assessment.recent_vulnerabilities.len(),
            ),
            DatabaseFreshness::Stale => format!(
                "MDVM vulnerability database is stale: no update observed within maxDbAgeDays (queried since {}; newest observed update {}).{kb_note}",
                when(assessment.vulnerabilities_queried_since),
                when(assessment.newest_db_updated_on),
            ),
            DatabaseFreshness::InvalidTimestamp => format!(
                "GET /api/vulnerabilities returned {} entry(ies) with omitted or unparseable updatedOn (or empty CVE id); database currency cannot be confirmed.{kb_note}",
                assessment.invalid_updated_on,
            ),
            DatabaseFreshness::SettingUnset => format!(
                "Vulnerability database freshness window (maxDbAgeDays) is unset; set max_db_age_days on this test's Settings page to evaluate database currency.{kb_note}"
            ),
            DatabaseFreshness::QueryWindowInsufficient => format!(
                "Recorded /api/vulnerabilities query cutoff ({}) does not cover the configured maxDbAgeDays window, and no recorded update timestamp falls inside the window.{kb_note}",
                when(assessment.vulnerabilities_queried_since),
            ),
            DatabaseFreshness::Unavailable => {
                "MDVM vulnerability database currency could not be read.".to_owned()
            }
        }
    };
    Observation {
        key: "vulnerability-database".to_owned(),
        label: "Vulnerability database freshness".to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at,
    }
}

fn cve_observation(cve: &VulnerabilityRecord, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("cve-{}", cve.id),
        label: format!("CVE {}", cve.id),
        detail: format!(
            "Vulnerability {}; publishedOn {}; updatedOn {}.",
            cve.id,
            when(cve.published_on),
            when(cve.updated_on),
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

fn machine_observation(
    machine: &MachineResult,
    index: usize,
    observed_at: DateTime<Utc>,
) -> Observation {
    let key = if machine.machine_id.is_empty() {
        format!("unnamed-machine-{index}")
    } else {
        format!("machine-{}", machine.machine_id)
    };
    let label_name = machine
        .computer_dns_name
        .as_deref()
        .filter(|value| !value.is_empty())
        .or_else(|| (!machine.machine_id.is_empty()).then_some(machine.machine_id.as_str()))
        .unwrap_or("Unnamed machine");
    let tier = match machine.exposure_tier {
        ExposureTier::InternetFacing => "internet-facing",
        ExposureTier::Internal => "internal",
    };
    Observation {
        key,
        label: format!("Machine {label_name}"),
        detail: format!(
            "Machine {}; exposure {tier}; osPlatform {}; healthStatus {}; lastSeen {}. {}",
            if machine.machine_id.is_empty() {
                "none"
            } else {
                machine.machine_id.as_str()
            },
            machine.os_platform.as_deref().unwrap_or("unknown"),
            machine.health_status.as_deref().unwrap_or("unknown"),
            when(machine.last_seen),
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
    let mut facts = vec![
        Observation {
            key: "summary".to_owned(),
            label: "Defender vulnerability scanning and database freshness".to_owned(),
            detail: summary_detail(inputs, assessment),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        export_observation(inputs, assessment, finished_at),
        database_observation(inputs, assessment, finished_at),
    ];

    let wrong_audience = inputs.machines_error == Some(SourceError::WrongAudience)
        || inputs.software_vulnerabilities_error == Some(SourceError::WrongAudience)
        || inputs.vulnerabilities_error == Some(SourceError::WrongAudience);

    let unique_permissions: BTreeSet<String> = inputs
        .missing_permissions
        .iter()
        .map(|permission| sanitize_text(permission))
        .filter(|permission| !permission.is_empty())
        .collect();
    for permission in unique_permissions {
        let detail = if permission.eq_ignore_ascii_case(THREAT_HUNTING_READ_ALL_PERMISSION) {
            format!(
                "Optional Microsoft Graph application permission {permission} (scope https://graph.microsoft.com/.default) was not granted; DeviceTvmSoftwareVulnerabilitiesKB hunting evidence was skipped."
            )
        } else if wrong_audience {
            format!(
                "Token audience mismatch: request tokens for scope https://api.securitycenter.microsoft.com/.default with read-only WindowsDefenderATP application permission {permission} and admin consent."
            )
        } else {
            format!(
                "Grant the Entra app registration read-only WindowsDefenderATP application permission {permission} with admin consent."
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
                "The operator parameter {parameter} is not set on this test's Settings page. Configure max_db_age_days so vulnerability database currency can be decided."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    for cve in &assessment.recent_vulnerabilities {
        facts.push(cve_observation(cve, finished_at));
    }

    let judged = serde_json::to_value(JudgedInputs::of(inputs, assessment)).unwrap_or_default();
    let mut listed: Vec<&MachineResult> = assessment.machines.iter().collect();
    listed.sort_by_key(|machine| match machine.standing {
        MachineStanding::Unhealthy | MachineStanding::Stale => 0,
        MachineStanding::HealthUnknown | MachineStanding::LastSeenUnknown => 1,
        MachineStanding::Active => 2,
    });

    let target = Target {
        id: tenant_id.to_owned(),
        name: format!("Microsoft Defender for Endpoint ({tenant_id})"),
    };
    let description = format!(
        "Microsoft Defender for Endpoint vulnerability scanning across {} onboarded machine(s) and MDVM vulnerability database freshness.",
        assessment.onboarded_machines
    );
    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);
    let coverage = rebuilt_coverage_parts(assessment.coverage, &assessment.coverage_reasons);

    fit_check_result(workspace, listed.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .enumerate()
                .map(|(index, machine)| machine_observation(machine, index, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "machines-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more onboarded machine(s) are counted above and not listed here; the run's receipt holds each of them.",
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
                    requested_scope: vec![
                        "machines".to_owned(),
                        "software_vulnerabilities_by_machine".to_owned(),
                        "vulnerabilities".to_owned(),
                    ],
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
    use chrono::Duration;

    use super::*;
    use crate::{
        connector_contract::portable,
        test_settings::{Setting, State as SettingState, Value},
    };

    const WORKSPACE: &str = "ws-defender-vuln-freshness";
    const TENANT_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn settings_with_db_days(days: u16) -> TestSettings {
        TestSettings::defaults(PARAMETERS.parameters).with_for(
            PARAMETERS.parameters,
            MAX_DB_AGE_DAYS.key,
            Value::Days { days },
        )
    }

    fn onboarded_machine(
        id: &str,
        dns: &str,
        health: Option<&str>,
        last_seen: Option<DateTime<Utc>>,
        tags: &[&str],
    ) -> Machine {
        Machine {
            id: id.to_owned(),
            computer_dns_name: Some(dns.to_owned()),
            aad_device_id: Some(format!("aad-{id}")),
            os_platform: Some("Windows11".to_owned()),
            version: Some("23H2".to_owned()),
            onboarding_status: Some("Onboarded".to_owned()),
            health_status: health.map(str::to_owned),
            last_seen,
            exposure_level: Some("Medium".to_owned()),
            device_value: Some("Normal".to_owned()),
            machine_tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        }
    }

    fn fresh_cve(id: &str, updated_on: DateTime<Utc>) -> VulnerabilityEntry {
        VulnerabilityEntry {
            id: id.to_owned(),
            published_on: Some(updated_on - Duration::days(2)),
            updated_on: Some(updated_on),
            updated_on_invalid: false,
        }
    }

    fn healthy_inputs(observed_at: DateTime<Utc>) -> Inputs {
        Inputs {
            observed_at,
            machines: vec![
                onboarded_machine(
                    "m-internet",
                    "edge-01.corp.example",
                    Some("Active"),
                    Some(observed_at - Duration::hours(6)),
                    &["Internet-Facing", "Production"],
                ),
                onboarded_machine(
                    "m-internal",
                    "laptop-01.corp.example",
                    Some("Active"),
                    Some(observed_at - Duration::days(5)),
                    &["Workstation"],
                ),
            ],
            machines_error: None,
            software_vulnerabilities: Some(SoftwareVulnerabilitiesSummary {
                pages_read: 2,
                record_count: 142,
                distinct_device_count: 2,
                latest_seen_at: Some(observed_at - Duration::hours(2)),
            }),
            software_vulnerabilities_error: None,
            vulnerabilities_queried_since: Some(observed_at - Duration::days(7)),
            vulnerabilities: vec![
                fresh_cve("CVE-2026-41001", observed_at - Duration::hours(12)),
                fresh_cve("CVE-2026-41002", observed_at - Duration::days(1)),
            ],
            vulnerabilities_error: None,
            kb_last_modified: None,
            missing_permissions: Vec::new(),
        }
    }

    fn verify_portable_round_trip(
        inputs: &Inputs,
        test_settings: &TestSettings,
        expected_outcome: Outcome,
    ) -> CheckResult {
        let rule_settings = Settings::from_test_settings(test_settings).unwrap();
        let receipt = Receipt::new(inputs.clone(), rule_settings.clone());
        assert_eq!(receipt.assessment.outcome, expected_outcome);
        assert_eq!(receipt.replay(&rule_settings), receipt.assessment);
        assert_eq!(
            receipt.replay_versioned(&rule_settings),
            Some(receipt.assessment.clone())
        );

        let judged = JudgedInputs::of(inputs, &receipt.assessment);
        assert!(judged.consistent(inputs.observed_at));
        assert_eq!(
            judged.outcome(&rule_settings, inputs.observed_at),
            Some(expected_outcome.contract())
        );

        let check_result = result(
            WORKSPACE,
            TENANT_ID,
            inputs,
            &receipt.assessment,
            test_settings,
            inputs.observed_at - Duration::seconds(15),
        );
        assert_eq!(check_result.outcome(), expected_outcome.contract());

        let bundle = portable::export(WORKSPACE, &check_result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(bytes.len() <= portable::MAX_BYTES);
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        let verified = portable::verify_judged(bytes.as_slice(), &digest, [RULE], &[JUDGE])
            .expect("portable bundle must verify offline");
        assert_eq!(verified.outcome, expected_outcome.contract());
        assert_eq!(verified.check_id, bundle.check_id);
        assert_eq!(bundle.record["rule"]["version"], RULE_VERSION);
        check_result
    }

    #[test]
    fn healthy_machines_export_and_recent_cve_pass_and_replay_offline() {
        let observed_at = now();
        let inputs = healthy_inputs(observed_at);
        let ts = settings_with_db_days(7);

        let check = verify_portable_round_trip(&inputs, &ts, Outcome::Passed);
        let rule_settings = Settings::from_test_settings(&ts).unwrap();
        let assessment = assess(&inputs, &rule_settings);

        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert_eq!(assessment.onboarded_machines, 2);
        assert_eq!(assessment.internet_facing_onboarded, 1);
        assert_eq!(assessment.internal_onboarded, 1);
        assert_eq!(assessment.active_machines, 2);
        assert_eq!(assessment.stale_machines, 0);
        assert_eq!(assessment.unhealthy_machines, 0);
        assert!(assessment.software_vulnerabilities_read);
        assert_eq!(assessment.database_freshness, DatabaseFreshness::Fresh);
        assert_eq!(assessment.recent_vulnerabilities.len(), 2);
        assert_eq!(assessment.recent_vulnerabilities[0].id, "CVE-2026-41001");
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "cve-CVE-2026-41001")
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "software-vulnerabilities-export")
        );
    }

    #[test]
    fn internet_facing_machine_beyond_24h_cadence_fails() {
        let observed_at = now();
        let mut inputs = healthy_inputs(observed_at);
        inputs.machines[0].last_seen = Some(observed_at - Duration::hours(25));
        let ts = settings_with_db_days(7);

        verify_portable_round_trip(&inputs, &ts, Outcome::Failed);
        let assessment = assess(&inputs, &Settings::from_test_settings(&ts).unwrap());
        assert_eq!(assessment.stale_machines, 1);
        assert_eq!(assessment.active_machines, 1);
        assert_eq!(assessment.machines[0].standing, MachineStanding::Stale);
    }

    #[test]
    fn internal_machine_beyond_14d_cadence_fails_while_exact_boundary_passes() {
        let observed_at = now();
        let mut exact = healthy_inputs(observed_at);
        exact.machines[0].last_seen = Some(observed_at - Duration::hours(24));
        exact.machines[1].last_seen = Some(observed_at - Duration::days(14));
        let ts = settings_with_db_days(7);
        verify_portable_round_trip(&exact, &ts, Outcome::Passed);

        let mut over = exact.clone();
        over.machines[1].last_seen = Some(observed_at - Duration::days(14) - Duration::seconds(1));
        verify_portable_round_trip(&over, &ts, Outcome::Failed);

        let mut internet_over = exact;
        internet_over.machines[0].last_seen =
            Some(observed_at - Duration::hours(24) - Duration::seconds(1));
        verify_portable_round_trip(&internet_over, &ts, Outcome::Failed);
    }

    #[test]
    fn unhealthy_sensor_statuses_fail_even_when_last_seen_is_fresh() {
        let observed_at = now();
        let ts = settings_with_db_days(7);
        for status in [
            "Inactive",
            "ImpairedCommunication",
            "NoSensorData",
            "NoSensorDataImpairedCommunication",
        ] {
            let mut inputs = healthy_inputs(observed_at);
            inputs.machines[1].health_status = Some(status.to_owned());
            inputs.machines[1].last_seen = Some(observed_at - Duration::minutes(10));
            verify_portable_round_trip(&inputs, &ts, Outcome::Failed);
            let assessment = assess(&inputs, &Settings::from_test_settings(&ts).unwrap());
            assert_eq!(assessment.unhealthy_machines, 1, "status={status}");
        }
    }

    #[test]
    fn empty_vulnerabilities_result_within_cutoff_fails() {
        let observed_at = now();
        let mut inputs = healthy_inputs(observed_at);
        inputs.vulnerabilities.clear();
        inputs.vulnerabilities_queried_since = Some(observed_at - Duration::days(7));
        let ts = settings_with_db_days(7);

        verify_portable_round_trip(&inputs, &ts, Outcome::Failed);
        let assessment = assess(&inputs, &Settings::from_test_settings(&ts).unwrap());
        assert_eq!(assessment.database_freshness, DatabaseFreshness::Stale);
        assert_eq!(assessment.coverage, CoverageState::Complete);
    }

    #[test]
    fn optional_kb_last_modified_can_confirm_freshness_without_masking_stale_query() {
        let observed_at = now();
        let mut inputs = healthy_inputs(observed_at);
        inputs.vulnerabilities.clear();
        inputs.kb_last_modified = Some(observed_at - Duration::days(2));
        let ts = settings_with_db_days(7);
        verify_portable_round_trip(&inputs, &ts, Outcome::Passed);

        inputs.kb_last_modified = Some(observed_at - Duration::days(10));
        verify_portable_round_trip(&inputs, &ts, Outcome::Failed);
    }

    #[test]
    fn missing_permissions_api_failures_429_and_truncated_paging_return_insufficient_evidence() {
        let observed_at = now();
        let ts = settings_with_db_days(7);

        // Missing Machine.Read.All
        let mut missing_machine_perm = healthy_inputs(observed_at);
        missing_machine_perm.machines.clear();
        missing_machine_perm.machines_error = Some(SourceError::PermissionDenied);
        missing_machine_perm.missing_permissions = vec![MACHINE_READ_ALL_PERMISSION.to_owned()];
        verify_portable_round_trip(&missing_machine_perm, &ts, Outcome::InsufficientEvidence);

        // Missing Vulnerability.Read.All on SoftwareVulnerabilitiesByMachine
        let mut missing_vuln_perm = healthy_inputs(observed_at);
        missing_vuln_perm.software_vulnerabilities = None;
        missing_vuln_perm.software_vulnerabilities_error = Some(SourceError::PermissionDenied);
        missing_vuln_perm.missing_permissions = vec![VULNERABILITY_READ_ALL_PERMISSION.to_owned()];
        verify_portable_round_trip(&missing_vuln_perm, &ts, Outcome::InsufficientEvidence);

        // Missing Vulnerability.Read.All on /api/vulnerabilities
        let mut missing_cve_perm = healthy_inputs(observed_at);
        missing_cve_perm.vulnerabilities.clear();
        missing_cve_perm.vulnerabilities_error = Some(SourceError::PermissionDenied);
        missing_cve_perm.missing_permissions = vec![VULNERABILITY_READ_ALL_PERMISSION.to_owned()];
        verify_portable_round_trip(&missing_cve_perm, &ts, Outcome::InsufficientEvidence);

        // /api/vulnerabilities API failure (5xx / unavailable / licence missing)
        for error in [
            SourceError::Unavailable,
            SourceError::InvalidResponse,
            SourceError::OutOfLicence,
            SourceError::RateLimited,
        ] {
            let mut api_fail = healthy_inputs(observed_at);
            api_fail.vulnerabilities.clear();
            api_fail.vulnerabilities_error = Some(error);
            verify_portable_round_trip(&api_fail, &ts, Outcome::InsufficientEvidence);
        }

        // HTTP 429 beyond retry budget on SoftwareVulnerabilitiesByMachine
        let mut rate_limited = healthy_inputs(observed_at);
        rate_limited.software_vulnerabilities_error = Some(SourceError::RateLimited);
        let check = verify_portable_round_trip(&rate_limited, &ts, Outcome::InsufficientEvidence);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::RateLimit)
        );

        // Truncated @odata.nextLink on SoftwareVulnerabilitiesByMachine and /api/machines
        let mut truncated_export = healthy_inputs(observed_at);
        truncated_export.software_vulnerabilities_error = Some(SourceError::PaginationGap);
        let check =
            verify_portable_round_trip(&truncated_export, &ts, Outcome::InsufficientEvidence);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::PaginationGap)
        );

        let mut truncated_machines = healthy_inputs(observed_at);
        truncated_machines.machines_error = Some(SourceError::PaginationGap);
        verify_portable_round_trip(&truncated_machines, &ts, Outcome::InsufficientEvidence);

        // Absent SoftwareVulnerabilitiesByMachine summary even with no explicit error
        let mut unread_export = healthy_inputs(observed_at);
        unread_export.software_vulnerabilities = None;
        verify_portable_round_trip(&unread_export, &ts, Outcome::InsufficientEvidence);
    }

    #[test]
    fn omitted_or_unparseable_updated_on_and_zero_onboarded_machines_return_insufficient_evidence()
    {
        let observed_at = now();
        let ts = settings_with_db_days(7);

        // Omitted updatedOn
        let mut omitted = healthy_inputs(observed_at);
        omitted.vulnerabilities = vec![VulnerabilityEntry {
            id: "CVE-2026-41009".to_owned(),
            published_on: Some(observed_at - Duration::days(1)),
            updated_on: None,
            updated_on_invalid: false,
        }];
        verify_portable_round_trip(&omitted, &ts, Outcome::InsufficientEvidence);

        // Unparseable updatedOn alongside an otherwise valid entry
        let mut unparseable = healthy_inputs(observed_at);
        unparseable.vulnerabilities.push(VulnerabilityEntry {
            id: "CVE-2026-41010".to_owned(),
            published_on: Some(observed_at - Duration::days(1)),
            updated_on: None,
            updated_on_invalid: true,
        });
        verify_portable_round_trip(&unparseable, &ts, Outcome::InsufficientEvidence);

        // Zero onboarded machines (empty list)
        let mut empty_machines = healthy_inputs(observed_at);
        empty_machines.machines.clear();
        verify_portable_round_trip(&empty_machines, &ts, Outcome::InsufficientEvidence);

        // Zero onboarded machines (only CanBeOnboarded)
        let mut only_non_onboarded = healthy_inputs(observed_at);
        only_non_onboarded.machines[0].onboarding_status = Some("CanBeOnboarded".to_owned());
        only_non_onboarded.machines[1].onboarding_status = Some("Unsupported".to_owned());
        verify_portable_round_trip(&only_non_onboarded, &ts, Outcome::InsufficientEvidence);

        // Unknown healthStatus / missing lastSeen on an onboarded machine
        let mut unknown_health = healthy_inputs(observed_at);
        unknown_health.machines[0].health_status = Some("Unknown".to_owned());
        verify_portable_round_trip(&unknown_health, &ts, Outcome::InsufficientEvidence);

        let mut missing_last_seen = healthy_inputs(observed_at);
        missing_last_seen.machines[1].last_seen = None;
        verify_portable_round_trip(&missing_last_seen, &ts, Outcome::InsufficientEvidence);
    }

    #[test]
    fn unset_max_db_age_days_returns_insufficient_evidence_with_blocking_setting() {
        let observed_at = now();
        let mut inputs = healthy_inputs(observed_at);
        inputs.vulnerabilities_queried_since = None;
        inputs.vulnerabilities.clear();
        let default_ts = TestSettings::defaults(PARAMETERS.parameters);

        let check = verify_portable_round_trip(&inputs, &default_ts, Outcome::InsufficientEvidence);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SettingNotSet)
        );
        assert_eq!(check.blocking_settings(), &[MAX_DB_AGE_DAYS.key]);
        assert_eq!(max_db_age_days(&default_ts), None);
        assert_eq!(max_db_age_days(&settings_with_db_days(14)), Some(14));

        // Confirmed machine failure still fails even when maxDbAgeDays is unset, with no
        // SettingNotSet coverage reason (preserving portable verification invariants).
        let mut failing_machine = inputs;
        failing_machine.machines[0].health_status = Some("NoSensorData".to_owned());
        let check = verify_portable_round_trip(&failing_machine, &default_ts, Outcome::Failed);
        assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
        assert!(check.blocking_settings().is_empty());
    }

    #[test]
    fn receipt_replay_responds_to_changed_settings_and_rejects_narrow_query_windows() {
        let observed_at = now();
        let mut inputs = healthy_inputs(observed_at);
        inputs.vulnerabilities = vec![fresh_cve("CVE-2026-41005", observed_at - Duration::days(5))];
        inputs.vulnerabilities_queried_since = Some(observed_at - Duration::days(7));

        let receipt = Receipt::new(
            inputs.clone(),
            Settings {
                max_db_age_days: Some(7),
                internet_facing_max_scan_hours: 24,
                internal_max_scan_days: 14,
            },
        );
        assert_eq!(receipt.assessment.outcome, Outcome::Passed);

        // Tighter DB freshness window (3 days) replays to Failed because queried_since (7d) covers 3d.
        let tighter = Settings {
            max_db_age_days: Some(3),
            internet_facing_max_scan_hours: 24,
            internal_max_scan_days: 14,
        };
        assert_eq!(receipt.replay(&tighter).outcome, Outcome::Failed);

        // Empty query at 7d replayed under wider 14d window cannot prove DB was stale 8–14d ago.
        let mut empty_7d = inputs;
        empty_7d.vulnerabilities.clear();
        empty_7d.vulnerabilities_queried_since = Some(observed_at - Duration::days(7));
        let receipt_empty = Receipt::new(
            empty_7d,
            Settings {
                max_db_age_days: Some(7),
                internet_facing_max_scan_hours: 24,
                internal_max_scan_days: 14,
            },
        );
        assert_eq!(receipt_empty.assessment.outcome, Outcome::Failed);
        let wider = Settings {
            max_db_age_days: Some(14),
            internet_facing_max_scan_hours: 24,
            internal_max_scan_days: 14,
        };
        assert_eq!(
            receipt_empty.replay(&wider).outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            receipt_empty.replay(&wider).database_freshness,
            DatabaseFreshness::QueryWindowInsufficient
        );

        // Unknown rule_version refuses versioned replay.
        let mut unknown_version = receipt;
        unknown_version.rule_version =
            "microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness@99".to_owned();
        assert_eq!(unknown_version.replay_versioned(&tighter), None);
    }

    #[test]
    fn judge_rejects_inconsistent_overflowing_and_non_conforming_inputs() {
        let observed_at = now();
        let valid_settings = settings_with_db_days(7);

        // Mismatched total onboarded count
        let bad_sum = JudgedInputs {
            judged: true,
            onboarded_machines: 5,
            unknown_onboarding_machines: 0,
            internet_facing_active: 1,
            oldest_internet_facing_last_seen: Some(observed_at),
            internal_active: 1,
            oldest_internal_last_seen: Some(observed_at),
            unhealthy_machines: 0,
            undecided_machines: 0,
            invalid_updated_on: 0,
            vulnerabilities_queried_since: Some(observed_at - Duration::days(7)),
            newest_db_updated_on: Some(observed_at),
        };
        assert!(!bad_sum.consistent(observed_at));
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: valid_settings.clone(),
                judged: &serde_json::to_value(&bad_sum).unwrap(),
                finished_at: observed_at,
            }),
            None
        );

        // Overflowing u32 sum
        let overflow = JudgedInputs {
            judged: true,
            onboarded_machines: u32::MAX,
            unknown_onboarding_machines: 0,
            internet_facing_active: u32::MAX,
            oldest_internet_facing_last_seen: Some(observed_at),
            internal_active: 1,
            oldest_internal_last_seen: Some(observed_at),
            unhealthy_machines: 0,
            undecided_machines: 0,
            invalid_updated_on: 0,
            vulnerabilities_queried_since: None,
            newest_db_updated_on: None,
        };
        assert!(!overflow.consistent(observed_at));

        // Non-conforming setting (wrong label or zero value)
        let good = JudgedInputs::of(
            &healthy_inputs(observed_at),
            &assess(
                &healthy_inputs(observed_at),
                &Settings::from_test_settings(&valid_settings).unwrap(),
            ),
        );
        let bad_label = TestSettings::new(
            valid_settings
                .all()
                .iter()
                .cloned()
                .map(|mut setting| {
                    if setting.key == MAX_DB_AGE_DAYS.key {
                        setting.label = "Tampered label".to_owned();
                    }
                    setting
                })
                .collect(),
        );
        assert_eq!(Settings::from_test_settings(&bad_label), None);
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: bad_label,
                judged: &serde_json::to_value(&good).unwrap(),
                finished_at: observed_at,
            }),
            None
        );

        let zero_hours = TestSettings::new(
            valid_settings
                .all()
                .iter()
                .cloned()
                .map(|mut setting| {
                    if setting.key == INTERNET_FACING_MAX_SCAN_HOURS.key {
                        setting.state = SettingState::Operator {
                            value: Value::Label {
                                label: "0".to_owned(),
                            },
                        };
                    }
                    setting
                })
                .collect::<Vec<Setting>>(),
        );
        assert_eq!(Settings::from_test_settings(&zero_hours), None);

        let wrong_kind_hours = TestSettings::new(
            valid_settings
                .all()
                .iter()
                .cloned()
                .map(|mut setting| {
                    if setting.key == INTERNET_FACING_MAX_SCAN_HOURS.key {
                        setting.state = SettingState::Operator {
                            value: Value::Count { count: 24 },
                        };
                    }
                    setting
                })
                .collect::<Vec<Setting>>(),
        );
        assert_eq!(Settings::from_test_settings(&wrong_kind_hours), None);
    }

    #[test]
    fn large_fleet_trims_to_64kib_preserving_failing_machines_and_no_secrets_appear() {
        let observed_at = now();
        let mut inputs = healthy_inputs(observed_at);
        inputs.machines.clear();
        inputs.machines.push(onboarded_machine(
            "m-failing-0",
            "stale-edge.corp.example\r\n",
            Some("Active"),
            Some(observed_at - Duration::hours(48)),
            &["internet-facing"],
        ));
        for index in 1..400 {
            inputs.machines.push(onboarded_machine(
                &format!("m-healthy-{index:04}"),
                &format!("workstation-{index:04}.corp.example"),
                Some("Active"),
                Some(observed_at - Duration::days(1)),
                &["internal"],
            ));
        }
        let ts = settings_with_db_days(7);
        let check = verify_portable_round_trip(&inputs, &ts, Outcome::Failed);

        // Failing machine is preserved first and control characters are sanitized.
        let failing_obs = check
            .observations()
            .iter()
            .find(|obs| obs.key == "machine-m-failing-0")
            .expect("failing machine observation must be kept");
        assert!(!failing_obs.label.contains('\r'));
        assert!(!failing_obs.label.contains('\n'));
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "machines-not-listed")
        );
    }

    #[test]
    fn parameters_and_inputs_match_sourced_defaults_and_bounds() {
        assert_eq!(PERMISSIONS, ["Machine.Read.All", "Vulnerability.Read.All"]);
        assert!(MAX_DB_AGE_DAYS.default.is_none());
        assert_eq!(INTERNET_FACING_MAX_SCAN_HOURS.kind, Kind::Label);
        assert_eq!(
            INTERNET_FACING_MAX_SCAN_HOURS.default.map(|d| d.value),
            Some(Fixed::Hours(24))
        );
        assert_eq!(
            INTERNAL_MAX_SCAN_DAYS.default.map(|d| d.value),
            Some(Fixed::Days(14))
        );
        assert_eq!(PARAMETER_INPUTS.len(), PARAMETERS.parameters.len());
        let hours_input = PARAMETER_INPUTS
            .iter()
            .find(|entry| entry.key == INTERNET_FACING_MAX_SCAN_HOURS.key)
            .expect("internet_facing_max_scan_hours input exists");
        assert_eq!(hours_input.input.control, Control::Hours);
        assert_eq!(hours_input.input.bounds, Some(Bounds { min: 1, max: None }));
        assert!(MAX_DB_AGE_DAYS.accepts(&Value::Days { days: 1 }));
        assert!(!MAX_DB_AGE_DAYS.accepts(&Value::Days { days: 0 }));
        assert!(INTERNET_FACING_MAX_SCAN_HOURS.accepts(&Value::Label {
            label: "1".to_owned(),
        }));
        assert!(!INTERNET_FACING_MAX_SCAN_HOURS.accepts(&Value::Label {
            label: "0".to_owned(),
        }));
        assert!(INTERNET_FACING_MAX_SCAN_HOURS.accepts(&Value::Label {
            label: u32::MAX.to_string(),
        }));
        assert!(!INTERNET_FACING_MAX_SCAN_HOURS.accepts(&Value::Count { count: 24 }));
        assert!(INTERNAL_MAX_SCAN_DAYS.accepts(&Value::Days { days: 14 }));
        assert!(!INTERNAL_MAX_SCAN_DAYS.accepts(&Value::Days { days: 0 }));
    }

    #[test]
    fn unknown_or_insufficient_onboarding_status_fails_closed() {
        let observed_at = now();
        let ts = settings_with_db_days(7);

        // Missing, blank, InsufficientInfo, and unrecognized onboardingStatus values must fail
        // closed as InsufficientEvidence (never silently skipped as non-onboarded).
        for bad_status in [
            None,
            Some(""),
            Some("InsufficientInfo"),
            Some("FutureOnboardingState"),
        ] {
            let mut inputs = healthy_inputs(observed_at);
            let mut unknown = onboarded_machine(
                "m-unknown-onb",
                "unknown-onb.corp.example",
                Some("Active"),
                Some(observed_at - Duration::hours(1)),
                &[],
            );
            unknown.onboarding_status = bad_status.map(str::to_owned);
            inputs.machines.push(unknown);

            verify_portable_round_trip(&inputs, &ts, Outcome::InsufficientEvidence);
            let assessment = assess(&inputs, &Settings::from_test_settings(&ts).unwrap());
            assert_eq!(
                assessment.unknown_onboarding_machines, 1,
                "status={bad_status:?}"
            );
            assert_eq!(assessment.onboarded_machines, 2);
        }

        // Documented non-onboarded values (CanBeOnboarded, Unsupported) remain cleanly skipped.
        let mut with_known_non_onboarded = healthy_inputs(observed_at);
        for (id, status) in [
            ("m-can-onboard", "CanBeOnboarded"),
            ("m-unsupported", "Unsupported"),
        ] {
            let mut extra = onboarded_machine(id, &format!("{id}.corp.example"), None, None, &[]);
            extra.onboarding_status = Some(status.to_owned());
            with_known_non_onboarded.machines.push(extra);
        }
        verify_portable_round_trip(&with_known_non_onboarded, &ts, Outcome::Passed);
        let skipped_assessment = assess(
            &with_known_non_onboarded,
            &Settings::from_test_settings(&ts).unwrap(),
        );
        assert_eq!(skipped_assessment.non_onboarded_machines, 2);
        assert_eq!(skipped_assessment.unknown_onboarding_machines, 0);

        // Confirmed machine failure still returns Failed even alongside unknown onboardingStatus.
        let mut failing_plus_unknown = healthy_inputs(observed_at);
        failing_plus_unknown.machines[0].health_status = Some("NoSensorData".to_owned());
        let mut unknown = onboarded_machine(
            "m-unknown-with-fail",
            "unknown-fail.corp.example",
            None,
            None,
            &[],
        );
        unknown.onboarding_status = None;
        failing_plus_unknown.machines.push(unknown);
        verify_portable_round_trip(&failing_plus_unknown, &ts, Outcome::Failed);

        // Tampered JudgedInputs with overflowing onboarded + unknown_onboarding or non-zero when
        // unjudged is rejected by consistent() and JUDGE.
        for tampered in [
            JudgedInputs {
                judged: false,
                unknown_onboarding_machines: 1,
                ..JudgedInputs::default()
            },
            JudgedInputs {
                judged: true,
                onboarded_machines: u32::MAX,
                unknown_onboarding_machines: 1,
                unhealthy_machines: u32::MAX,
                ..JudgedInputs::default()
            },
        ] {
            assert!(!tampered.consistent(observed_at));
            assert_eq!(
                (JUDGE.judge)(&Judged {
                    settings: ts.clone(),
                    judged: &serde_json::to_value(&tampered).unwrap(),
                    finished_at: observed_at,
                }),
                None
            );
        }
    }

    #[test]
    fn failing_machine_beats_invalid_updated_on() {
        let observed_at = now();
        let ts = settings_with_db_days(7);

        // Confirmed unhealthy machine + omitted CVE updatedOn -> Failed (not downgraded).
        let mut unhealthy_and_invalid = healthy_inputs(observed_at);
        unhealthy_and_invalid.machines[0].health_status = Some("NoSensorData".to_owned());
        unhealthy_and_invalid
            .vulnerabilities
            .push(VulnerabilityEntry {
                id: "CVE-2026-41099".to_owned(),
                published_on: Some(observed_at - Duration::days(1)),
                updated_on: None,
                updated_on_invalid: false,
            });
        verify_portable_round_trip(&unhealthy_and_invalid, &ts, Outcome::Failed);

        // Confirmed stale machine + omitted CVE updatedOn -> Failed.
        let mut stale_and_invalid = healthy_inputs(observed_at);
        stale_and_invalid.machines[0].last_seen = Some(observed_at - Duration::hours(48));
        stale_and_invalid.vulnerabilities.push(VulnerabilityEntry {
            id: "CVE-2026-41100".to_owned(),
            published_on: Some(observed_at - Duration::days(1)),
            updated_on: None,
            updated_on_invalid: false,
        });
        verify_portable_round_trip(&stale_and_invalid, &ts, Outcome::Failed);

        // Healthy machines + omitted CVE updatedOn -> InsufficientEvidence.
        let mut healthy_and_invalid = healthy_inputs(observed_at);
        healthy_and_invalid
            .vulnerabilities
            .push(VulnerabilityEntry {
                id: "CVE-2026-41101".to_owned(),
                published_on: Some(observed_at - Duration::days(1)),
                updated_on: None,
                updated_on_invalid: false,
            });
        verify_portable_round_trip(&healthy_and_invalid, &ts, Outcome::InsufficientEvidence);
    }

    #[test]
    fn future_timestamps_fail_closed_never_pass_as_fresh() {
        let observed_at = now();
        let future = DateTime::parse_from_rfc3339("2099-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ts = settings_with_db_days(7);

        // 1. Future machine lastSeen -> LastSeenUnknown -> InsufficientEvidence.
        let mut future_machine = healthy_inputs(observed_at);
        future_machine.machines[0].last_seen = Some(future);
        verify_portable_round_trip(&future_machine, &ts, Outcome::InsufficientEvidence);
        let fm_assessment = assess(&future_machine, &Settings::from_test_settings(&ts).unwrap());
        assert_eq!(
            fm_assessment.machines[0].standing,
            MachineStanding::LastSeenUnknown
        );

        // 2. Future CVE updatedOn -> invalid_updated_on += 1 -> InsufficientEvidence.
        let mut future_cve = healthy_inputs(observed_at);
        future_cve.vulnerabilities = vec![fresh_cve("CVE-2099-00001", future)];
        verify_portable_round_trip(&future_cve, &ts, Outcome::InsufficientEvidence);
        let fc_assessment = assess(&future_cve, &Settings::from_test_settings(&ts).unwrap());
        assert_eq!(fc_assessment.invalid_updated_on, 1);
        assert_eq!(fc_assessment.newest_db_updated_on, None);
        assert_eq!(
            fc_assessment.database_freshness,
            DatabaseFreshness::InvalidTimestamp
        );

        // 3. Future kb_last_modified -> discarded from newest_db_updated_on and invalid_updated_on += 1.
        let mut future_kb = healthy_inputs(observed_at);
        future_kb.vulnerabilities.clear();
        future_kb.kb_last_modified = Some(future);
        verify_portable_round_trip(&future_kb, &ts, Outcome::InsufficientEvidence);
        let kb_assessment = assess(&future_kb, &Settings::from_test_settings(&ts).unwrap());
        assert_eq!(kb_assessment.invalid_updated_on, 1);
        assert_eq!(kb_assessment.newest_db_updated_on, None);
        assert_eq!(
            kb_assessment.database_freshness,
            DatabaseFreshness::InvalidTimestamp
        );

        // 4. Future vulnerabilities_queried_since -> dropped to None -> QueryWindowInsufficient.
        let mut future_query = healthy_inputs(observed_at);
        future_query.vulnerabilities.clear();
        future_query.vulnerabilities_queried_since = Some(future);
        verify_portable_round_trip(&future_query, &ts, Outcome::InsufficientEvidence);
        let fq_assessment = assess(&future_query, &Settings::from_test_settings(&ts).unwrap());
        assert_eq!(fq_assessment.vulnerabilities_queried_since, None);
        assert_eq!(
            fq_assessment.database_freshness,
            DatabaseFreshness::QueryWindowInsufficient
        );

        // 5. Tampered JudgedInputs carrying any of the 4 future timestamps > finished_at is rejected.
        for tampered in [
            JudgedInputs {
                judged: true,
                onboarded_machines: 1,
                internet_facing_active: 1,
                oldest_internet_facing_last_seen: Some(future),
                ..JudgedInputs::default()
            },
            JudgedInputs {
                judged: true,
                onboarded_machines: 1,
                internal_active: 1,
                oldest_internal_last_seen: Some(future),
                ..JudgedInputs::default()
            },
            JudgedInputs {
                judged: true,
                onboarded_machines: 1,
                internal_active: 1,
                oldest_internal_last_seen: Some(observed_at),
                vulnerabilities_queried_since: Some(future),
                ..JudgedInputs::default()
            },
            JudgedInputs {
                judged: true,
                onboarded_machines: 1,
                internal_active: 1,
                oldest_internal_last_seen: Some(observed_at),
                newest_db_updated_on: Some(future),
                ..JudgedInputs::default()
            },
        ] {
            assert!(!tampered.consistent(observed_at));
            assert_eq!(
                (JUDGE.judge)(&Judged {
                    settings: ts.clone(),
                    judged: &serde_json::to_value(&tampered).unwrap(),
                    finished_at: observed_at,
                }),
                None
            );
        }
    }
}
