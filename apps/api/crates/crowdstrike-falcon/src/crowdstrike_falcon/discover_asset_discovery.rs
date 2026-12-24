//! CrowdStrike Falcon Discover and Network Scan automated asset discovery rule (`IAN-507`, `ISM-1807`).
//!
//! Evaluates Falcon Discover host discovery entities (`GET /discover/combined/hosts/v1`) and
//! optional Falcon Network Scan configurations and scan runs (`GET /netscan/queries/scans/v1`,
//! `GET /netscan/entities/scans/v1`, `GET /netscan/queries/scan-runs/v1`,
//! `GET /netscan/entities/scan-runs/v1`) as pure functions of what one run read.
//!
//! Compact `O(1)` judged inputs ([`JudgedInputs`]) travel on every [`CheckResult`] so both
//! [`RuleReceipt::replay`] and portable replay (`portable::verify_judged`) reproduce the verdict
//! offline without network or database access.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use super::rule_support::{self, checked_inc};
use super::rules::{
    ASSETS_SCOPE, COLLECTOR_VERSION, DiscoverHost, Inputs, MAX_CLOCK_SKEW, NETWORK_SCANNING_SCOPE,
    NetworkScan, NetworkScanRun, Outcome, SOURCE, SourceError, coverage_reason, latest_by_id,
    rebuilt_coverage, source_error_detail,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Fixed, Kind, MAX_DAYS, Parameter, ParameterInput,
        RuleParameterInput, RuleParameters, Settings, Sourced,
    },
};

pub const RULE_ID: &str = "crowdstrike-falcon-discover-asset-discovery";
pub const RULE_VERSION: &str = "crowdstrike-falcon-discover-asset-discovery@1";
pub const SCOPES: [&str; 2] = [ASSETS_SCOPE, NETWORK_SCANNING_SCOPE];

/// Default maximum asset discovery age in whole days, matching ACSC ISM-1807 ("at least fortnightly").
pub const DEFAULT_MAX_DISCOVERY_AGE_DAYS: u16 = 14;

/// Research parameter names reported in `missing_parameters` and observations.
pub const MAX_DISCOVERY_AGE_DAYS_PARAMETER: &str = "maxDiscoveryAgeDays";
pub const REQUIRE_NETWORK_SCANS_PARAMETER: &str = "requireNetworkScans";

/// Plain-language partial-coverage statement attached to every check record.
pub const COVERAGE_BOUNDARY_DETAIL: &str = "Partial coverage: CrowdStrike Falcon Discover and Falcon Network Scan discover assets on internal network segments visible to Falcon sensors and configured Network Scan zones only; external internet-facing asset discovery requires external attack surface management (ASM) or a dedicated external scanner.";

pub const MAX_DISCOVERY_AGE_DAYS: Parameter = Parameter {
    key: "max_discovery_age_days",
    label: "Maximum asset discovery age",
    description: "Maximum age in whole days for Falcon Discover host discovery and required Network Scan runs.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_MAX_DISCOVERY_AGE_DAYS),
        source: "ACSC Information Security Manual (Essential Eight)",
        version: "ISM-1807 (v2026.09.4)",
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days",
    ignore_case: false,
};

pub const REQUIRE_NETWORK_SCANS: Parameter = Parameter {
    key: "require_network_scans",
    label: "Require Falcon Network Scans",
    description: "Whether recurring scheduled CrowdStrike Falcon Network Scans must also have a completed scan run within the discovery window.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[MAX_DISCOVERY_AGE_DAYS, REQUIRE_NETWORK_SCANS],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_DISCOVERY_AGE_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: REQUIRE_NETWORK_SCANS.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
];

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::CrowdstrikeFalcon,
    permissions: &SCOPES,
    check_prefix: RULE_ID,
    record_addressed: true,
    title: "CrowdStrike Falcon Discover and Network Scan perform automated asset discovery at least fortnightly",
    statement: "CrowdStrike Falcon Discover (and recurring scheduled Falcon Network Scans when required) must record automated asset discovery within the operator's discovery age window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Falcon Discover host discovery entities (GET /discover/combined/hosts/v1) and optional Falcon Network Scan configurations and scan runs (GET /netscan/queries/scans/v1, /netscan/entities/scans/v1, /netscan/queries/scan-runs/v1, /netscan/entities/scan-runs/v1). Covers internal network segments visible to Falcon sensors and configured Network Scan zones only; external internet-facing discovery requires external ASM or a dedicated scanner.",
    how_to_fix: "Ensure Falcon Discover sensors report active asset discovery within the configured window and that every recurring scheduled Falcon Network Scan completes a scan run within the window when network scans are required. When evidence is insufficient, grant the API client Assets: READ (and Network scanning: READ when network scans are required), confirm Falcon Discover is licensed, configure settings on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads Falcon Discover host discovery entities (entity_type, last_seen_timestamp, first_discoverer_aid, last_discoverer_aid) and optional Falcon Network Scan configurations and scan runs to verify automated asset discovery occurred within max_discovery_age_days (default 14 days per ISM-1807).",
        passes_when: "Falcon Discover hosts (and Falcon Network Scans when require_network_scans is true) were read in full, settings are configured, every Discover host has a recognized entity_type and valid non-future last_seen_timestamp with at least one host seen within max_discovery_age_days, and when require_network_scans is true at least one recurring scheduled Network Scan exists and every recurring scheduled Network Scan has a completed (done) run within max_discovery_age_days.",
        fails_when: "Listings completed in full, settings are configured, and zero Discover hosts were seen within max_discovery_age_days (with no ambiguous host entity types or timestamps), or require_network_scans is true and either zero recurring scheduled Network Scans exist or a recurring scheduled Network Scan has no completed (done) run within max_discovery_age_days.",
        insufficient_when: "Assets: READ is missing or Falcon Discover is unlicensed (HTTP 403), Network scanning: READ is missing or Network Scan failed when require_network_scans is true, credentials are refused (HTTP 401), HTTP 429 exceeded retries, pagination truncated or looped, required settings are unset, or host/scan/scan-run types, schedules, timestamps, or statuses are missing, unrecognized, or inconsistent.",
        ..RuleVersion::BASE
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_discover,
};

pub fn require_network_scans(settings: &Settings) -> Option<bool> {
    test_settings::parse_bool_setting(settings, REQUIRE_NETWORK_SCANS.key)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub max_discovery_age_days: Option<u16>,
    pub require_network_scans: Option<bool>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            max_discovery_age_days: settings.days(MAX_DISCOVERY_AGE_DAYS.key),
            require_network_scans: require_network_scans(settings),
        }
    }
}

/// Evaluation standing for one Falcon Network Scan configuration (`nvaapi.Scan`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkScanStanding {
    /// Recurring scheduled scan has a completed (`done`) run within `maxDiscoveryAgeDays`.
    Current,
    /// Recurring scheduled scan has completed (`done`) run(s), all older than `maxDiscoveryAgeDays`.
    Stale,
    /// Recurring scheduled scan has no completed (`done`) run.
    NoCompletedRun,
    /// Scan is not actively recurring (`not_scheduled`, `once`, or expired `scheduling.end_date`).
    NotScheduled,
    /// Scan type, frequency, scheduling frequency, or end date was missing, unrecognized, or
    /// contradictory.
    ScheduleUnknown,
    /// Recurring scheduled scan lacks a fresh completed run and has a run with unknown status or
    /// missing/inconsistent/future timestamps.
    RunUnknown,
    /// Recurring scheduled scan could not be judged because `maxDiscoveryAgeDays` is unset or
    /// invalid.
    NotDecided,
}

/// Per-scan evidence stored on the full assessment and rendered into observations.
/// Never contains scan authentication credentials or secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkScanResult {
    pub id: String,
    pub name: Option<String>,
    #[serde(default)]
    pub frequency: Option<String>,
    #[serde(default)]
    pub scan_type: Option<String>,
    pub scheduled: Option<bool>,
    pub latest_run_id: Option<String>,
    pub latest_run_status: Option<String>,
    pub latest_run_timestamp: Option<DateTime<Utc>>,
    pub latest_completed_at: Option<DateTime<Utc>>,
    pub standing: NetworkScanStanding,
    pub reason: String,
}

/// Full assessment stored in [`RuleReceipt`] for offline replay and inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub discover_complete: bool,
    pub total_hosts: u32,
    pub managed_hosts: u32,
    pub unmanaged_hosts: u32,
    pub unsupported_hosts: u32,
    pub other_entity_type_hosts: u32,
    pub fresh_hosts: u32,
    pub hosts_without_last_seen: u32,
    #[serde(default)]
    pub hosts_future_last_seen: u32,
    pub newest_last_seen_timestamp: Option<DateTime<Utc>>,
    pub sensor_discovered_hosts: u32,
    pub fresh_sensor_discovered_hosts: u32,
    pub network_scans_evaluated: bool,
    pub network_scans_scope_denied: bool,
    pub enabled_network_scans: u32,
    pub current_network_scans: u32,
    pub stale_network_scans: u32,
    pub missing_run_network_scans: u32,
    pub undecided_network_scans: u32,
    pub disabled_network_scans: u32,
    pub unattributed_or_corrupt_runs: u32,
    pub network_scans: Vec<NetworkScanResult>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any fleet size while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub discover_complete: bool,
    pub netscan_complete: bool,
    pub netscan_auth_failed: bool,
    pub managed_hosts: u32,
    pub unmanaged_hosts: u32,
    pub unsupported_hosts: u32,
    pub other_entity_type_hosts: u32,
    pub hosts_with_last_seen: u32,
    pub hosts_without_last_seen: u32,
    pub hosts_future_last_seen: u32,
    pub recognized_hosts_with_valid_last_seen: u32,
    pub newest_last_seen_timestamp: Option<DateTime<Utc>>,
    pub sensor_discovered_hosts_with_last_seen: u32,
    pub newest_sensor_discovered_last_seen: Option<DateTime<Utc>>,
    pub enabled_scans_completed_clean: u32,
    pub oldest_clean_completed_at: Option<DateTime<Utc>>,
    pub enabled_scans_completed_with_undecided_run: u32,
    pub oldest_ambiguous_completed_at: Option<DateTime<Utc>>,
    pub enabled_scans_without_completed_run: u32,
    pub enabled_scans_undecided_without_completed_run: u32,
    pub disabled_scans: u32,
    pub unknown_enabled_scans: u32,
    pub unattributed_or_corrupt_runs: u32,
}

fn within_clock_skew(ts: DateTime<Utc>, observed_at: DateTime<Utc>) -> bool {
    ts.signed_duration_since(observed_at) <= MAX_CLOCK_SKEW
}

impl JudgedInputs {
    /// Verifies structural consistency, forward clock-skew bounds, and checked-arithmetic overflow
    /// safety on replayed inputs.
    pub fn consistent(&self, observed_at: DateTime<Utc>) -> bool {
        if self.netscan_complete && self.netscan_auth_failed {
            return false;
        }
        if !self.discover_complete {
            let discover_zero = self.managed_hosts == 0
                && self.unmanaged_hosts == 0
                && self.unsupported_hosts == 0
                && self.other_entity_type_hosts == 0
                && self.hosts_with_last_seen == 0
                && self.hosts_without_last_seen == 0
                && self.hosts_future_last_seen == 0
                && self.recognized_hosts_with_valid_last_seen == 0
                && self.newest_last_seen_timestamp.is_none()
                && self.sensor_discovered_hosts_with_last_seen == 0
                && self.newest_sensor_discovered_last_seen.is_none();
            if !discover_zero {
                return false;
            }
        } else {
            let Some(recognized) = self
                .managed_hosts
                .checked_add(self.unmanaged_hosts)
                .and_then(|n| n.checked_add(self.unsupported_hosts))
            else {
                return false;
            };
            let Some(total_by_type) = recognized.checked_add(self.other_entity_type_hosts) else {
                return false;
            };
            let Some(total_by_seen) = self
                .hosts_with_last_seen
                .checked_add(self.hosts_without_last_seen)
                .and_then(|n| n.checked_add(self.hosts_future_last_seen))
            else {
                return false;
            };
            if total_by_type != total_by_seen {
                return false;
            }
            if self.recognized_hosts_with_valid_last_seen > recognized
                || self.recognized_hosts_with_valid_last_seen > self.hosts_with_last_seen
                || self.hosts_with_last_seen - self.recognized_hosts_with_valid_last_seen
                    > self.other_entity_type_hosts
            {
                return false;
            }
            if (self.recognized_hosts_with_valid_last_seen > 0)
                != self.newest_last_seen_timestamp.is_some()
            {
                return false;
            }
            if self
                .newest_last_seen_timestamp
                .is_some_and(|ts| !within_clock_skew(ts, observed_at))
            {
                return false;
            }
            if self.sensor_discovered_hosts_with_last_seen
                > self.recognized_hosts_with_valid_last_seen
            {
                return false;
            }
            if (self.sensor_discovered_hosts_with_last_seen > 0)
                != self.newest_sensor_discovered_last_seen.is_some()
            {
                return false;
            }
            if self
                .newest_sensor_discovered_last_seen
                .is_some_and(|ts| !within_clock_skew(ts, observed_at))
            {
                return false;
            }
            if let (Some(sensor_ts), Some(newest_ts)) = (
                self.newest_sensor_discovered_last_seen,
                self.newest_last_seen_timestamp,
            ) && sensor_ts > newest_ts
            {
                return false;
            }
        }

        if !self.netscan_complete {
            let netscan_zero = self.enabled_scans_completed_clean == 0
                && self.oldest_clean_completed_at.is_none()
                && self.enabled_scans_completed_with_undecided_run == 0
                && self.oldest_ambiguous_completed_at.is_none()
                && self.enabled_scans_without_completed_run == 0
                && self.enabled_scans_undecided_without_completed_run == 0
                && self.disabled_scans == 0
                && self.unknown_enabled_scans == 0
                && self.unattributed_or_corrupt_runs == 0;
            if !netscan_zero {
                return false;
            }
        } else {
            if (self.enabled_scans_completed_clean > 0) != self.oldest_clean_completed_at.is_some()
            {
                return false;
            }
            if self
                .oldest_clean_completed_at
                .is_some_and(|ts| !within_clock_skew(ts, observed_at))
            {
                return false;
            }
            if (self.enabled_scans_completed_with_undecided_run > 0)
                != self.oldest_ambiguous_completed_at.is_some()
            {
                return false;
            }
            if self
                .oldest_ambiguous_completed_at
                .is_some_and(|ts| !within_clock_skew(ts, observed_at))
            {
                return false;
            }
            let total_scans_ok = self
                .enabled_scans_completed_clean
                .checked_add(self.enabled_scans_completed_with_undecided_run)
                .and_then(|n| n.checked_add(self.enabled_scans_without_completed_run))
                .and_then(|n| n.checked_add(self.enabled_scans_undecided_without_completed_run))
                .and_then(|n| n.checked_add(self.disabled_scans))
                .and_then(|n| n.checked_add(self.unknown_enabled_scans))
                .is_some();
            if !total_scans_ok {
                return false;
            }
        }
        true
    }

    /// Recomputes the contract outcome deterministically from the compact judged inputs and
    /// recorded operator settings.
    pub fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.consistent(observed_at) {
            return None;
        }
        if !self.discover_complete || self.netscan_auth_failed {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(days) = parameters.max_discovery_age_days.filter(|&days| days >= 1) else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let Some(require_netscan) = parameters.require_network_scans else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        if require_netscan && !self.netscan_complete {
            return Some(ContractOutcome::InsufficientEvidence);
        }

        let discover_fresh = self
            .newest_last_seen_timestamp
            .is_some_and(|ts| observed_at.signed_duration_since(ts) <= window);
        let discover_has_ambiguous_hosts = self.hosts_without_last_seen > 0
            || self.hosts_future_last_seen > 0
            || self.other_entity_type_hosts > 0;
        let discover_failed = !discover_fresh && !discover_has_ambiguous_hosts;
        let discover_undecided = discover_has_ambiguous_hosts;

        let (netscan_failed, netscan_undecided) = if !require_netscan {
            (false, false)
        } else {
            let total_enabled = self
                .enabled_scans_completed_clean
                .checked_add(self.enabled_scans_completed_with_undecided_run)?
                .checked_add(self.enabled_scans_without_completed_run)?
                .checked_add(self.enabled_scans_undecided_without_completed_run)?;
            let any_clean_stale = self
                .oldest_clean_completed_at
                .is_some_and(|ts| observed_at.signed_duration_since(ts) > window);
            let any_ambiguous_stale = self
                .oldest_ambiguous_completed_at
                .is_some_and(|ts| observed_at.signed_duration_since(ts) > window);
            let failed = (total_enabled == 0 && self.unknown_enabled_scans == 0)
                || self.enabled_scans_without_completed_run > 0
                || any_clean_stale;
            let undecided = self.unknown_enabled_scans > 0
                || self.unattributed_or_corrupt_runs > 0
                || self.enabled_scans_undecided_without_completed_run > 0
                || any_ambiguous_stale;
            (failed, undecided)
        };

        Some(if discover_failed || netscan_failed {
            ContractOutcome::Failed
        } else if discover_undecided || netscan_undecided {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleReceipt {
    pub rule_version: String,
    pub parameters: Parameters,
    pub assessment: Assessment,
}

impl RuleReceipt {
    pub fn new(inputs: &Inputs, settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let assessment = assess_parameters(inputs, &parameters);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            parameters,
            assessment,
        }
    }

    pub fn replay(&self, inputs: &Inputs, settings: &Settings) -> Assessment {
        assess(inputs, settings)
    }

    pub fn replay_recorded(&self, inputs: &Inputs) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(inputs, &self.parameters).outcome)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanScheduleState {
    ActiveScheduled,
    NotScheduled,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunKind {
    Completed(DateTime<Utc>),
    NotCompleted,
    Undecided,
}

fn has_sensor_discoverer(host: &DiscoverHost) -> bool {
    host.first_discoverer_aid
        .as_deref()
        .is_some_and(|aid| !aid.trim().is_empty())
        || host
            .last_discoverer_aid
            .as_deref()
            .is_some_and(|aid| !aid.trim().is_empty())
}

/// Classifies an `nvaapi.Scan` schedule conservatively from CrowdStrike's published fields.
/// Any missing, unrecognized, contradictory, or unparseable scheduling field yields `Unknown`.
fn classify_scan_schedule(scan: &NetworkScan, observed_at: DateTime<Utc>) -> ScanScheduleState {
    let Some(scan_type) = scan
        .scan_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return ScanScheduleState::Unknown;
    };
    if !matches!(scan_type.as_str(), "discovery" | "assessment") {
        return ScanScheduleState::Unknown;
    }

    let Some(frequency) = scan
        .frequency
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return ScanScheduleState::Unknown;
    };
    let candidate = match frequency.as_str() {
        "daily" | "weekly" | "biweekly" | "monthly" => ScanScheduleState::ActiveScheduled,
        "not_scheduled" | "once" => ScanScheduleState::NotScheduled,
        _ => return ScanScheduleState::Unknown,
    };

    if let Some(sched_freq) = scan
        .scheduling_frequency
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    {
        let sched_state = match sched_freq.as_str() {
            "daily" | "weekly" | "biweekly" | "monthly" => ScanScheduleState::ActiveScheduled,
            "not_scheduled" | "one-time" | "once" => ScanScheduleState::NotScheduled,
            _ => return ScanScheduleState::Unknown,
        };
        if sched_state != candidate {
            return ScanScheduleState::Unknown;
        }
    }

    if let Some(raw_end) = scan
        .scheduling_end_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(end_dt) = DateTime::parse_from_rfc3339(raw_end) {
            if end_dt.with_timezone(&Utc) < observed_at {
                return ScanScheduleState::NotScheduled;
            }
        } else if raw_end.len() == 10
            && let Ok(end_date) = NaiveDate::parse_from_str(raw_end, "%Y-%m-%d")
        {
            if end_date < observed_at.date_naive() {
                return ScanScheduleState::NotScheduled;
            }
        } else {
            return ScanScheduleState::Unknown;
        }
    }

    candidate
}

/// Identifies documented ad-hoc / on-demand `nvaapi.ScanRun` records whose `scan_id` is empty.
fn is_adhoc_scan_run(run: &NetworkScanRun) -> bool {
    let has_scan_id = run
        .scan_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|id| !id.is_empty());
    if has_scan_id {
        return false;
    }
    match run
        .trigger_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("on-demand" | "one-time") => true,
        None => run.has_config,
        Some(_) => false,
    }
}

/// Display-only timestamp for sorting scan runs in observations; never used to judge completion.
fn run_display_timestamp(run: &NetworkScanRun) -> Option<DateTime<Utc>> {
    run.completed_at.or(run.started_at)
}

fn run_has_impossible_timestamps(run: &NetworkScanRun, observed_at: DateTime<Utc>) -> bool {
    let inverted = run
        .started_at
        .zip(run.completed_at)
        .is_some_and(|(start, end)| end < start);
    let future_start = run
        .started_at
        .is_some_and(|ts| !within_clock_skew(ts, observed_at));
    let future_end = run
        .completed_at
        .is_some_and(|ts| !within_clock_skew(ts, observed_at));
    inverted || future_start || future_end
}

fn classify_scan_run(run: &NetworkScanRun, observed_at: DateTime<Utc>) -> RunKind {
    if run_has_impossible_timestamps(run, observed_at) {
        return RunKind::Undecided;
    }
    let Some(status) = run
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return RunKind::Undecided;
    };
    match status.as_str() {
        "done" => match run.completed_at {
            Some(end_ts) => RunKind::Completed(end_ts),
            None => RunKind::Undecided,
        },
        "created" | "pending" | "running" | "cancel_pending" | "canceled" | "error" => {
            RunKind::NotCompleted
        }
        _ => RunKind::Undecided,
    }
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let max_age_days = parameters.max_discovery_age_days.filter(|&days| days >= 1);
    let window = max_age_days.and_then(|days| Duration::try_days(i64::from(days)));

    let mut missing_parameters = Vec::new();
    if window.is_none() {
        missing_parameters.push(MAX_DISCOVERY_AGE_DAYS_PARAMETER.to_owned());
    }
    if parameters.require_network_scans.is_none() {
        missing_parameters.push(REQUIRE_NETWORK_SCANS_PARAMETER.to_owned());
    }

    let discover_complete = inputs.discover_hosts_error.is_none();
    let netscan_complete = inputs.netscan_error.is_none();
    let netscan_auth_failed = inputs.netscan_error == Some(SourceError::Authentication);
    let netscan_scope_denied = inputs.netscan_error == Some(SourceError::ScopeDenied);

    let mut judged = JudgedInputs {
        discover_complete,
        netscan_complete,
        netscan_auth_failed,
        ..JudgedInputs::default()
    };

    let mut overflow = false;
    let mut fresh_hosts = 0u32;
    let mut sensor_discovered_hosts = 0u32;
    let mut fresh_sensor_discovered_hosts = 0u32;

    if discover_complete {
        let hosts = latest_by_id(&inputs.discover_hosts, |host| host.id.as_str());
        for host in hosts {
            let entity = host
                .entity_type
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase);
            let recognized_entity = match entity.as_deref() {
                Some("managed") => {
                    if !checked_inc(&mut judged.managed_hosts) {
                        overflow = true;
                    }
                    true
                }
                Some("unmanaged") => {
                    if !checked_inc(&mut judged.unmanaged_hosts) {
                        overflow = true;
                    }
                    true
                }
                Some("unsupported") => {
                    if !checked_inc(&mut judged.unsupported_hosts) {
                        overflow = true;
                    }
                    true
                }
                _ => {
                    if !checked_inc(&mut judged.other_entity_type_hosts) {
                        overflow = true;
                    }
                    false
                }
            };

            let sensor_discovered = has_sensor_discoverer(host);
            if sensor_discovered && !checked_inc(&mut sensor_discovered_hosts) {
                overflow = true;
            }

            match host.last_seen_timestamp {
                Some(ts) if within_clock_skew(ts, inputs.observed_at) => {
                    if !checked_inc(&mut judged.hosts_with_last_seen) {
                        overflow = true;
                    }
                    if recognized_entity {
                        if !checked_inc(&mut judged.recognized_hosts_with_valid_last_seen) {
                            overflow = true;
                        }
                        judged.newest_last_seen_timestamp = Some(
                            judged
                                .newest_last_seen_timestamp
                                .map_or(ts, |newest| newest.max(ts)),
                        );
                        let is_fresh = window
                            .is_some_and(|w| inputs.observed_at.signed_duration_since(ts) <= w);
                        if is_fresh && !checked_inc(&mut fresh_hosts) {
                            overflow = true;
                        }
                        if sensor_discovered {
                            if !checked_inc(&mut judged.sensor_discovered_hosts_with_last_seen) {
                                overflow = true;
                            }
                            judged.newest_sensor_discovered_last_seen = Some(
                                judged
                                    .newest_sensor_discovered_last_seen
                                    .map_or(ts, |newest| newest.max(ts)),
                            );
                            if is_fresh && !checked_inc(&mut fresh_sensor_discovered_hosts) {
                                overflow = true;
                            }
                        }
                    }
                }
                Some(_) => {
                    if !checked_inc(&mut judged.hosts_future_last_seen) {
                        overflow = true;
                    }
                }
                None => {
                    if !checked_inc(&mut judged.hosts_without_last_seen) {
                        overflow = true;
                    }
                }
            }
        }
    }

    let mut network_scans = Vec::new();
    let mut enabled_network_scans = 0u32;
    let mut current_network_scans = 0u32;
    let mut stale_network_scans = 0u32;
    let mut missing_run_network_scans = 0u32;
    let mut undecided_network_scans = 0u32;

    if netscan_complete {
        let scans = latest_by_id(&inputs.netscan_scans, |scan| scan.id.as_str());
        let runs = latest_by_id(&inputs.netscan_runs, |run| run.id.as_str());
        let mut runs_by_scan: BTreeMap<&str, Vec<&NetworkScanRun>> = BTreeMap::new();
        for run in runs {
            if is_adhoc_scan_run(run) {
                continue;
            }
            let impossible = run_has_impossible_timestamps(run, inputs.observed_at);
            if impossible && !checked_inc(&mut judged.unattributed_or_corrupt_runs) {
                overflow = true;
            }
            match run
                .scan_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
            {
                Some(scan_id) => runs_by_scan.entry(scan_id).or_default().push(run),
                None => {
                    if !impossible && !checked_inc(&mut judged.unattributed_or_corrupt_runs) {
                        overflow = true;
                    }
                }
            }
        }

        for scan in scans {
            let scan_runs: &[&NetworkScanRun] = runs_by_scan
                .get(scan.id.as_str())
                .map_or(&[], Vec::as_slice);
            let latest_run = scan_runs.iter().copied().max_by(|a, b| {
                let ts_a = run_display_timestamp(a);
                let ts_b = run_display_timestamp(b);
                (ts_a.is_some(), ts_a, a.id.as_str()).cmp(&(ts_b.is_some(), ts_b, b.id.as_str()))
            });

            let mut latest_completed_at: Option<DateTime<Utc>> = None;
            let mut has_undecided_run = false;
            for run in scan_runs {
                match classify_scan_run(run, inputs.observed_at) {
                    RunKind::Completed(ts) => {
                        latest_completed_at =
                            Some(latest_completed_at.map_or(ts, |cur| cur.max(ts)));
                    }
                    RunKind::NotCompleted => {}
                    RunKind::Undecided => {
                        has_undecided_run = true;
                    }
                }
            }

            let schedule_state = classify_scan_schedule(scan, inputs.observed_at);
            let (scheduled, standing, reason) = match schedule_state {
                ScanScheduleState::NotScheduled => {
                    if !checked_inc(&mut judged.disabled_scans) {
                        overflow = true;
                    }
                    (
                        Some(false),
                        NetworkScanStanding::NotScheduled,
                        "Network Scan is not on an active recurring schedule.".to_owned(),
                    )
                }
                ScanScheduleState::Unknown => {
                    if !checked_inc(&mut judged.unknown_enabled_scans) {
                        overflow = true;
                    }
                    if !checked_inc(&mut undecided_network_scans) {
                        overflow = true;
                    }
                    (
                        None,
                        NetworkScanStanding::ScheduleUnknown,
                        "Network Scan type, frequency, or schedule end date is missing, unrecognized, or contradictory, so scan requirement is undecided."
                            .to_owned(),
                    )
                }
                ScanScheduleState::ActiveScheduled => {
                    if !checked_inc(&mut enabled_network_scans) {
                        overflow = true;
                    }
                    match (latest_completed_at, has_undecided_run) {
                        (Some(ts), false) => {
                            if !checked_inc(&mut judged.enabled_scans_completed_clean) {
                                overflow = true;
                            }
                            judged.oldest_clean_completed_at = Some(
                                judged
                                    .oldest_clean_completed_at
                                    .map_or(ts, |oldest| oldest.min(ts)),
                            );
                        }
                        (Some(ts), true) => {
                            if !checked_inc(&mut judged.enabled_scans_completed_with_undecided_run)
                            {
                                overflow = true;
                            }
                            judged.oldest_ambiguous_completed_at = Some(
                                judged
                                    .oldest_ambiguous_completed_at
                                    .map_or(ts, |oldest| oldest.min(ts)),
                            );
                        }
                        (None, false) => {
                            if !checked_inc(&mut judged.enabled_scans_without_completed_run) {
                                overflow = true;
                            }
                        }
                        (None, true) => {
                            if !checked_inc(
                                &mut judged.enabled_scans_undecided_without_completed_run,
                            ) {
                                overflow = true;
                            }
                        }
                    }

                    let (standing, reason) = match (latest_completed_at, has_undecided_run, window)
                    {
                        (Some(ts), _, Some(w))
                            if inputs.observed_at.signed_duration_since(ts) <= w =>
                        {
                            if !checked_inc(&mut current_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::Current,
                                "Scheduled Network Scan completed a run within the discovery window."
                                    .to_owned(),
                            )
                        }
                        (_, _, None) => {
                            if !checked_inc(&mut undecided_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::NotDecided,
                                "Waiting for maxDiscoveryAgeDays to be configured.".to_owned(),
                            )
                        }
                        (Some(_), true, Some(_)) => {
                            if !checked_inc(&mut undecided_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::RunUnknown,
                                "Latest completed run is older than the discovery window and another run has an unrecognized status or missing/invalid timestamp."
                                    .to_owned(),
                            )
                        }
                        (Some(_), false, Some(_)) => {
                            if !checked_inc(&mut stale_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::Stale,
                                "Latest completed Network Scan run is older than the discovery window."
                                    .to_owned(),
                            )
                        }
                        (None, true, Some(_)) => {
                            if !checked_inc(&mut undecided_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::RunUnknown,
                                "No valid completed scan run was recorded and at least one run has an unrecognized status or missing/invalid timestamp."
                                    .to_owned(),
                            )
                        }
                        (None, false, Some(_)) => {
                            if !checked_inc(&mut missing_run_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::NoCompletedRun,
                                "Scheduled Network Scan has no completed scan run.".to_owned(),
                            )
                        }
                    };
                    (Some(true), standing, reason)
                }
            };

            network_scans.push(NetworkScanResult {
                id: scan.id.clone(),
                name: scan.name.clone(),
                frequency: scan.frequency.clone(),
                scan_type: scan.scan_type.clone(),
                scheduled,
                latest_run_id: latest_run.map(|run| run.id.clone()),
                latest_run_status: latest_run.and_then(|run| run.status.clone()),
                latest_run_timestamp: latest_run.and_then(run_display_timestamp),
                latest_completed_at,
                standing,
                reason,
            });
        }
    }

    let total_hosts = judged
        .hosts_with_last_seen
        .checked_add(judged.hosts_without_last_seen)
        .and_then(|n| n.checked_add(judged.hosts_future_last_seen))
        .unwrap_or_else(|| {
            overflow = true;
            u32::MAX
        });

    let outcome = if overflow {
        Outcome::InsufficientEvidence
    } else {
        Outcome::from_contract(
            judged
                .outcome(parameters, inputs.observed_at)
                .unwrap_or(ContractOutcome::InsufficientEvidence),
        )
    };

    let observed_any = !inputs.discover_hosts.is_empty()
        || !inputs.netscan_scans.is_empty()
        || !inputs.netscan_runs.is_empty();
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.discover_hosts_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    if let Some(error) = inputs.netscan_error
        && (error == SourceError::Authentication || parameters.require_network_scans == Some(true))
    {
        let netscan_observed = observed_any || discover_complete;
        coverage = coverage.and(netscan_observed, coverage_reason(error));
    }
    if outcome == Outcome::InsufficientEvidence
        && !missing_parameters.is_empty()
        && coverage.state() == CoverageState::Complete
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }

    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            discover_complete,
            total_hosts,
            managed_hosts: judged.managed_hosts,
            unmanaged_hosts: judged.unmanaged_hosts,
            unsupported_hosts: judged.unsupported_hosts,
            other_entity_type_hosts: judged.other_entity_type_hosts,
            fresh_hosts,
            hosts_without_last_seen: judged.hosts_without_last_seen,
            hosts_future_last_seen: judged.hosts_future_last_seen,
            newest_last_seen_timestamp: judged.newest_last_seen_timestamp,
            sensor_discovered_hosts,
            fresh_sensor_discovered_hosts,
            network_scans_evaluated: netscan_complete,
            network_scans_scope_denied: netscan_scope_denied,
            enabled_network_scans,
            current_network_scans,
            stale_network_scans,
            missing_run_network_scans,
            undecided_network_scans,
            disabled_network_scans: judged.disabled_scans,
            unattributed_or_corrupt_runs: judged.unattributed_or_corrupt_runs,
            network_scans,
        },
        judged,
    )
}

pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    assess_parameters(inputs, &Parameters::from_settings(settings))
}

pub fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_discover(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    inputs.outcome(
        &Parameters::from_settings(&judged.settings),
        judged.finished_at,
    )
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|name| match name.as_str() {
            MAX_DISCOVERY_AGE_DAYS_PARAMETER => Some(MAX_DISCOVERY_AGE_DAYS.key),
            REQUIRE_NETWORK_SCANS_PARAMETER => Some(REQUIRE_NETWORK_SCANS.key),
            _ => None,
        })
        .collect()
}

fn scan_observation(scan: &NetworkScanResult, observed_at: DateTime<Utc>) -> Observation {
    let display_name = scan
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(&scan.id);
    let schedule_text = match scan.scheduled {
        Some(true) => "scheduled",
        Some(false) => "not_scheduled",
        None => "unknown",
    };
    Observation {
        key: format!("network-scan-{}", scan.id),
        label: format!("Network Scan {display_name}"),
        detail: format!(
            "Scan ID {}; name {}; type {}; frequency {}; schedule {schedule_text}; latest run status {}; latest run timestamp {}; latest completed {}. {}",
            scan.id,
            scan.name.as_deref().unwrap_or("unnamed"),
            scan.scan_type.as_deref().unwrap_or("unknown"),
            scan.frequency.as_deref().unwrap_or("unknown"),
            scan.latest_run_status.as_deref().unwrap_or("none"),
            format_when(scan.latest_run_timestamp, "never"),
            format_when(scan.latest_completed_at, "never"),
            scan.reason,
        ),
        source: format!("{SOURCE}, network scan {}", scan.id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs and binary-searching listed Network Scan observations to
/// guarantee the export fits within `portable::MAX_BYTES` (64 KiB).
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

    let discover_detail = if let Some(error) = inputs.discover_hosts_error {
        source_error_detail(
            error,
            "GET /discover/combined/hosts/v1",
            ASSETS_SCOPE,
            "Falcon Discover hosts",
        )
    } else {
        let window_text = parameters
            .max_discovery_age_days
            .map_or_else(|| "unset window".to_owned(), |days| format!("{days} days"));
        let mut detail = format!(
            "{} Falcon Discover host(s) read (managed: {}, unmanaged: {}, unsupported: {}{}); newest last_seen_timestamp {}; {} host(s) seen within {window_text}; {} sensor-discovered host(s) within {window_text} (first_discoverer_aid/last_discoverer_aid populated).",
            assessment.total_hosts,
            assessment.managed_hosts,
            assessment.unmanaged_hosts,
            assessment.unsupported_hosts,
            if assessment.other_entity_type_hosts > 0 {
                format!(", other: {}", assessment.other_entity_type_hosts)
            } else {
                String::new()
            },
            format_when(assessment.newest_last_seen_timestamp, "never"),
            assessment.fresh_hosts,
            assessment.fresh_sensor_discovered_hosts,
        );
        if assessment.hosts_without_last_seen > 0 {
            detail.push_str(&format!(
                " {} host(s) lacked a parseable last_seen_timestamp.",
                assessment.hosts_without_last_seen
            ));
        }
        if assessment.hosts_future_last_seen > 0 {
            detail.push_str(&format!(
                " {} host(s) had a future last_seen_timestamp beyond allowed clock skew.",
                assessment.hosts_future_last_seen
            ));
        }
        detail
    };

    let netscan_detail = match inputs.netscan_error {
        Some(SourceError::Authentication) => source_error_detail(
            SourceError::Authentication,
            "GET /netscan/queries/scans/v1",
            NETWORK_SCANNING_SCOPE,
            "Falcon Network Scans",
        ),
        Some(SourceError::ScopeDenied) if parameters.require_network_scans == Some(false) => {
            "Falcon Network Scan endpoints returned HTTP 403 (Network scanning: READ not granted or module unlicensed); skipped because requireNetworkScans is false.".to_owned()
        }
        Some(SourceError::ScopeDenied) if parameters.require_network_scans.is_none() => {
            "Falcon Network Scan endpoints returned HTTP 403 (Network scanning: READ not granted or module unlicensed); configure requireNetworkScans on this test's Settings page.".to_owned()
        }
        Some(error) if parameters.require_network_scans == Some(false) => {
            let detail = source_error_detail(
                error,
                "GET /netscan/queries/scans/v1",
                NETWORK_SCANNING_SCOPE,
                "Falcon Network Scans",
            );
            format!("{detail} Ignored because requireNetworkScans is false.")
        }
        Some(error) => source_error_detail(
            error,
            "GET /netscan/queries/scans/v1",
            NETWORK_SCANNING_SCOPE,
            "Falcon Network Scans",
        ),
        None => {
            let mode = match parameters.require_network_scans {
                Some(true) => "required",
                Some(false) => "informational (requireNetworkScans is false)",
                None => "pending requireNetworkScans setting",
            };
            let mut detail = format!(
                "Falcon Network Scans ({mode}): {} scheduled ({} current, {} stale, {} with no completed run, {} undecided), {} not scheduled.",
                assessment.enabled_network_scans,
                assessment.current_network_scans,
                assessment.stale_network_scans,
                assessment.missing_run_network_scans,
                assessment.undecided_network_scans,
                assessment.disabled_network_scans,
            );
            if assessment.unattributed_or_corrupt_runs > 0 {
                detail.push_str(&format!(
                    " {} scan run(s) lacked a scan_id or had inconsistent or future timestamps.",
                    assessment.unattributed_or_corrupt_runs
                ));
            }
            detail
        }
    };

    let mut facts = vec![
        Observation {
            key: "discover-hosts".to_owned(),
            label: "Falcon Discover hosts".to_owned(),
            detail: discover_detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "network-scans".to_owned(),
            label: "Falcon Network Scans".to_owned(),
            detail: netscan_detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "coverage-boundary".to_owned(),
            label: "Coverage boundary".to_owned(),
            detail: COVERAGE_BOUNDARY_DETAIL.to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];

    if inputs.discover_hosts_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: "scope-assets-read".to_owned(),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused GET /discover/combined/hosts/v1: grant {ASSETS_SCOPE} and confirm Falcon Discover is licensed."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if inputs.netscan_error == Some(SourceError::ScopeDenied)
        && parameters.require_network_scans == Some(true)
    {
        facts.push(Observation {
            key: "scope-network-scanning-read".to_owned(),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused Network Scan reads while requireNetworkScans is true: grant {NETWORK_SCANNING_SCOPE} and confirm Falcon Network Scan is licensed."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for name in &assessment.missing_parameters {
        let detail = match name.as_str() {
            MAX_DISCOVERY_AGE_DAYS_PARAMETER => {
                test_settings::missing_setting_detail(&MAX_DISCOVERY_AGE_DAYS)
            }
            REQUIRE_NETWORK_SCANS_PARAMETER => {
                test_settings::missing_setting_detail(&REQUIRE_NETWORK_SCANS)
            }
            _ => format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
            ),
        };
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail,
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let mut listed: Vec<&NetworkScanResult> = assessment.network_scans.iter().collect();
    listed.sort_by(|a, b| {
        let rank = |standing: NetworkScanStanding| match standing {
            NetworkScanStanding::Stale | NetworkScanStanding::NoCompletedRun => 0,
            NetworkScanStanding::ScheduleUnknown
            | NetworkScanStanding::RunUnknown
            | NetworkScanStanding::NotDecided => 1,
            NetworkScanStanding::Current => 2,
            NetworkScanStanding::NotScheduled => 3,
        };
        (rank(a.standing), a.id.as_str()).cmp(&(rank(b.standing), b.id.as_str()))
    });

    let netscan_error_blocks = inputs.netscan_error.is_some_and(|error| {
        error == SourceError::Authentication || parameters.require_network_scans == Some(true)
    });
    let description = if inputs.discover_hosts_error.is_some() || netscan_error_blocks {
        "CrowdStrike Falcon Discover and Network Scan automated asset discovery could not be judged because a required Falcon listing was incomplete."
            .to_owned()
    } else {
        format!(
            "CrowdStrike Falcon Discover automated asset discovery across {} host(s) and {} Network Scan configuration(s).",
            assessment.total_hosts,
            assessment.network_scans.len(),
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|scan| scan_observation(scan, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "network-scans-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more Network Scan configuration(s) are counted above and not listed here; the run's receipt holds each of them.",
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
                    requested_scope: vec!["discover_hosts".to_owned(), "netscan".to_owned()],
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

    let result = rule_support::fitting_result(workspace, listed.len(), keeping);
    rule_support::name_failures(
        workspace,
        result,
        assessment.fresh_hosts > 0
            && assessment.hosts_without_last_seen == 0
            && assessment.hosts_future_last_seen == 0
            && assessment.other_entity_type_hosts == 0
            && assessment.undecided_network_scans == 0
            && assessment.unattributed_or_corrupt_runs == 0,
        assessment
            .network_scans
            .iter()
            .filter(|s| {
                matches!(
                    s.standing,
                    NetworkScanStanding::Stale | NetworkScanStanding::NoCompletedRun
                )
            })
            .map(|s| (("network-scan", s.id.as_str()), s.name.as_deref())),
    )
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration as StdDuration};

    use chrono::Duration as ChronoDuration;
    use open_compliance_google_workspace::portable::digest;
    use serde_json::{Value, json};

    use super::*;
    use crate::{connector_contract::portable, crowdstrike_falcon::test_support::CapturedLogs};
    use crate::{
        crowdstrike_falcon::{
            Config,
            client::{DISCOVER_PAGE_LIMIT, NETSCAN_PAGE_LIMIT},
            observe_all,
            rules::RuleSettings,
            test_support::{
                ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page,
                after_page, discover_hosts_path, hosts_page, netscan_runs_entities_path,
                netscan_runs_query_path, netscan_scans_entities_path, netscan_scans_query_path,
                offset_page, secret_file,
            },
        },
        test_settings::Value as SettingValue,
    };

    const WORKSPACE: &str = "northwind";
    const FAST_BACKOFF: StdDuration = StdDuration::from_millis(1);

    fn settings_for(max_days: Option<u16>, require_netscan: Option<bool>) -> Settings {
        let mut settings = Settings::defaults(PARAMETERS.parameters);
        if let Some(days) = max_days {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MAX_DISCOVERY_AGE_DAYS.key,
                SettingValue::Days { days },
            );
        }
        if let Some(require) = require_netscan {
            settings = settings.with_for(
                PARAMETERS.parameters,
                REQUIRE_NETWORK_SCANS.key,
                SettingValue::Label {
                    label: if require { "true" } else { "false" }.to_owned(),
                },
            );
        }
        settings
    }

    fn rule_settings_for(max_days: Option<u16>, require_netscan: Option<bool>) -> RuleSettings {
        let mut all = RuleSettings::defaults();
        all.discover_asset_discovery = settings_for(max_days, require_netscan);
        all
    }

    fn discover_host_json(
        id: &str,
        entity_type: Option<&str>,
        last_seen: Option<DateTime<Utc>>,
        first_discoverer_aid: Option<&str>,
        last_discoverer_aid: Option<&str>,
    ) -> Value {
        json!({
            "id": id,
            "entity_type": entity_type,
            "last_seen_timestamp": last_seen.map(|dt| dt.to_rfc3339()),
            "first_discoverer_aid": first_discoverer_aid,
            "last_discoverer_aid": last_discoverer_aid,
        })
    }

    fn setup_base_endpoints(fake: &FakeFalcon) {
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                Vec::new(),
                None,
                None,
                Some(0),
                Vec::new(),
            ))],
        );
    }

    async fn run_fixture(
        fake: &FakeFalcon,
        settings: &RuleSettings,
    ) -> (Arc<Config>, crate::crowdstrike_falcon::Collected) {
        let (_dir, file) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file,
            FAST_BACKOFF,
        );
        let collected = observe_all(
            &config,
            None,
            settings,
            crate::crowdstrike_falcon::deadline(),
        )
        .await;
        (config, collected)
    }

    fn verify_portable(
        config: &Config,
        inputs: &Inputs,
        assessment: &Assessment,
        settings: &Settings,
        started_at: DateTime<Utc>,
    ) -> (CheckResult, portable::Bundle, portable::Verification) {
        let check = result(
            WORKSPACE,
            config.base_url(),
            &config.target_name(),
            inputs,
            assessment,
            settings,
            started_at,
        );
        assert!(portable::fits(WORKSPACE, &check));
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, check.outcome());
        (check, bundle, verified)
    }

    #[tokio::test]
    async fn no_credentials_or_scan_auth_secrets_appear_in_logs_responses_or_receipts() {
        let (captured, _guard) = CapturedLogs::start();

        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        setup_base_endpoints(&fake);

        let ssh_secret = "SCAN-SSH-PRIVATE-KEY-DO-NOT-LEAK-9821";
        let snmp_secret = "SCAN-SNMP-V3-COMMUNITY-SECRET-4412";
        let winrm_secret = "SCAN-WINRM-PASSWORD-SECRET-7755";

        fake.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-1",
                    Some("managed"),
                    Some(now - ChronoDuration::hours(1)),
                    Some("aid-1"),
                    None,
                )],
                None,
                Some(DISCOVER_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("scan-auth-1")],
                Some(1),
                Some(NETSCAN_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_entities_path(&["scan-auth-1"]),
            vec![Page::ok(json!({
                "resources": [{
                    "id": "scan-auth-1",
                    "name": "Authenticated Corp Scan",
                    "frequency": "weekly",
                    "type": "discovery",
                    "scheduling": {
                        "frequency": "weekly",
                        "start_date": "2026-01-01"
                    },
                    "credentials": {
                        "ssh_private_key": ssh_secret,
                        "snmp_community": snmp_secret,
                        "winrm_password": winrm_secret,
                    },
                    "auth_secret": winrm_secret,
                }],
                "errors": []
            }))],
        );
        fake.set(
            &netscan_runs_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("run-auth-1")],
                Some(1),
                Some(NETSCAN_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_runs_entities_path(&["run-auth-1"]),
            vec![Page::ok(json!({
                "resources": [{
                    "id": "run-auth-1",
                    "scan_id": "scan-auth-1",
                    "status": "done",
                    "trigger_type": "scheduled",
                    "start_timestamp": (now - ChronoDuration::hours(2)).to_rfc3339(),
                    "end_timestamp": (now - ChronoDuration::hours(1)).to_rfc3339(),
                    "created_timestamp": (now - ChronoDuration::hours(2)).to_rfc3339(),
                    "credential_token": winrm_secret,
                }],
                "errors": []
            }))],
        );

        let rule_settings = rule_settings_for(Some(14), Some(true));
        let (config, collected) = run_fixture(&fake, &rule_settings).await;
        let stored = collected.receipt.discover_asset_discovery.as_ref().unwrap();
        assert_eq!(stored.assessment.outcome, Outcome::Passed);
        let (check, bundle, _) = verify_portable(
            &config,
            &collected.receipt.inputs,
            &stored.assessment,
            &rule_settings.discover_asset_discovery,
            collected.started_at,
        );

        let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
        let check_json = serde_json::to_string(&check).unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        let debug_text = format!("{config:?} {:?}", collected.receipt);
        let logs = captured.text();

        for secret in [
            CLIENT_SECRET,
            ACCESS_TOKEN,
            ssh_secret,
            snmp_secret,
            winrm_secret,
        ] {
            assert!(
                !receipt_json.contains(secret),
                "leaked in receipt: {secret}"
            );
            assert!(!check_json.contains(secret), "leaked in check: {secret}");
            assert!(!bundle_json.contains(secret), "leaked in bundle: {secret}");
            assert!(!debug_text.contains(secret), "leaked in debug: {secret}");
            assert!(!logs.contains(secret), "leaked in logs: {secret}");
        }
    }
}
