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

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    ASSETS_SCOPE, COLLECTOR_VERSION, DiscoverHost, Inputs, NETWORK_SCANNING_SCOPE, NetworkScanRun,
    Outcome, SOURCE, SourceError, coverage_reason, latest_by_id, rebuilt_coverage,
    source_error_detail, when,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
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
    description: "Whether enabled CrowdStrike Falcon Network Scans must also have a completed scan run within the discovery window.",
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
    statement: "CrowdStrike Falcon Discover (and enabled Falcon Network Scans when required) must record automated asset discovery within the operator's discovery age window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Falcon Discover host discovery entities (GET /discover/combined/hosts/v1) and optional Falcon Network Scan configurations and scan runs (GET /netscan/queries/scans/v1, /netscan/entities/scans/v1, /netscan/queries/scan-runs/v1, /netscan/entities/scan-runs/v1). Covers internal network segments visible to Falcon sensors and configured Network Scan zones only; external internet-facing discovery requires external ASM or a dedicated scanner.",
    how_to_fix: "Ensure Falcon Discover sensors report active asset discovery within the configured window and that every enabled Falcon Network Scan completes a scan run within the window when network scans are required. When evidence is insufficient, grant the API client Assets: READ (and Network scanning: READ when network scans are required), confirm Falcon Discover is licensed, configure settings on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads Falcon Discover host discovery entities (entity_type, last_seen_timestamp, first_discoverer_aid, last_discoverer_aid) and optional Falcon Network Scan configurations and scan runs to verify automated asset discovery occurred within max_discovery_age_days (default 14 days per ISM-1807).",
        passes_when: "Falcon Discover hosts (and Falcon Network Scans when require_network_scans is true) were read in full, settings are configured, at least one Discover host was seen within max_discovery_age_days, and when require_network_scans is true at least one enabled Network Scan exists and every enabled Network Scan has a completed run within max_discovery_age_days.",
        fails_when: "Listings completed in full, settings are configured, and zero Discover hosts were seen within max_discovery_age_days, or require_network_scans is true and either zero enabled Network Scans exist or an enabled Network Scan has no completed run within max_discovery_age_days.",
        insufficient_when: "Assets: READ is missing or Falcon Discover is unlicensed (HTTP 403), Network scanning: READ is missing when require_network_scans is true, credentials are refused (HTTP 401), HTTP 429 exceeded retries, pagination truncated or looped, required settings are unset, or host/scan-run timestamps or statuses are missing or inconsistent.",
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

/// Evaluation standing for one Falcon Network Scan configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkScanStanding {
    /// Enabled scan has a completed run within `maxDiscoveryAgeDays`.
    Current,
    /// Enabled scan has completed run(s), all older than `maxDiscoveryAgeDays`.
    Stale,
    /// Enabled scan has no completed run.
    NoCompletedRun,
    /// Scan is disabled (`enabled == false`).
    Disabled,
    /// Scan `enabled` state was missing from the API response.
    EnabledUnknown,
    /// Enabled scan lacks a fresh completed run and has a run with unknown status or
    /// missing/inconsistent timestamps.
    RunUnknown,
    /// Enabled scan could not be judged because `maxDiscoveryAgeDays` is unset or invalid.
    NotDecided,
}

/// Per-scan evidence stored on the full assessment and rendered into observations.
/// Never contains scan authentication credentials or secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkScanResult {
    pub id: String,
    pub name: Option<String>,
    pub enabled: Option<bool>,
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
    pub netscan_scope_denied: bool,
    pub managed_hosts: u32,
    pub unmanaged_hosts: u32,
    pub unsupported_hosts: u32,
    pub other_entity_type_hosts: u32,
    pub hosts_with_last_seen: u32,
    pub hosts_without_last_seen: u32,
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

impl JudgedInputs {
    /// Verifies structural consistency and checked-arithmetic overflow safety on replayed inputs.
    pub fn consistent(&self) -> bool {
        if self.netscan_complete && self.netscan_scope_denied {
            return false;
        }
        if !self.discover_complete {
            let discover_zero = self.managed_hosts == 0
                && self.unmanaged_hosts == 0
                && self.unsupported_hosts == 0
                && self.other_entity_type_hosts == 0
                && self.hosts_with_last_seen == 0
                && self.hosts_without_last_seen == 0
                && self.newest_last_seen_timestamp.is_none()
                && self.sensor_discovered_hosts_with_last_seen == 0
                && self.newest_sensor_discovered_last_seen.is_none();
            if !discover_zero {
                return false;
            }
        } else {
            let Some(total_by_type) = self
                .managed_hosts
                .checked_add(self.unmanaged_hosts)
                .and_then(|n| n.checked_add(self.unsupported_hosts))
                .and_then(|n| n.checked_add(self.other_entity_type_hosts))
            else {
                return false;
            };
            let Some(total_by_seen) = self
                .hosts_with_last_seen
                .checked_add(self.hosts_without_last_seen)
            else {
                return false;
            };
            if total_by_type != total_by_seen {
                return false;
            }
            if (self.hosts_with_last_seen > 0) != self.newest_last_seen_timestamp.is_some() {
                return false;
            }
            if self.sensor_discovered_hosts_with_last_seen > self.hosts_with_last_seen {
                return false;
            }
            if (self.sensor_discovered_hosts_with_last_seen > 0)
                != self.newest_sensor_discovered_last_seen.is_some()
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
            if (self.enabled_scans_completed_with_undecided_run > 0)
                != self.oldest_ambiguous_completed_at.is_some()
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
        if !self.consistent() {
            return None;
        }
        if !self.discover_complete {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !self.netscan_complete && !self.netscan_scope_denied {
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
            .is_some_and(|ts| observed_at - ts <= window);
        let discover_failed = !discover_fresh && self.hosts_without_last_seen == 0;
        let discover_undecided = !discover_fresh && self.hosts_without_last_seen > 0;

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
                .is_some_and(|ts| observed_at - ts > window);
            let any_ambiguous_stale = self
                .oldest_ambiguous_completed_at
                .is_some_and(|ts| observed_at - ts > window);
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

fn run_effective_timestamp(run: &NetworkScanRun) -> Option<DateTime<Utc>> {
    run.completed_at.or(run.started_at)
}

fn run_has_impossible_timestamps(run: &NetworkScanRun) -> bool {
    run.started_at
        .zip(run.completed_at)
        .is_some_and(|(start, end)| end < start)
}

fn classify_scan_run(run: &NetworkScanRun) -> RunKind {
    if run_has_impossible_timestamps(run) {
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
        "completed" => match run_effective_timestamp(run) {
            Some(ts) => RunKind::Completed(ts),
            None => RunKind::Undecided,
        },
        "queued" | "pending" | "scheduled" | "running" | "in_progress" | "failed" | "error"
        | "cancelled" | "canceled" | "stopped" | "aborted" | "timed_out" | "skipped" => {
            RunKind::NotCompleted
        }
        _ => RunKind::Undecided,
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
    let netscan_scope_denied = inputs.netscan_error == Some(SourceError::ScopeDenied);

    let mut judged = JudgedInputs {
        discover_complete,
        netscan_complete,
        netscan_scope_denied,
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
            let type_slot = match entity.as_deref() {
                Some("managed") => &mut judged.managed_hosts,
                Some("unmanaged") => &mut judged.unmanaged_hosts,
                Some("unsupported") => &mut judged.unsupported_hosts,
                _ => &mut judged.other_entity_type_hosts,
            };
            if !checked_inc(type_slot) {
                overflow = true;
            }

            let sensor_discovered = has_sensor_discoverer(host);
            if sensor_discovered && !checked_inc(&mut sensor_discovered_hosts) {
                overflow = true;
            }

            match host.last_seen_timestamp {
                Some(ts) => {
                    if !checked_inc(&mut judged.hosts_with_last_seen) {
                        overflow = true;
                    }
                    judged.newest_last_seen_timestamp = Some(
                        judged
                            .newest_last_seen_timestamp
                            .map_or(ts, |newest| newest.max(ts)),
                    );
                    let is_fresh = window.is_some_and(|w| inputs.observed_at - ts <= w);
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
            if run_has_impossible_timestamps(run)
                && !checked_inc(&mut judged.unattributed_or_corrupt_runs)
            {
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
                    if !run_has_impossible_timestamps(run)
                        && !checked_inc(&mut judged.unattributed_or_corrupt_runs)
                    {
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
                let ts_a = run_effective_timestamp(a);
                let ts_b = run_effective_timestamp(b);
                (ts_a.is_some(), ts_a, a.id.as_str()).cmp(&(ts_b.is_some(), ts_b, b.id.as_str()))
            });

            let mut latest_completed_at: Option<DateTime<Utc>> = None;
            let mut has_undecided_run = false;
            for run in scan_runs {
                match classify_scan_run(run) {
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

            let (standing, reason) = match scan.enabled {
                Some(false) => {
                    if !checked_inc(&mut judged.disabled_scans) {
                        overflow = true;
                    }
                    (
                        NetworkScanStanding::Disabled,
                        "Network Scan is disabled.".to_owned(),
                    )
                }
                None => {
                    if !checked_inc(&mut judged.unknown_enabled_scans) {
                        overflow = true;
                    }
                    if !checked_inc(&mut undecided_network_scans) {
                        overflow = true;
                    }
                    (
                        NetworkScanStanding::EnabledUnknown,
                        "Network Scan enabled flag is missing, so scan requirement is undecided."
                            .to_owned(),
                    )
                }
                Some(true) => {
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

                    match (latest_completed_at, has_undecided_run, window) {
                        (Some(ts), _, Some(w)) if inputs.observed_at - ts <= w => {
                            if !checked_inc(&mut current_network_scans) {
                                overflow = true;
                            }
                            (
                                NetworkScanStanding::Current,
                                "Enabled Network Scan completed a run within the discovery window."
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
                                "Enabled Network Scan has no completed scan run.".to_owned(),
                            )
                        }
                    }
                }
            };

            network_scans.push(NetworkScanResult {
                id: scan.id.clone(),
                name: scan.name.clone(),
                enabled: scan.enabled,
                latest_run_id: latest_run.map(|run| run.id.clone()),
                latest_run_status: latest_run.and_then(|run| run.status.clone()),
                latest_run_timestamp: latest_run.and_then(run_effective_timestamp),
                latest_completed_at,
                standing,
                reason,
            });
        }
    }

    let total_hosts = judged
        .hosts_with_last_seen
        .checked_add(judged.hosts_without_last_seen)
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
        && (error != SourceError::ScopeDenied || parameters.require_network_scans == Some(true))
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
        .filter(JudgedInputs::consistent)?;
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
    let enabled_text = match scan.enabled {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    };
    Observation {
        key: format!("network-scan-{}", scan.id),
        label: format!("Network Scan {display_name}"),
        detail: format!(
            "Scan ID {}; name {}; state {enabled_text}; latest run status {}; latest run timestamp {}; latest completed {}. {}",
            scan.id,
            scan.name.as_deref().unwrap_or("unnamed"),
            scan.latest_run_status.as_deref().unwrap_or("none"),
            when(scan.latest_run_timestamp),
            when(scan.latest_completed_at),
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
            when(assessment.newest_last_seen_timestamp),
            assessment.fresh_hosts,
            assessment.fresh_sensor_discovered_hosts,
        );
        if assessment.hosts_without_last_seen > 0 {
            detail.push_str(&format!(
                " {} host(s) lacked a parseable last_seen_timestamp.",
                assessment.hosts_without_last_seen
            ));
        }
        detail
    };

    let netscan_detail = match inputs.netscan_error {
        Some(SourceError::ScopeDenied) if parameters.require_network_scans == Some(false) => {
            "Falcon Network Scan endpoints returned HTTP 403 (Network scanning: READ not granted or module unlicensed); skipped because requireNetworkScans is false.".to_owned()
        }
        Some(SourceError::ScopeDenied) if parameters.require_network_scans.is_none() => {
            "Falcon Network Scan endpoints returned HTTP 403 (Network scanning: READ not granted or module unlicensed); configure requireNetworkScans on this test's Settings page.".to_owned()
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
                "Falcon Network Scans ({mode}): {} enabled ({} current, {} stale, {} with no completed run, {} undecided), {} disabled.",
                assessment.enabled_network_scans,
                assessment.current_network_scans,
                assessment.stale_network_scans,
                assessment.missing_run_network_scans,
                assessment.undecided_network_scans,
                assessment.disabled_network_scans,
            );
            if assessment.unattributed_or_corrupt_runs > 0 {
                detail.push_str(&format!(
                    " {} scan run(s) lacked a scan_id or had inconsistent timestamps.",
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
            NetworkScanStanding::EnabledUnknown
            | NetworkScanStanding::RunUnknown
            | NetworkScanStanding::NotDecided => 1,
            NetworkScanStanding::Current => 2,
            NetworkScanStanding::Disabled => 3,
        };
        (rank(a.standing), a.id.as_str()).cmp(&(rank(b.standing), b.id.as_str()))
    });

    let description = if inputs.discover_hosts_error.is_some()
        || (inputs.netscan_error.is_some()
            && (inputs.netscan_error != Some(SourceError::ScopeDenied)
                || parameters.require_network_scans == Some(true)))
    {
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

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::{Arc, Mutex},
        time::Duration as StdDuration,
    };

    use axum::http::StatusCode;
    use chrono::{Duration as ChronoDuration, TimeZone};
    use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, portable::digest};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        connector_contract::health::HealthState,
        crowdstrike_falcon::{
            Config,
            client::{DISCOVER_PAGE_LIMIT, NETSCAN_PAGE_LIMIT},
            observe_all,
            rules::{NetworkScan, RuleSettings},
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

    fn netscan_scan_json(id: &str, name: Option<&str>, enabled: Option<bool>) -> Value {
        json!({
            "id": id,
            "name": name,
            "enabled": enabled,
        })
    }

    fn netscan_run_json(
        id: &str,
        scan_id: Option<&str>,
        status: Option<&str>,
        started_at: Option<DateTime<Utc>>,
        completed_at: Option<DateTime<Utc>>,
    ) -> Value {
        json!({
            "id": id,
            "scan_id": scan_id,
            "status": status,
            "start_time": started_at.map(|dt| dt.to_rfc3339()),
            "end_time": completed_at.map(|dt| dt.to_rfc3339()),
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
    async fn fresh_discover_hosts_and_recent_completed_netscan_run_passes() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        setup_base_endpoints(&fake);
        fake.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                vec![
                    discover_host_json(
                        "disc-managed-1",
                        Some("managed"),
                        Some(now - ChronoDuration::hours(6)),
                        Some("aid-sensor-1"),
                        Some("aid-sensor-2"),
                    ),
                    discover_host_json(
                        "disc-unmanaged-2",
                        Some("unmanaged"),
                        Some(now - ChronoDuration::days(3)),
                        Some("aid-sensor-1"),
                        None,
                    ),
                    discover_host_json(
                        "disc-unsupported-3",
                        Some("unsupported"),
                        Some(now - ChronoDuration::days(20)),
                        None,
                        Some("aid-sensor-3"),
                    ),
                ],
                None,
                Some(DISCOVER_PAGE_LIMIT),
                Some(3),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("scan-corp-1"), json!("scan-lab-disabled")],
                Some(2),
                Some(NETSCAN_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_entities_path(&["scan-corp-1", "scan-lab-disabled"]),
            vec![Page::ok(json!({
                "resources": [
                    netscan_scan_json("scan-corp-1", Some("Corp Internal RFC1918"), Some(true)),
                    netscan_scan_json("scan-lab-disabled", Some("Retired Lab"), Some(false)),
                ],
                "errors": []
            }))],
        );
        fake.set(
            &netscan_runs_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("run-old"), json!("run-recent")],
                Some(2),
                Some(NETSCAN_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_runs_entities_path(&["run-old", "run-recent"]),
            vec![Page::ok(json!({
                "resources": [
                    netscan_run_json(
                        "run-old",
                        Some("scan-corp-1"),
                        Some("completed"),
                        Some(now - ChronoDuration::days(20) - ChronoDuration::hours(1)),
                        Some(now - ChronoDuration::days(20)),
                    ),
                    netscan_run_json(
                        "run-recent",
                        Some("scan-corp-1"),
                        Some("completed"),
                        Some(now - ChronoDuration::days(2) - ChronoDuration::hours(1)),
                        Some(now - ChronoDuration::days(2)),
                    ),
                ],
                "errors": []
            }))],
        );

        let rule_settings = rule_settings_for(None, Some(true));
        let (config, collected) = run_fixture(&fake, &rule_settings).await;
        let stored = collected.receipt.discover_asset_discovery.as_ref().unwrap();
        let assessment = &stored.assessment;

        assert_eq!(collected.failure, None);
        assert_eq!(collected.health.state, HealthState::Verified);
        assert_eq!(stored.parameters.max_discovery_age_days, Some(14));
        assert_eq!(stored.parameters.require_network_scans, Some(true));
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert!(assessment.coverage_reasons.is_empty());
        assert_eq!(assessment.total_hosts, 3);
        assert_eq!(assessment.managed_hosts, 1);
        assert_eq!(assessment.unmanaged_hosts, 1);
        assert_eq!(assessment.unsupported_hosts, 1);
        assert_eq!(assessment.other_entity_type_hosts, 0);
        assert_eq!(assessment.fresh_hosts, 2);
        assert_eq!(assessment.fresh_sensor_discovered_hosts, 2);
        assert!(assessment.newest_last_seen_timestamp.is_some());
        assert_eq!(assessment.enabled_network_scans, 1);
        assert_eq!(assessment.current_network_scans, 1);
        assert_eq!(assessment.disabled_network_scans, 1);
        assert_eq!(assessment.network_scans.len(), 2);

        // Offline receipt replay matches recorded outcome.
        assert_eq!(
            stored.replay_recorded(&collected.receipt.inputs),
            Some(Outcome::Passed)
        );
        assert_eq!(
            collected
                .receipt
                .replay_rule(RULE_ID, Some(&rule_settings.discover_asset_discovery)),
            Some(Outcome::Passed)
        );

        let (check, _bundle, _verified) = verify_portable(
            &config,
            &collected.receipt.inputs,
            assessment,
            &rule_settings.discover_asset_discovery,
            collected.started_at,
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "coverage-boundary"
                    && obs.detail.contains("external")
                    && obs.detail.contains("internal"))
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "network-scan-scan-corp-1"
                    && obs.detail.contains("Corp Internal RFC1918")
                    && obs.detail.contains("completed"))
        );
    }

    #[tokio::test]
    async fn discover_passes_when_netscan_forbidden_and_not_required() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        setup_base_endpoints(&fake);
        fake.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-1",
                    Some("unmanaged"),
                    Some(now - ChronoDuration::days(1)),
                    Some("aid-sensor-1"),
                    Some("aid-sensor-1"),
                )],
                None,
                Some(DISCOVER_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_query_path(None),
            vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({
                    "errors": [{
                        "code": 403,
                        "message": "access denied, missing Network scanning: READ"
                    }]
                }),
            )],
        );

        let rule_settings = rule_settings_for(Some(14), Some(false));
        let (config, collected) = run_fixture(&fake, &rule_settings).await;
        let stored = collected.receipt.discover_asset_discovery.as_ref().unwrap();

        assert_eq!(collected.health.state, HealthState::Verified);
        assert_eq!(stored.assessment.outcome, Outcome::Passed);
        assert_eq!(stored.assessment.coverage, CoverageState::Complete);
        assert!(stored.assessment.network_scans_scope_denied);
        assert!(!stored.assessment.network_scans_evaluated);

        // Replaying the exact same receipt with require_network_scans=true yields InsufficientEvidence.
        let required_settings = settings_for(Some(14), Some(true));
        let replayed = stored.replay(&collected.receipt.inputs, &required_settings);
        assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            replayed.coverage_reasons,
            [CoverageReason::MissingPermission]
        );

        let (check, _, _) = verify_portable(
            &config,
            &collected.receipt.inputs,
            &stored.assessment,
            &rule_settings.discover_asset_discovery,
            collected.started_at,
        );
        assert!(check.collection().coverage.complete_for_connection());
    }

    #[test]
    fn zero_fresh_hosts_fails_and_boundary_plus_clock_skew_behave_accurately() {
        let observed = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = settings_for(Some(14), Some(false));

        // Empty Discover tenant -> Failed.
        let empty_inputs = Inputs::empty(observed);
        let empty_assessment = assess(&empty_inputs, &settings);
        assert_eq!(empty_assessment.outcome, Outcome::Failed);
        assert_eq!(empty_assessment.total_hosts, 0);
        assert_eq!(empty_assessment.fresh_hosts, 0);

        // Exact 14-day boundary -> Passed.
        let mut boundary_inputs = Inputs::empty(observed);
        boundary_inputs.discover_hosts = vec![DiscoverHost {
            id: "disc-boundary".to_owned(),
            entity_type: Some("managed".to_owned()),
            last_seen_timestamp: Some(observed - ChronoDuration::days(14)),
            first_discoverer_aid: Some("aid-1".to_owned()),
            last_discoverer_aid: None,
        }];
        assert_eq!(assess(&boundary_inputs, &settings).outcome, Outcome::Passed);

        // Minor forward clock skew (+2 minutes) -> Passed.
        boundary_inputs.discover_hosts[0].last_seen_timestamp =
            Some(observed + ChronoDuration::minutes(2));
        assert_eq!(assess(&boundary_inputs, &settings).outcome, Outcome::Passed);

        // 14 days + 1 second -> Failed.
        boundary_inputs.discover_hosts[0].last_seen_timestamp =
            Some(observed - ChronoDuration::days(14) - ChronoDuration::seconds(1));
        let stale = assess(&boundary_inputs, &settings);
        assert_eq!(stale.outcome, Outcome::Failed);
        assert_eq!(stale.total_hosts, 1);
        assert_eq!(stale.fresh_hosts, 0);
        assert_eq!(stale.fresh_sensor_discovered_hosts, 0);

        // Replaying stale fixture with a 30-day window -> Passed.
        assert_eq!(
            assess(&boundary_inputs, &settings_for(Some(30), Some(false))).outcome,
            Outcome::Passed
        );
    }

    #[tokio::test]
    async fn enabled_network_scan_without_recent_completed_run_fails() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        setup_base_endpoints(&fake);
        fake.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-1",
                    Some("managed"),
                    Some(now - ChronoDuration::hours(2)),
                    Some("aid-1"),
                    Some("aid-1"),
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
                vec![json!("scan-stale"), json!("scan-failed-only")],
                Some(2),
                Some(NETSCAN_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_entities_path(&["scan-stale", "scan-failed-only"]),
            vec![Page::ok(json!({
                "resources": [
                    netscan_scan_json("scan-stale", Some("Branch Office"), Some(true)),
                    netscan_scan_json("scan-failed-only", Some("DMZ Segment"), Some(true)),
                ],
                "errors": []
            }))],
        );
        fake.set(
            &netscan_runs_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("run-stale"), json!("run-failed")],
                Some(2),
                Some(NETSCAN_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_runs_entities_path(&["run-stale", "run-failed"]),
            vec![Page::ok(json!({
                "resources": [
                    netscan_run_json(
                        "run-stale",
                        Some("scan-stale"),
                        Some("completed"),
                        Some(now - ChronoDuration::days(16)),
                        Some(now - ChronoDuration::days(15)),
                    ),
                    netscan_run_json(
                        "run-failed",
                        Some("scan-failed-only"),
                        Some("failed"),
                        Some(now - ChronoDuration::hours(3)),
                        Some(now - ChronoDuration::hours(2)),
                    ),
                ],
                "errors": []
            }))],
        );

        let rule_settings = rule_settings_for(Some(14), Some(true));
        let (config, collected) = run_fixture(&fake, &rule_settings).await;
        let stored = collected.receipt.discover_asset_discovery.as_ref().unwrap();
        let assessment = &stored.assessment;

        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert_eq!(assessment.enabled_network_scans, 2);
        assert_eq!(assessment.stale_network_scans, 1);
        assert_eq!(assessment.missing_run_network_scans, 1);
        assert_eq!(assessment.current_network_scans, 0);

        verify_portable(
            &config,
            &collected.receipt.inputs,
            assessment,
            &rule_settings.discover_asset_discovery,
            collected.started_at,
        );

        // Replaying with require_network_scans=false passes because Discover is fresh.
        let optional_settings = settings_for(Some(14), Some(false));
        assert_eq!(
            stored
                .replay(&collected.receipt.inputs, &optional_settings)
                .outcome,
            Outcome::Passed
        );
    }

    #[test]
    fn zero_enabled_network_scans_fails_when_required_and_passes_when_optional() {
        let observed = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let mut inputs = Inputs::empty(observed);
        inputs.discover_hosts = vec![DiscoverHost {
            id: "disc-1".to_owned(),
            entity_type: Some("managed".to_owned()),
            last_seen_timestamp: Some(observed - ChronoDuration::days(1)),
            first_discoverer_aid: Some("aid-1".to_owned()),
            last_discoverer_aid: None,
        }];
        inputs.netscan_scans = vec![NetworkScan {
            id: "scan-disabled".to_owned(),
            name: Some("Disabled Scan".to_owned()),
            enabled: Some(false),
        }];

        assert_eq!(
            assess(&inputs, &settings_for(Some(14), Some(true))).outcome,
            Outcome::Failed
        );
        assert_eq!(
            assess(&inputs, &settings_for(Some(14), Some(false))).outcome,
            Outcome::Passed
        );
    }

    #[tokio::test]
    async fn http_403_401_429_and_pagination_gaps_yield_insufficient_evidence_with_accurate_classification()
     {
        let now = Utc::now();
        let rule_settings = rule_settings_for(Some(14), Some(true));

        // 1. Discover HTTP 403 (missing Assets: READ or unlicensed Discover) -> MissingPermission.
        let fake_403 = FakeFalcon::start().await;
        setup_base_endpoints(&fake_403);
        fake_403.set(
            &discover_hosts_path(None),
            vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({
                    "errors": [{"code": 403, "message": "access denied, Assets: READ required"}]
                }),
            )],
        );
        let (cfg_403, col_403) = run_fixture(&fake_403, &rule_settings).await;
        let ass_403 = &col_403
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_403.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            ass_403.coverage_reasons,
            [CoverageReason::MissingPermission]
        );
        assert_eq!(col_403.health.state, HealthState::Degraded);
        assert_eq!(
            col_403.health.reason,
            Some(CoverageReason::MissingPermission)
        );
        verify_portable(
            &cfg_403,
            &col_403.receipt.inputs,
            ass_403,
            &rule_settings.discover_asset_discovery,
            col_403.started_at,
        );

        // 2. Network Scan HTTP 403 when require_network_scans=true -> MissingPermission.
        let fake_ns_403 = FakeFalcon::start().await;
        setup_base_endpoints(&fake_ns_403);
        fake_ns_403.set(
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
        fake_ns_403.set(
            &netscan_scans_query_path(None),
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
        let (cfg_ns_403, col_ns_403) = run_fixture(&fake_ns_403, &rule_settings).await;
        let ass_ns_403 = &col_ns_403
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_ns_403.outcome, Outcome::InsufficientEvidence);
        assert_eq!(ass_ns_403.coverage, CoverageState::Partial);
        assert_eq!(
            ass_ns_403.coverage_reasons,
            [CoverageReason::MissingPermission]
        );
        assert_eq!(col_ns_403.health.state, HealthState::Degraded);
        assert_eq!(
            col_ns_403.health.reason,
            Some(CoverageReason::MissingPermission)
        );
        verify_portable(
            &cfg_ns_403,
            &col_ns_403.receipt.inputs,
            ass_ns_403,
            &rule_settings.discover_asset_discovery,
            col_ns_403.started_at,
        );

        // 3. Discover HTTP 401 (expired/invalid bearer) -> SourceUnavailable + Revoked (NOT MissingPermission).
        let fake_401 = FakeFalcon::start().await;
        setup_base_endpoints(&fake_401);
        fake_401.set(
            &discover_hosts_path(None),
            vec![Page::status(StatusCode::UNAUTHORIZED)],
        );
        let (cfg_401, col_401) = run_fixture(&fake_401, &rule_settings).await;
        let ass_401 = &col_401
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_401.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            ass_401.coverage_reasons,
            [CoverageReason::SourceUnavailable]
        );
        assert_eq!(col_401.health.state, HealthState::Revoked);
        assert_eq!(col_401.health.reason, None);
        verify_portable(
            &cfg_401,
            &col_401.receipt.inputs,
            ass_401,
            &rule_settings.discover_asset_discovery,
            col_401.started_at,
        );

        // 4. Discover HTTP 429 beyond retries -> RateLimit.
        let fake_429 = FakeFalcon::start().await;
        setup_base_endpoints(&fake_429);
        fake_429.set(
            &discover_hosts_path(None),
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
        );
        let (cfg_429, col_429) = run_fixture(&fake_429, &rule_settings).await;
        let ass_429 = &col_429
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_429.outcome, Outcome::InsufficientEvidence);
        assert_eq!(ass_429.coverage_reasons, [CoverageReason::RateLimit]);
        assert_eq!(
            fake_429.hits(&discover_hosts_path(None)),
            (BACKOFF_DOUBLINGS + 2) as usize
        );
        verify_portable(
            &cfg_429,
            &col_429.receipt.inputs,
            ass_429,
            &rule_settings.discover_asset_discovery,
            col_429.started_at,
        );

        // 5. Discover truncated pagination (`after` omitted while `seen < total`) -> PaginationGap.
        let fake_gap = FakeFalcon::start().await;
        setup_base_endpoints(&fake_gap);
        fake_gap.set(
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
                Some(5),
                Vec::new(),
            ))],
        );
        let (cfg_gap, col_gap) = run_fixture(&fake_gap, &rule_settings).await;
        let ass_gap = &col_gap
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_gap.outcome, Outcome::InsufficientEvidence);
        assert_eq!(ass_gap.coverage, CoverageState::Partial);
        assert_eq!(ass_gap.coverage_reasons, [CoverageReason::PaginationGap]);
        verify_portable(
            &cfg_gap,
            &col_gap.receipt.inputs,
            ass_gap,
            &rule_settings.discover_asset_discovery,
            col_gap.started_at,
        );

        // 6. Network Scan truncated entity batch (missing queried ID) -> PaginationGap.
        let fake_ns_gap = FakeFalcon::start().await;
        setup_base_endpoints(&fake_ns_gap);
        fake_ns_gap.set(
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
        fake_ns_gap.set(
            &netscan_scans_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("scan-1"), json!("scan-2")],
                Some(2),
                Some(NETSCAN_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake_ns_gap.set(
            &netscan_scans_entities_path(&["scan-1", "scan-2"]),
            vec![Page::ok(json!({
                "resources": [netscan_scan_json("scan-1", Some("Only One"), Some(true))],
                "errors": []
            }))],
        );
        let (_cfg_ns_gap, col_ns_gap) = run_fixture(&fake_ns_gap, &rule_settings).await;
        let ass_ns_gap = &col_ns_gap
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_ns_gap.outcome, Outcome::InsufficientEvidence);
        assert_eq!(ass_ns_gap.coverage_reasons, [CoverageReason::PaginationGap]);

        // 7. Discover repeated `after` cursor loop -> PaginationGap.
        let fake_loop = FakeFalcon::start().await;
        setup_base_endpoints(&fake_loop);
        fake_loop.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-1",
                    Some("managed"),
                    Some(now - ChronoDuration::hours(1)),
                    Some("aid-1"),
                    None,
                )],
                Some("cursor-repeat"),
                Some(DISCOVER_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake_loop.set(
            &discover_hosts_path(Some("cursor-repeat")),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-2",
                    Some("managed"),
                    Some(now - ChronoDuration::hours(1)),
                    Some("aid-1"),
                    None,
                )],
                Some("cursor-repeat"),
                Some(DISCOVER_PAGE_LIMIT),
                Some(3),
                Vec::new(),
            ))],
        );
        let (_cfg_loop, col_loop) = run_fixture(&fake_loop, &rule_settings).await;
        let ass_loop = &col_loop
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_loop.outcome, Outcome::InsufficientEvidence);
        assert_eq!(ass_loop.coverage_reasons, [CoverageReason::PaginationGap]);

        // 8. Discover missing `meta.pagination` -> PaginationGap.
        let fake_no_meta = FakeFalcon::start().await;
        setup_base_endpoints(&fake_no_meta);
        fake_no_meta.set(
            &discover_hosts_path(None),
            vec![Page::ok(json!({
                "resources": [discover_host_json(
                    "disc-1",
                    Some("managed"),
                    Some(now - ChronoDuration::hours(1)),
                    Some("aid-1"),
                    None,
                )],
                "errors": []
            }))],
        );
        let (_cfg_no_meta, col_no_meta) = run_fixture(&fake_no_meta, &rule_settings).await;
        let ass_no_meta = &col_no_meta
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_no_meta.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            ass_no_meta.coverage_reasons,
            [CoverageReason::PaginationGap]
        );

        // 9. Network Scan HTTP 429 beyond retries -> RateLimit even when require_network_scans=false.
        let fake_ns_429 = FakeFalcon::start().await;
        setup_base_endpoints(&fake_ns_429);
        fake_ns_429.set(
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
        fake_ns_429.set(
            &netscan_scans_query_path(None),
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
        );
        let optional_rule_settings = rule_settings_for(Some(14), Some(false));
        let (_cfg_ns_429, col_ns_429) = run_fixture(&fake_ns_429, &optional_rule_settings).await;
        let ass_ns_429 = &col_ns_429
            .receipt
            .discover_asset_discovery
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_ns_429.outcome, Outcome::InsufficientEvidence);
        assert_eq!(ass_ns_429.coverage_reasons, [CoverageReason::RateLimit]);
        assert_eq!(col_ns_429.health.state, HealthState::Degraded);
        assert_eq!(col_ns_429.health.reason, Some(CoverageReason::RateLimit));
    }

    #[tokio::test]
    async fn multi_page_discover_and_batched_netscan_queries_paginate_to_completion() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        setup_base_endpoints(&fake);

        // Two Discover pages using `after` cursor (1 stale on page 1, 1 fresh on page 2).
        fake.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-p1",
                    Some("managed"),
                    Some(now - ChronoDuration::days(30)),
                    None,
                    None,
                )],
                Some("cursor-page-2"),
                Some(DISCOVER_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &discover_hosts_path(Some("cursor-page-2")),
            vec![Page::ok(after_page(
                vec![discover_host_json(
                    "disc-p2",
                    Some("unmanaged"),
                    Some(now - ChronoDuration::days(2)),
                    Some("aid-discoverer"),
                    Some("aid-discoverer"),
                )],
                None,
                Some(DISCOVER_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );

        // 101 Network Scans across 2 query pages and 2 entity hydration batches (100 + 1).
        let all_scan_ids: Vec<String> = (0..101).map(|i| format!("scan-{i:03}")).collect();
        let batch_1_refs: Vec<&str> = all_scan_ids[..100].iter().map(String::as_str).collect();
        let batch_2_refs: Vec<&str> = all_scan_ids[100..].iter().map(String::as_str).collect();
        fake.set(
            &netscan_scans_query_path(None),
            vec![Page::ok(offset_page(
                batch_1_refs.iter().map(|id| json!(id)).collect(),
                Some(100),
                Some(NETSCAN_PAGE_LIMIT),
                Some(101),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_query_path(Some(100)),
            vec![Page::ok(offset_page(
                batch_2_refs.iter().map(|id| json!(id)).collect(),
                Some(101),
                Some(NETSCAN_PAGE_LIMIT),
                Some(101),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_scans_entities_path(&batch_1_refs),
            vec![Page::ok(json!({
                "resources": batch_1_refs
                    .iter()
                    .map(|id| netscan_scan_json(id, Some(id), Some(false)))
                    .collect::<Vec<_>>(),
                "errors": []
            }))],
        );
        fake.set(
            &netscan_scans_entities_path(&batch_2_refs),
            vec![Page::ok(json!({
                "resources": [netscan_scan_json("scan-100", Some("Active Zone"), Some(true))],
                "errors": []
            }))],
        );
        fake.set(
            &netscan_runs_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("run-100")],
                Some(1),
                Some(NETSCAN_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &netscan_runs_entities_path(&["run-100"]),
            vec![Page::ok(json!({
                "resources": [netscan_run_json(
                    "run-100",
                    Some("scan-100"),
                    Some("completed"),
                    Some(now - ChronoDuration::hours(5)),
                    Some(now - ChronoDuration::hours(4)),
                )],
                "errors": []
            }))],
        );

        let rule_settings = rule_settings_for(Some(14), Some(true));
        let (config, collected) = run_fixture(&fake, &rule_settings).await;
        let stored = collected.receipt.discover_asset_discovery.as_ref().unwrap();

        assert_eq!(stored.assessment.outcome, Outcome::Passed);
        assert_eq!(stored.assessment.total_hosts, 2);
        assert_eq!(stored.assessment.fresh_hosts, 1);
        assert_eq!(stored.assessment.fresh_sensor_discovered_hosts, 1);
        assert_eq!(stored.assessment.enabled_network_scans, 1);
        assert_eq!(stored.assessment.disabled_network_scans, 100);
        assert_eq!(fake.hits(&discover_hosts_path(Some("cursor-page-2"))), 1);
        assert_eq!(fake.hits(&netscan_scans_query_path(Some(100))), 1);
        assert_eq!(fake.hits(&netscan_scans_entities_path(&batch_2_refs)), 1);

        verify_portable(
            &config,
            &collected.receipt.inputs,
            &stored.assessment,
            &rule_settings.discover_asset_discovery,
            collected.started_at,
        );
    }

    #[test]
    fn unset_require_network_scans_and_ambiguous_inputs_fail_closed() {
        let observed = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let mut inputs = Inputs::empty(observed);
        inputs.discover_hosts = vec![DiscoverHost {
            id: "disc-1".to_owned(),
            entity_type: Some("managed".to_owned()),
            last_seen_timestamp: Some(observed - ChronoDuration::days(1)),
            first_discoverer_aid: Some("aid-1".to_owned()),
            last_discoverer_aid: None,
        }];

        // Default settings leave require_network_scans unset -> SettingNotSet (complete_for_connection).
        let default_settings = Settings::defaults(PARAMETERS.parameters);
        let unset_assessment = assess(&inputs, &default_settings);
        assert_eq!(unset_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            unset_assessment.coverage_reasons,
            [CoverageReason::SettingNotSet]
        );
        assert_eq!(
            unset_assessment.missing_parameters,
            [REQUIRE_NETWORK_SCANS_PARAMETER]
        );
        let check = result(
            WORKSPACE,
            "https://api.crowdstrike.com",
            "CrowdStrike Falcon (us-1)",
            &inputs,
            &unset_assessment,
            &default_settings,
            observed,
        );
        assert_eq!(check.blocking_settings(), [REQUIRE_NETWORK_SCANS.key]);
        assert!(check.collection().coverage.complete_for_connection());

        // Host with missing/unparseable last_seen_timestamp and zero fresh hosts -> InsufficientEvidence.
        let mut unknown_ts = Inputs::empty(observed);
        unknown_ts.discover_hosts = vec![DiscoverHost {
            id: "disc-null-ts".to_owned(),
            entity_type: Some("unmanaged".to_owned()),
            last_seen_timestamp: None,
            first_discoverer_aid: Some("aid-1".to_owned()),
            last_discoverer_aid: None,
        }];
        assert_eq!(
            assess(&unknown_ts, &settings_for(Some(14), Some(false))).outcome,
            Outcome::InsufficientEvidence
        );

        // Scan with enabled: None -> InsufficientEvidence when required.
        let mut unknown_enabled = inputs.clone();
        unknown_enabled.netscan_scans = vec![NetworkScan {
            id: "scan-1".to_owned(),
            name: Some("Zone A".to_owned()),
            enabled: None,
        }];
        assert_eq!(
            assess(&unknown_enabled, &settings_for(Some(14), Some(true))).outcome,
            Outcome::InsufficientEvidence
        );

        // Run with impossible timestamps (completed_at < started_at) -> InsufficientEvidence.
        let mut corrupt_run = inputs.clone();
        corrupt_run.netscan_scans = vec![NetworkScan {
            id: "scan-1".to_owned(),
            name: Some("Zone A".to_owned()),
            enabled: Some(true),
        }];
        corrupt_run.netscan_runs = vec![NetworkScanRun {
            id: "run-corrupt".to_owned(),
            scan_id: Some("scan-1".to_owned()),
            status: Some("completed".to_owned()),
            started_at: Some(observed - ChronoDuration::hours(1)),
            completed_at: Some(observed - ChronoDuration::hours(2)),
        }];
        assert_eq!(
            assess(&corrupt_run, &settings_for(Some(14), Some(true))).outcome,
            Outcome::InsufficientEvidence
        );

        // Run with unrecognized status -> InsufficientEvidence.
        let mut unknown_status = inputs;
        unknown_status.netscan_scans = vec![NetworkScan {
            id: "scan-1".to_owned(),
            name: Some("Zone A".to_owned()),
            enabled: Some(true),
        }];
        unknown_status.netscan_runs = vec![NetworkScanRun {
            id: "run-mystery".to_owned(),
            scan_id: Some("scan-1".to_owned()),
            status: Some("mystery_state".to_owned()),
            started_at: Some(observed - ChronoDuration::hours(2)),
            completed_at: Some(observed - ChronoDuration::hours(1)),
        }];
        assert_eq!(
            assess(&unknown_status, &settings_for(Some(14), Some(true))).outcome,
            Outcome::InsufficientEvidence
        );
    }

    #[test]
    fn judged_inputs_rejects_overflow_inconsistency_and_unnormalized_settings() {
        let observed = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();

        // Overflowing host type sum rejected.
        let overflow_hosts = JudgedInputs {
            discover_complete: true,
            managed_hosts: u32::MAX,
            unmanaged_hosts: 1,
            ..JudgedInputs::default()
        };
        assert!(!overflow_hosts.consistent());

        // Mismatched type vs last_seen totals rejected.
        let mismatched_totals = JudgedInputs {
            discover_complete: true,
            managed_hosts: 2,
            hosts_with_last_seen: 1,
            newest_last_seen_timestamp: Some(observed),
            ..JudgedInputs::default()
        };
        assert!(!mismatched_totals.consistent());

        // Impossible netscan_complete && netscan_scope_denied rejected.
        let contradictory_netscan = JudgedInputs {
            discover_complete: true,
            netscan_complete: true,
            netscan_scope_denied: true,
            ..JudgedInputs::default()
        };
        assert!(!contradictory_netscan.consistent());

        // Overflowing scan counts rejected.
        let overflow_scans = JudgedInputs {
            discover_complete: true,
            netscan_complete: true,
            enabled_scans_without_completed_run: u32::MAX,
            disabled_scans: 1,
            ..JudgedInputs::default()
        };
        assert!(!overflow_scans.consistent());

        // Unnormalized uppercase boolean label ("TRUE") refused by judge_discover.
        let valid_judged = JudgedInputs {
            discover_complete: true,
            netscan_complete: true,
            managed_hosts: 1,
            hosts_with_last_seen: 1,
            newest_last_seen_timestamp: Some(observed - ChronoDuration::hours(1)),
            ..JudgedInputs::default()
        };
        let valid_value = serde_json::to_value(&valid_judged).unwrap();
        let unnormalized_settings = Settings::defaults(PARAMETERS.parameters).with(
            REQUIRE_NETWORK_SCANS.key,
            SettingValue::Label {
                label: "TRUE".to_owned(),
            },
        );
        let judged_unnormalized = Judged {
            settings: unnormalized_settings,
            judged: &valid_value,
            finished_at: observed,
        };
        assert_eq!(judge_discover(&judged_unnormalized), None);

        // Zero days refused by judge_discover.
        let zero_days_settings = Settings::defaults(PARAMETERS.parameters)
            .with(MAX_DISCOVERY_AGE_DAYS.key, SettingValue::Days { days: 0 })
            .with_for(
                PARAMETERS.parameters,
                REQUIRE_NETWORK_SCANS.key,
                SettingValue::Label {
                    label: "false".to_owned(),
                },
            );
        let judged_zero_days = Judged {
            settings: zero_days_settings,
            judged: &valid_value,
            finished_at: observed,
        };
        assert_eq!(judge_discover(&judged_zero_days), None);
    }

    #[test]
    fn large_network_scan_inventory_trims_observations_to_fit_portable_limit_and_replays() {
        let observed = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let mut inputs = Inputs::empty(observed);
        inputs.discover_hosts = vec![DiscoverHost {
            id: "disc-1".to_owned(),
            entity_type: Some("managed".to_owned()),
            last_seen_timestamp: Some(observed - ChronoDuration::hours(1)),
            first_discoverer_aid: Some("aid-1".to_owned()),
            last_discoverer_aid: None,
        }];
        for i in 0..450 {
            let id = format!("scan-{i:04}");
            inputs.netscan_scans.push(NetworkScan {
                id: id.clone(),
                name: Some(format!(
                    "Corporate Network Discovery Zone {i:04} - RFC1918 Segment"
                )),
                enabled: Some(true),
            });
            if i != 449 {
                inputs.netscan_runs.push(NetworkScanRun {
                    id: format!("run-{i:04}"),
                    scan_id: Some(id),
                    status: Some("completed".to_owned()),
                    started_at: Some(observed - ChronoDuration::hours(2)),
                    completed_at: Some(observed - ChronoDuration::hours(1)),
                });
            }
        }

        let settings = settings_for(Some(14), Some(true));
        let assessment = assess(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.missing_run_network_scans, 1);

        let check = result(
            WORKSPACE,
            "https://api.crowdstrike.com",
            "CrowdStrike Falcon (us-1)",
            &inputs,
            &assessment,
            &settings,
            observed,
        );
        assert!(portable::fits(WORKSPACE, &check));
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "network-scans-not-listed")
        );
        // Failing scan-0449 is prioritized ahead of passing scans and preserved in trimmed output.
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "network-scan-scan-0449")
        );

        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, ContractOutcome::Failed);
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn no_credentials_or_scan_auth_secrets_appear_in_logs_responses_or_receipts() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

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
                    "enabled": true,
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
                    "status": "completed",
                    "start_time": (now - ChronoDuration::hours(2)).to_rfc3339(),
                    "end_time": (now - ChronoDuration::hours(1)).to_rfc3339(),
                    "credential_token": winrm_secret,
                }],
                "errors": []
            }))],
        );

        let rule_settings = rule_settings_for(Some(14), Some(true));
        let (config, collected) = run_fixture(&fake, &rule_settings).await;
        let stored = collected.receipt.discover_asset_discovery.as_ref().unwrap();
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
        let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();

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
